use crate::runtime::Runtime;
use crate::ziggurat_ieee_802154::commands::Ieee802154AssociationResponseCommand;
use crate::ziggurat_ieee_802154::{
    Ieee802154Address, Ieee802154AddressingMode, Ieee802154AssociationStatus,
    Ieee802154CommandFrame, Ieee802154CommandPayload, Ieee802154Frame, Ieee802154FrameControl,
    Ieee802154FrameHeader, Ieee802154FrameType, Ieee802154FrameVersion,
};
use ziggurat_ieee_802154::types::{Eui64, Nwk};
use ziggurat_zigbee::aps::frame::{ApsFrame, ApsUpdateDeviceStatus, parse_aps_frame};
use ziggurat_zigbee::nwk::frame::{NwkFrame, is_broadcast};
use ziggurat_zigbee::nwk::security::Authenticated;

use core::sync::atomic::Ordering as AtomicOrdering;
use core::time::Duration;
use ziggurat_zigbee::nwk::commands::{
    Nwk802154AssociationStatus, NwkCommand, NwkEndDeviceTimeoutRequestCommand,
    NwkEndDeviceTimeoutResponseCommand, NwkEndDeviceTimeoutResponseStatus,
    NwkRejoinCapabilityInformation, NwkRejoinCapabilityInformationDeviceType,
    NwkRejoinRequestCommand, NwkRejoinResponseCommand,
};
use ziggurat_zigbee::zdp::{DeviceAnnce, ZDP_PROFILE_ID, ZdpClusterId, ZdpCommand};

use super::authorization::Authorization;
use ziggurat_zigbee::nwk::unauthenticated_children::{AttachRefusal, AttachRequest, NeighborEntry};

use super::{
    Confirm, CoreGuard, Frame, NwkDeviceType, NwkSecurityMode, RadioPhy, SendHandle, SendMode,
    TxPolicy, Unicast, ZigbeeNotification, ZigbeeStack, neighbors,
};

const fn child_device_type(capability: &NwkRejoinCapabilityInformation) -> NwkDeviceType {
    match capability.device_type {
        NwkRejoinCapabilityInformationDeviceType::Router => NwkDeviceType::Router,
        NwkRejoinCapabilityInformationDeviceType::EndDevice => NwkDeviceType::EndDevice,
    }
}

/// The Device_annce in a frame, if it is one.
fn parse_device_annce(nwk_frame: &NwkFrame) -> Option<DeviceAnnce> {
    // Every other frame we receive skips the parsing
    if !is_broadcast(nwk_frame.nwk_header.destination) {
        return None;
    }
    let Ok(ApsFrame::Data(aps_frame)) = parse_aps_frame(nwk_frame.payload.as_opaque()?) else {
        return None;
    };
    if aps_frame.profile_id != ZDP_PROFILE_ID
        || aps_frame.destination_endpoint != Some(0)
        || ZdpClusterId::try_from(aps_frame.cluster_id) != Ok(ZdpClusterId::DeviceAnnce)
    {
        return None;
    }

    let (_tsn, annce) = DeviceAnnce::deserialize(&aps_frame.asdu).ok()?;
    Some(annce)
}

impl<P: RadioPhy, R: Runtime> ZigbeeStack<P, R> {
    /// Spec 3.6.1.6.1.3: keep a device that attached without the network key as an
    /// unauthenticated child, until its first NWK-secured frame authenticates it (spec
    /// 4.3.1.2 step 8). `status` is how it attached. Returns the address it gets.
    #[allow(clippy::option_if_let_else)]
    pub(super) fn attach_unauthenticated_child(
        &self,
        request: AttachRequest,
        status: ApsUpdateDeviceStatus,
    ) -> Result<Nwk, AttachRefusal> {
        let (eui64, requested) = (request.eui64, request.requested_address);
        let now = self.core_now();

        let mut guard = self.core();
        let nib = &mut guard.nib;
        let own_address = nib.network_address;
        let (address_map, neighbors) = (&nib.address_map, &nib.neighbors);
        let attached = nib.unauthenticated_children.attach(
            request,
            status,
            neighbors,
            now,
            &self.tunables,
            |children| {
                let candidates = core::iter::repeat_with(|| Nwk(crate::rng::random_u16::<R>()));
                match requested {
                    Some(requested) => address_map.rejoin_address(
                        own_address,
                        eui64,
                        requested,
                        neighbors,
                        children,
                        candidates,
                    ),
                    None => {
                        address_map.allocate(own_address, eui64, neighbors, children, candidates)
                    }
                }
            },
        );
        drop(guard);

        // Its SecurityTimer may precede everything the maintenance task knows
        if attached.is_ok() {
            self.maintenance_wake.notify_one();
        }
        attached
    }

    /// Spec 4.3.1.2 step 8: the first frame from an unauthenticated child that is
    /// secured with the network key, sent from `source`. The child authenticated: a new
    /// device joins the neighbor table, and the join is announced.
    pub(super) fn authenticate_child(&self, authenticated: &Authenticated, source: Nwk, lqi: u8) {
        let mut guard = self.core();
        let nib = &mut guard.nib;
        let attached =
            nib.unauthenticated_children
                .authenticate(authenticated, source, &nib.neighbors);
        drop(guard);
        let Some(attached) = attached else {
            return;
        };
        let eui64 = attached.eui64;
        tracing::info!("Child {eui64:?} sent a NWK-secured frame, now authenticated");

        self.update_nwk_eui64_mapping(source, eui64, authenticated);

        // The frame also gives a router child its link. A device already in the
        // neighbor table keeps its entry.
        if let NeighborEntry::New(child) = attached.entry {
            self.store_attached_child(self.core(), child, lqi, authenticated);
        }

        match self.authorization() {
            Authorization::Local => {
                self.admit_child_to_trust_center(source, eui64, attached.status, authenticated);
            }
            Authorization::Remote(_) => self.announce_join(source, eui64),
        }
    }

    /// Spec 2.4.3.1.11: a device informs others of its capability with a Device_annce
    /// when it joins. A neighbor may have joined again with another one, so its entry
    /// follows an announcement we hear from the device itself. An end device sends to its
    /// parent only: one we hear is our child.
    pub(super) fn update_announced_capabilities(
        &self,
        nwk_frame: &NwkFrame,
        authenticated: &Authenticated,
        source: Nwk,
        lqi: u8,
    ) {
        let eui64 = authenticated.sender();
        let Some(annce) = parse_device_annce(nwk_frame) else {
            return;
        };
        if annce.ieee_addr != eui64 || annce.nwk_addr != source {
            return;
        }
        let device_type = child_device_type(&annce.capability);
        // A router always receives, whatever it announces
        let rx_on_when_idle =
            device_type == NwkDeviceType::Router || annce.capability.receiver_on_when_idle;

        let core = self.core();
        let Some(entry) = core.nib.neighbors.entry(eui64) else {
            return;
        };
        // The coordinator announces a router, and keeps its own type
        if entry.device_type == NwkDeviceType::Coordinator
            || (entry.device_type == device_type && entry.rx_on_when_idle == rx_on_when_idle)
        {
            return;
        }

        tracing::info!(
            "Neighbor {eui64:?} is now a {device_type:?} (rx on when idle: {rx_on_when_idle})"
        );
        let network_address = entry.network_address;
        let child = neighbors::ChildDescriptor {
            eui64,
            network_address,
            device_type,
            rx_on_when_idle,
            // An end device that was one before keeps the timeout it negotiated
            device_timeout: (device_type == NwkDeviceType::EndDevice).then(|| {
                entry
                    .device_timeout
                    .filter(|_| entry.device_type == NwkDeviceType::EndDevice)
                    .unwrap_or_else(|| self.tunables.end_device_timeout_default().duration())
            }),
        };
        self.store_attached_child(core, child, lqi, authenticated);
    }

    /// Store a child that authenticated. It may have been a neighbor with other
    /// capabilities.
    fn store_attached_child(
        &self,
        mut core: CoreGuard<'_>,
        child: neighbors::ChildDescriptor,
        lqi: u8,
        authenticated: &Authenticated,
    ) {
        let (network_address, device_type) = (child.network_address, child.device_type);
        let previous_address = core
            .nib
            .neighbors
            .entry(child.eui64)
            .map(|entry| entry.network_address);
        core.nib.neighbors.upsert_child(
            child,
            Some(lqi),
            self.core_now(),
            self.activity_params(),
            authenticated,
        );
        // An end device forwards nothing
        if device_type == NwkDeviceType::EndDevice {
            core.nib.routing.invalidate_via(network_address);
            // Another neighbor may have taken over its previous address
            if let Some(previous) = previous_address
                && !core.nib.neighbors.has_network_address(previous)
            {
                core.nib.routing.invalidate_via(previous);
            }
        }
        drop(core);

        // A new child deadline may precede everything the maintenance task knows
        self.maintenance_wake.notify_one();
    }

    /// The join follow-up flow (spec 4.6.3.2), one tasklet per joiner: the joiner polls
    /// the association response out of the indirect queue, confirming its short
    /// address; the join is then reported to the trust center, which sends the network
    /// key; the join is announced once the key transport lands.
    pub(super) async fn run_join(&self, eui64: Eui64, short_address: Nwk) {
        let Some(response) = self.queue_association_response(
            eui64,
            short_address,
            Ieee802154AssociationStatus::AssociationSuccessful,
        ) else {
            return;
        };

        // A retried association drops the stale response, failing this await: this
        // tasklet ends and the retry's fresh tasklet takes over.
        if let Err(err) = response.delivered().await {
            tracing::warn!("Association response to {eui64:?} was not extracted: {err}");
            return;
        }

        // Spec 4.6.3.2.1: the trust center sends the key
        let status = ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin;
        match self.authorization() {
            Authorization::Local => {
                self.send_key_to_unauthenticated_child(short_address, eui64, status);
            }
            Authorization::Remote(trust_center) => {
                self.send_update_device(trust_center, short_address, eui64, status);
            }
        }
    }

    /// Emit the `DeviceJoined` notification for a device whose key material is in place.
    pub(super) fn announce_join(&self, nwk: Nwk, eui64: Eui64) {
        let (device_type, rx_on_when_idle) = self.device_join_capability(eui64);
        let parent = self.core().nib.network_address;

        self.push_notification(ZigbeeNotification::DeviceJoined {
            nwk,
            ieee: eui64,
            parent,
            device_type,
            rx_on_when_idle,
        });
    }

    /// 802.15.4 spec 6.4.1: association responses are sent indirectly. The joiner
    /// extracts the queued response by polling with a MAC Data Request. For a
    /// successful association the returned handle's `delivered` is that extraction;
    /// a denial returns `None`.
    pub(super) fn queue_association_response(
        &self,
        eui64: Eui64,
        short_address: Nwk,
        status: Ieee802154AssociationStatus,
    ) -> Option<SendHandle> {
        // Joiners that miss the response retry the association request, so anything
        // still queued from the previous attempt is stale
        self.drop_indirect_transactions(Some(eui64), short_address);

        let response_frame = self.build_802154_association_response(eui64, short_address, status);

        // A denial has no follow-up; a successful join's tasklet awaits the
        // extraction. A raw MAC frame has no later verdict: extraction is delivery.
        let handle = self.enqueue_unicast(
            Frame::Raw(response_frame),
            TxPolicy::STACK_CRITICAL,
            Confirm::OnHandoff,
            short_address,
            Some(Ieee802154Address::Eui64(eui64)),
        );

        match status {
            Ieee802154AssociationStatus::AssociationSuccessful => Some(handle),
            _ => None,
        }
    }

    fn build_802154_association_response<Payload>(
        &self,
        destination_eui64: Eui64,
        short_address: Nwk,
        association_status: Ieee802154AssociationStatus,
    ) -> Ieee802154Frame<Payload> {
        let pan_id = self.core().nib.pan_id;
        // Replaced when the frame is sent
        let sequence_number = self.mac_sequence_number.load(AtomicOrdering::Relaxed);

        Ieee802154Frame::Command(Ieee802154CommandFrame {
            header: Ieee802154FrameHeader {
                frame_control: Ieee802154FrameControl {
                    frame_type: Ieee802154FrameType::Command,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: true,
                    reserved1: false,
                    sequence_number_suppression: false,
                    information_elements_present: false,
                    dest_addr_mode: Ieee802154AddressingMode::Long,
                    frame_version: Ieee802154FrameVersion::Ieee2003,
                    src_addr_mode: Ieee802154AddressingMode::Long,
                },
                sequence_number: Some(sequence_number),
                src_address: Some(Ieee802154Address::Eui64(self.state.ieee_address)),
                dest_address: Some(Ieee802154Address::Eui64(destination_eui64)),
                src_pan_id: None,
                dest_pan_id: Some(pan_id),
            },
            command_payload: Ieee802154CommandPayload::AssociationResponse(
                Ieee802154AssociationResponseCommand {
                    short_address,
                    association_status,
                },
            ),
            fcs: 0x0000,
        })
    }

    /// Zigbee spec 3.6.1.4.2: a previously joined device re-attaches to us, either
    /// securely (it still has the network key) or via an unsecured trust center rejoin.
    #[allow(clippy::significant_drop_tightening)]
    /// Spec 4.7.3.6: an unsecured / trust center rejoin re-delivers the network key. It
    /// is only safe for a device that already holds a unique link key (so the key is not
    /// exposed under the well-known key); the `allow_unsecured_rejoins` policy overrides
    /// this for migration scenarios.
    fn may_rejoin_unsecured(&self, eui64: Eui64) -> bool {
        self.tunables.allow_unsecured_rejoins() || self.core().has_unique_link_key(eui64)
    }

    pub(super) fn handle_rejoin_request(
        &self,
        nwk_frame: &NwkFrame,
        rejoin_request: NwkRejoinRequestCommand,
        authenticated: Option<&Authenticated>,
        lqi: u8,
    ) {
        let secured = authenticated.is_some();
        tracing::info!("Rejoin request (secured: {secured}): {rejoin_request:#?}");

        let Some(source_ieee) = nwk_frame.nwk_header.source_ieee else {
            tracing::warn!("Rejoin request source EUI64 is missing");
            return;
        };

        // Spec 4.7.3.6: an unsecured rejoin re-delivers the network key encrypted
        // with the well-known key unless the device holds a unique link key. Reject
        // when it has neither, so the network key is never exposed to anyone who
        // knows the well-known key. A remote trust center holds the link keys and
        // decides for itself.
        let authorization = self.authorization();
        if !secured
            && !matches!(authorization, Authorization::Remote(_))
            && !self.may_rejoin_unsecured(source_ieee)
        {
            tracing::warn!(
                "Rejecting unsecured rejoin from {source_ieee:?} without a unique link key"
            );
            return;
        }

        let requested_nwk = nwk_frame.nwk_header.source;
        let capability = &rejoin_request.capability_information;

        let device_type = child_device_type(capability);

        let assigned_nwk = if let Some(authenticated) = authenticated {
            let has_slot = {
                let core = self.core();
                core.nib.unauthenticated_children.has_child_slot_for(
                    source_ieee,
                    device_type,
                    &core.nib.neighbors,
                    usize::from(self.tunables.max_children()),
                )
            };
            if !has_slot {
                tracing::info!(
                    "Denying rejoin request from {source_ieee:?}, no child capacity left"
                );
                self.send_rejoin_response(
                    requested_nwk,
                    source_ieee,
                    Nwk(0xFFFF),
                    Nwk802154AssociationStatus::PanAtCapacity,
                    secured,
                );
                return;
            }

            let assigned_nwk = {
                let core = self.core();
                core.nib.address_map.rejoin_address(
                    core.nib.network_address,
                    source_ieee,
                    requested_nwk,
                    &core.nib.neighbors,
                    &core.nib.unauthenticated_children,
                    core::iter::repeat_with(|| Nwk(crate::rng::random_u16::<R>())),
                )
            };

            // Spec 3.6.1.6.1.3: a NWK-secured rejoin authenticates the child at once,
            // and may change its entry
            self.core().nib.unauthenticated_children.remove(source_ieee);
            self.update_nwk_eui64_mapping(assigned_nwk, source_ieee, authenticated);

            // Spec 3.6.10.5: end device children start with the default keepalive
            // timeout; router children are not aged
            let device_timeout = (device_type == NwkDeviceType::EndDevice)
                .then(|| self.tunables.end_device_timeout_default().duration());

            let child = neighbors::ChildDescriptor {
                eui64: source_ieee,
                network_address: assigned_nwk,
                device_type,
                rx_on_when_idle: capability.receiver_on_when_idle,
                device_timeout,
            };
            self.store_attached_child(self.core(), child, lqi, authenticated);
            assigned_nwk
        } else {
            let request = AttachRequest {
                eui64: source_ieee,
                requested_address: Some(requested_nwk),
                device_type,
                rx_on_when_idle: capability.receiver_on_when_idle,
            };
            let status = ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin;
            match self.attach_unauthenticated_child(request, status) {
                Ok(assigned_nwk) => assigned_nwk,
                Err(refusal) => {
                    tracing::info!("Denying rejoin request from {source_ieee:?}: {refusal:?}");
                    let status = match refusal {
                        AttachRefusal::Mismatch => Nwk802154AssociationStatus::PanAccessDenied,
                        AttachRefusal::AtCapacity | AttachRefusal::TooManyAttaching => {
                            Nwk802154AssociationStatus::PanAtCapacity
                        }
                    };
                    self.send_rejoin_response(
                        requested_nwk,
                        source_ieee,
                        Nwk(0xFFFF),
                        status,
                        secured,
                    );
                    return;
                }
            }
        };
        tracing::info!("Device {source_ieee:?} is rejoining as {assigned_nwk:?}");

        // A poll the device sent while it had no neighbor entry queued a leave under
        // its short address, telling it to rejoin. It just did, and a poll extracts the
        // oldest frame first: a sleepy device would get that leave ahead of its rejoin
        // response and leave again. Only such leaves wait for a poll under a short
        // address (every other held frame waits under the EUI64). One meant for another
        // device claiming the same address is queued again on that device's next poll.
        self.drop_indirect_transactions(None, requested_nwk);

        self.send_rejoin_response(
            requested_nwk,
            source_ieee,
            assigned_nwk,
            Nwk802154AssociationStatus::AssociationSuccessful,
            secured,
        );

        // The rejoin is reported to the trust center. The join is announced once the
        // device is our child: at once for a secured rejoin, otherwise on its first
        // secured frame
        let status = if secured {
            ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin
        } else {
            ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin
        };
        match (authorization, authenticated) {
            (Authorization::Local, Some(authenticated)) => {
                self.admit_child_to_trust_center(assigned_nwk, source_ieee, status, authenticated);
            }
            // A trust center rejoin means the device no longer has the network key
            (Authorization::Local, None) => {
                self.send_key_to_unauthenticated_child(assigned_nwk, source_ieee, status);
            }
            // A remote trust center tunnels the key to us
            (Authorization::Remote(trust_center), _) => {
                self.send_update_device(trust_center, assigned_nwk, source_ieee, status);
                if secured {
                    self.announce_join(assigned_nwk, source_ieee);
                }
            }
        }
    }

    /// Zigbee spec 3.4.7: the response is secured exactly like the request it answers,
    /// and is sent to the address the device used in its request.
    pub(super) fn send_rejoin_response(
        &self,
        destination: Nwk,
        destination_ieee: Eui64,
        assigned: Nwk,
        status: Nwk802154AssociationStatus,
        secured: bool,
    ) {
        let network_address = self.core().nib.network_address;
        let mut response_frame = self
            .nwk_command_frame(
                network_address,
                destination,
                NwkCommand::RejoinResponse(NwkRejoinResponseCommand {
                    network_address: assigned,
                    rejoin_status: status,
                }),
            )
            .with_radius(1)
            .with_destination_ieee(Some(destination_ieee));

        let security = if secured {
            NwkSecurityMode::NetworkKey
        } else {
            response_frame = response_frame.unsecured();
            NwkSecurityMode::Unsecured
        };

        // The rejoining device is within radio range
        self.send_unicast(Unicast {
            frame: response_frame,
            security,
            mode: SendMode::Direct,
            policy: TxPolicy::STACK_CRITICAL,
            confirm: Confirm::OnHandoff,
        })
        .map_err(|err| tracing::warn!("Failed to send rejoin response: {err}"))
        .ok();
    }

    /// Spec 3.6.10.2: an end device child negotiates its keepalive timeout. The
    /// response tells the device which keepalive method to use.
    pub(super) fn handle_end_device_timeout_request(
        &self,
        nwk_frame: &NwkFrame,
        request: NwkEndDeviceTimeoutRequestCommand,
    ) {
        let source = nwk_frame.nwk_header.source;

        // No end device configuration bits are defined yet, so any requested feature
        // is unknown and rejected
        if request.end_device_configuration != 0 {
            tracing::warn!(
                "End device timeout request from {source:?} with unsupported configuration: {:#04x}",
                request.end_device_configuration
            );
            self.send_end_device_timeout_response(
                source,
                NwkEndDeviceTimeoutResponseStatus::UnsupportedFeature,
            );
            return;
        }

        let timeout = request.request_timeout_enum.duration();

        let updated = self.core().nib.neighbors.set_child_timeout(
            source,
            timeout,
            u16::from(request.end_device_configuration),
            self.core_now(),
        );

        // Requests from devices that are not our end device children are dropped
        if !updated {
            tracing::warn!("Ignoring end device timeout request from non-child {source:?}");
            return;
        }

        tracing::debug!("Child {source:?} negotiated an end device timeout of {timeout:?}");

        // A renegotiated timeout may move the child's deadline closer
        self.maintenance_wake.notify_one();

        self.send_end_device_timeout_response(source, NwkEndDeviceTimeoutResponseStatus::Success);
    }

    pub(super) fn send_end_device_timeout_response(
        &self,
        destination: Nwk,
        status: NwkEndDeviceTimeoutResponseStatus,
    ) {
        let parent_information = self.state.parent_information;
        let network_address = self.core().nib.network_address;

        let response_frame = self
            .nwk_command_frame(
                network_address,
                destination,
                NwkCommand::EndDeviceTimeoutResponse(NwkEndDeviceTimeoutResponseCommand {
                    status,
                    mac_data_poll_keepalive_supported: parent_information.mac_data_poll_keepalive,
                    end_device_timeout_request_keepalive_supported: parent_information
                        .end_device_timeout_request_keepalive,
                    power_negotation_support: parent_information.power_negotiation,
                }),
            )
            .with_radius(1);

        // The child is a direct neighbor; responses to sleepy children go through the
        // indirect queue via the NWK unicast fork
        let send = Unicast {
            frame: response_frame,
            security: NwkSecurityMode::NetworkKey,
            mode: SendMode::Direct,
            policy: TxPolicy::STACK_CRITICAL,
            confirm: Confirm::OnHandoff,
        };
        if let Err(err) = self.send_unicast(send) {
            tracing::warn!("Failed to send end device timeout response: {err}");
        }
    }

    /// Open (or close, with `duration == 0`) the join window. The trust center
    /// authorization window always tracks `duration`; the coordinator's beacon and
    /// direct-association window only follows it when `accept_direct_joins` is set,
    /// leaving a steered join authorized without advertising us as a parent.
    pub fn permit_joins(&self, duration: u64, accept_direct_joins: bool) {
        let deadline = (duration != 0).then(|| self.core_now() + Duration::from_secs(duration));

        tracing::info!(
            "Permitting joins for {duration} seconds (accept_direct_joins: {accept_direct_joins})"
        );

        let mut guard = self.core();
        let core = &mut *guard;
        if let Some(trust_center) = core.trust_center.as_mut() {
            trust_center.permit_joins(deadline);
        }
        if accept_direct_joins {
            core.permitting_joins_until = deadline;
        }
        drop(guard);
    }

    /// Whether the coordinator advertises and accepts direct joins right now.
    pub(super) fn permitting_joins(&self) -> bool {
        self.core()
            .permitting_joins_until
            .is_some_and(|deadline| deadline > self.core_now())
    }

    fn generate_unused_network_address(&self) -> Nwk {
        let core = self.core();

        core.nib.address_map.generate_unused(
            core.nib.network_address,
            &core.nib.neighbors,
            &core.nib.unauthenticated_children,
            core::iter::repeat_with(|| Nwk(crate::rng::random_u16::<R>())),
        )
    }

    /// Spec 3.6.1.10.5: pick a new address for an end device child caught in an
    /// address conflict, delivered with an unsolicited, encrypted rejoin response
    /// (indirectly for a sleepy child, so it arrives on its next keepalive poll).
    /// All local state keeps the old address until the child confirms the change
    /// with a device announcement.
    pub(super) fn reassign_child_address(&self, eui64: Eui64, old_address: Nwk) {
        let new_address = self.generate_unused_network_address();

        tracing::warn!(
            "Moving end device child {eui64:?} away from conflicted {old_address:?} to {new_address:?}"
        );

        self.send_rejoin_response(
            old_address,
            eui64,
            new_address,
            Nwk802154AssociationStatus::AssociationSuccessful,
            true,
        );
    }
}
