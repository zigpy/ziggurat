use crate::runtime::Runtime;
use crate::ziggurat_ieee_802154::commands::{
    AssociationRequestDeviceType, Ieee802154AssociationRequestCommand,
    Ieee802154AssociationResponseCommand,
};
use crate::ziggurat_ieee_802154::{
    Ieee802154Address, Ieee802154AddressingMode, Ieee802154AssociationStatus,
    Ieee802154CommandFrame, Ieee802154CommandPayload, Ieee802154Frame, Ieee802154FrameControl,
    Ieee802154FrameHeader, Ieee802154FrameType, Ieee802154FrameVersion,
};
use ziggurat_ieee_802154::types::{Eui64, Nwk};
use ziggurat_zigbee::aps::frame::ApsUpdateDeviceStatus;
use ziggurat_zigbee::nwk::frame::{NwkFrame, NwkPayload};

use core::sync::atomic::Ordering as AtomicOrdering;
use core::time::Duration;
use ziggurat_zigbee::nwk::commands::{
    Nwk802154AssociationStatus, NwkCommand, NwkEndDeviceTimeoutRequestCommand,
    NwkEndDeviceTimeoutResponseCommand, NwkEndDeviceTimeoutResponseStatus,
    NwkRejoinCapabilityInformationDeviceType, NwkRejoinRequestCommand, NwkRejoinResponseCommand,
};

use super::authorization::Authorization;
use super::{
    Confirm, Frame, NwkDeviceType, NwkSecurityMode, RadioPhy, SendHandle, SendMode, TxPolicy,
    Unicast, ZigbeeCore, ZigbeeNotification, ZigbeeStack, neighbors,
};

impl<P: RadioPhy, R: Runtime> ZigbeeStack<P, R> {
    #[allow(clippy::significant_drop_tightening)]
    pub fn process_802154_association_request(
        &self,
        command_frame: &Ieee802154CommandFrame,
        request: &Ieee802154AssociationRequestCommand,
    ) {
        let source_eui64 = match command_frame.header.src_address {
            Some(Ieee802154Address::Eui64(eui64)) => eui64,
            _ => {
                tracing::warn!(
                    "Received association request with unexpected source address: {:?}",
                    command_frame.header.src_address
                );
                return;
            }
        };

        let permitting_joins = self.permitting_joins();

        let device_type = match request.device_type {
            AssociationRequestDeviceType::FullFunctionDevice => NwkDeviceType::Router,
            AssociationRequestDeviceType::ReducedFunctionDevice => NwkDeviceType::EndDevice,
        };

        // Spec 3.6.1.6.1.3: known devices may always re-attach; new end device
        // children are admitted only while parent capacity remains. Routers are never
        // capped: they use us as the network entry point, not as a parent.
        let (already_known, at_capacity) = {
            let core = self.core();

            (
                core.nib.neighbors.contains(source_eui64),
                core.nib.neighbors.end_device_child_count()
                    >= usize::from(self.tunables.max_children()),
            )
        };

        let denial_status = if !permitting_joins {
            Some(Ieee802154AssociationStatus::PanAccessDenied)
        } else if device_type == NwkDeviceType::EndDevice && !already_known && at_capacity {
            Some(Ieee802154AssociationStatus::PanAtCapacity)
        } else {
            None
        };

        if let Some(status) = denial_status {
            tracing::info!("Denying association request from {source_eui64:?}: {status:?}");
            self.queue_association_response(source_eui64, Nwk(0xFFFF), status);
            return;
        }

        let short_address = self.allocate_network_address(source_eui64);
        tracing::info!("Device {source_eui64:?} is joining as {short_address:?}");

        // Joiners retry association requests if they miss our response, so the address
        // and table entries must be stable across retries
        self.update_nwk_eui64_mapping(short_address, source_eui64);

        // Spec 3.6.10.5: end device children start with the default keepalive
        // timeout; router children are not aged
        let device_timeout = (device_type == NwkDeviceType::EndDevice)
            .then(|| self.tunables.end_device_timeout_default().duration());

        self.core().nib.neighbors.upsert_child(
            neighbors::ChildDescriptor {
                eui64: source_eui64,
                network_address: short_address,
                device_type,
                rx_on_when_idle: request.receive_on_when_idle,
                device_timeout,
                // Spec 3.6.1.6.1.3: only a NWK-secured rejoin authenticates a child on
                // attachment; an associated one is authenticated by its first
                // NWK-secured frame (4.3.1.2 step 8)
                relationship: neighbors::Relationship::UnauthenticatedChild,
            },
            None,
            self.core_now(),
            self.activity_params(),
        );

        // A new child deadline may precede everything the maintenance task knows
        self.maintenance_wake.notify_one();

        // The rest of the join awaits its way through the remaining steps; every
        // in-flight join multiplexes onto the one tasklet runner.
        let stack = self
            .self_weak
            .upgrade()
            .expect("Unable to upgrade self reference");

        self.push_tasklet(async move {
            stack.run_join(source_eui64, short_address).await;
        });
    }

    /// The join follow-up flow (spec 4.6.3.2), one tasklet per joiner: the joiner polls
    /// the association response out of the indirect queue, confirming its short
    /// address; the join is then reported to the trust center, which sends the network
    /// key; the join is announced once the key transport lands.
    async fn run_join(&self, eui64: Eui64, short_address: Nwk) {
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
                let actions = self.report_child_join(short_address, eui64, status);
                self.carry_out_child_join(actions).await;
            }
            Authorization::Remote(trust_center) => {
                self.send_update_device(trust_center, short_address, eui64, status);
            }
            Authorization::Distributed => {
                self.deliver_key_and_announce(short_address, eui64).await;
            }
        }
    }

    /// On a distributed network: deliver the network key under the device's stored link
    /// key, otherwise the well-known one, and announce the join once the transport lands.
    async fn deliver_key_and_announce(&self, nwk: Nwk, eui64: Eui64) {
        let link_key = {
            let core = self.core();
            let unkeyed = ZigbeeCore::unkeyed_link_key(None, eui64);
            core.aib.aps_security.link_key(eui64, unkeyed).0
        };

        let Some(key_transport) = self.send_network_key(nwk, eui64, &link_key) else {
            return;
        };

        if let Err(err) = key_transport.delivered().await {
            tracing::warn!(
                "Network key transport to {eui64:?} was not delivered ({err}); \
                 the device will retry"
            );
            return;
        }

        self.announce_join(nwk, eui64);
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
    fn queue_association_response(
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

    /// Pick an unused random network address for a joining device, reusing the previous
    /// one if the device has joined before.
    fn allocate_network_address(&self, eui64: Eui64) -> Nwk {
        let core = self.core();

        core.nib.address_map.allocate(
            core.nib.network_address,
            eui64,
            &core.nib.neighbors,
            core::iter::repeat_with(|| Nwk(crate::rng::random_u16::<R>())),
        )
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

    /// Process the rare NWK frames that arrive without encryption: a trust center rejoin
    /// request from a device that lost the network key, and during our own trust center
    /// rejoin, the rejoin response and the network key.
    pub(super) fn handle_unsecured_nwk_frame(&self, nwk_frame: &NwkFrame, lqi: u8) {
        let rejoining = self.core().rejoin.is_some();
        match &nwk_frame.payload {
            // Off the network, we are no parent
            NwkPayload::Command(NwkCommand::RejoinRequest(cmd)) if self.on_network() => {
                self.handle_rejoin_request(nwk_frame, cmd.clone(), false, lqi);
            }
            NwkPayload::Command(NwkCommand::RejoinResponse(cmd)) => {
                self.handle_rejoin_response(nwk_frame, cmd, false);
            }
            NwkPayload::Opaque(aps_payload) if rejoining => {
                self.handle_rejoin_network_key(aps_payload);
            }
            NwkPayload::Command(other) => {
                tracing::debug!("Ignoring unencrypted NWK command: {:?}", other.command_id());
            }
            NwkPayload::Opaque(_) => {
                tracing::debug!("Ignoring unencrypted non-command NWK frame");
            }
        }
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
        secured: bool,
        lqi: u8,
    ) {
        tracing::info!("Rejoin request (secured: {secured}): {rejoin_request:#?}");

        let Some(source_ieee) = nwk_frame.nwk_header.source_ieee else {
            tracing::warn!("Rejoin request source EUI64 is missing");
            return;
        };

        // Spec 4.7.3.6: an unsecured rejoin re-delivers the network key encrypted
        // with the well-known key unless the device holds a unique link key. Reject
        // when it has neither, so the network key is never exposed to anyone who
        // knows the well-known key. Nobody authenticated this frame, so it is rejected
        // before it changes any state. A remote trust center holds the link keys and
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

        let device_type = match capability.device_type {
            NwkRejoinCapabilityInformationDeviceType::Router => NwkDeviceType::Router,
            NwkRejoinCapabilityInformationDeviceType::EndDevice => NwkDeviceType::EndDevice,
        };

        // Spec 3.6.1.6.1.3: known devices may always re-attach; new end device
        // children are admitted only while parent capacity remains. Routers are never
        // capped: they use us as the network entry point, not as a parent.
        let (already_known, at_capacity) = {
            let core = self.core();

            (
                core.nib.neighbors.contains(source_ieee),
                core.nib.neighbors.end_device_child_count()
                    >= usize::from(self.tunables.max_children()),
            )
        };

        if device_type == NwkDeviceType::EndDevice && !already_known && at_capacity {
            tracing::info!("Denying rejoin request from {source_ieee:?}, no child capacity left");
            self.send_rejoin_response(
                requested_nwk,
                source_ieee,
                Nwk(0xFFFF),
                Nwk802154AssociationStatus::PanAtCapacity,
                secured,
            );
            return;
        }

        // The device keeps its requested address unless it collides with another device
        let conflict = {
            let core = self.core();
            core.nib.address_map.claimed_by_other(
                core.nib.network_address,
                requested_nwk,
                source_ieee,
            )
        };

        let assigned_nwk = if conflict {
            self.allocate_network_address(source_ieee)
        } else {
            requested_nwk
        };

        tracing::info!("Device {source_ieee:?} is rejoining as {assigned_nwk:?}");

        // A poll the device sent while it had no neighbor entry queued a leave under
        // its short address, telling it to rejoin. It just did, and a poll extracts the
        // oldest frame first: a sleepy device would get that leave ahead of its rejoin
        // response and leave again. Only such leaves wait for a poll under a short
        // address (every other held frame waits under the EUI64). One meant for another
        // device claiming the same address is queued again on that device's next poll.
        self.drop_indirect_transactions(None, requested_nwk);

        self.update_nwk_eui64_mapping(assigned_nwk, source_ieee);

        // Spec 3.6.10.5: end device children start with the default keepalive
        // timeout; router children are not aged
        let device_timeout = (device_type == NwkDeviceType::EndDevice)
            .then(|| self.tunables.end_device_timeout_default().duration());

        self.core().nib.neighbors.upsert_child(
            neighbors::ChildDescriptor {
                eui64: source_ieee,
                network_address: assigned_nwk,
                device_type,
                rx_on_when_idle: capability.receiver_on_when_idle,
                device_timeout,
                // An unsecured rejoin is unauthenticated until the network key
                // is delivered
                relationship: if secured {
                    neighbors::Relationship::Child
                } else {
                    neighbors::Relationship::UnauthenticatedChild
                },
            },
            Some(lqi),
            self.core_now(),
            self.activity_params(),
        );

        // A new child deadline may precede everything the maintenance task knows
        self.maintenance_wake.notify_one();

        self.send_rejoin_response(
            requested_nwk,
            source_ieee,
            assigned_nwk,
            Nwk802154AssociationStatus::AssociationSuccessful,
            secured,
        );

        // The rejoin is reported to the trust center
        let status = if secured {
            ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin
        } else {
            ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin
        };
        match authorization {
            Authorization::Local => {
                let actions = self.report_child_join(assigned_nwk, source_ieee, status);
                if secured {
                    self.run_trust_center_actions(actions);
                } else {
                    // A trust center rejoin means the device no longer has the network
                    // key. The join is announced only once the key transport lands
                    let stack = self
                        .self_weak
                        .upgrade()
                        .expect("Unable to upgrade self reference");
                    self.push_tasklet(async move {
                        stack.carry_out_child_join(actions).await;
                    });
                }
            }
            // A remote trust center tunnels the key to us, and the join is announced once
            // it is relayed
            Authorization::Remote(trust_center) => {
                self.send_update_device(trust_center, assigned_nwk, source_ieee, status);
                if secured {
                    self.announce_join(assigned_nwk, source_ieee);
                }
            }
            Authorization::Distributed if secured => self.announce_join(assigned_nwk, source_ieee),
            Authorization::Distributed => {
                let stack = self
                    .self_weak
                    .upgrade()
                    .expect("Unable to upgrade self reference");
                self.push_tasklet(async move {
                    stack
                        .deliver_key_and_announce(assigned_nwk, source_ieee)
                        .await;
                });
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
