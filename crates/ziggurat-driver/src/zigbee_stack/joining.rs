use super::TrafficClass;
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
use ziggurat_ieee_802154::types::{Eui64, Key, Nwk};
use ziggurat_zigbee::aps::frame::{
    ApsCommandFrame, ApsCommandFrameCommand, ApsDeliveryMode, ApsFrameControl, ApsFrameType,
    ApsNetworkKeyDescriptor, ApsStandardKeyType, ApsTransportKeyCommandFrame,
    ApsTransportKeyDescriptor, EncryptedApsCommandFrame,
};
use ziggurat_zigbee::aps::security::AppliedKey;
use ziggurat_zigbee::nwk::frame::{
    BROADCAST_RX_ON_WHEN_IDLE, Nsdu, NwkFrame, NwkPayload, NwkSecurityHeaderKeyId,
};

use core::time::Duration;
use ziggurat_zigbee::nwk::commands::{
    Nwk802154AssociationStatus, NwkCommand, NwkEndDeviceTimeoutRequestCommand,
    NwkEndDeviceTimeoutResponseCommand, NwkEndDeviceTimeoutResponseStatus, NwkLeaveCommand,
    NwkNetworkStatus, NwkNetworkStatusCommand, NwkRejoinCapabilityInformationDeviceType,
    NwkRejoinRequestCommand, NwkRejoinResponseCommand,
};

use super::{
    AddrConflictSource, Broadcast, Confirm, DeviceLeaveReason, Frame, JoinKind, NwkDeviceType,
    NwkSecurityMode, RadioPhy, SendHandle, SendMode, TxPolicy, TxPriority, Unicast, ZigbeeCore,
    ZigbeeNotification, ZigbeeStack, neighbors,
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

        self.begin_join(source_eui64);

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
    /// address; the network key follows; the join is announced once the key transport
    /// lands.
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

        self.deliver_key_and_announce(short_address, eui64, JoinKind::New)
            .await;
    }

    /// Deliver the network key and, once the transport lands, announce the join. The
    /// shared tail of the association and unsecured-rejoin flows.
    async fn deliver_key_and_announce(&self, nwk: Nwk, eui64: Eui64, join_kind: JoinKind) {
        let Some(key_transport) = self.send_network_key(nwk, eui64, join_kind) else {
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
    fn announce_join(&self, nwk: Nwk, eui64: Eui64) {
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

    fn generate_unused_network_address(&self) -> Nwk {
        let core = self.core();

        core.nib.address_map.generate_unused(
            core.nib.network_address,
            &core.nib.neighbors,
            core::iter::repeat_with(|| Nwk(crate::rng::random_u16::<R>())),
        )
    }

    /// Spec 3.6.1.10.5: two devices use the same network address. The network is
    /// notified unless we learned of the conflict from such a notification; end
    /// device children are moved to a fresh address; routers resolve on their own.
    pub(super) fn handle_address_conflict(&self, address: Nwk, source: AddrConflictSource) {
        // Spec 3.6.1.10.5: a locally detected conflict is reported to the network with
        // a jittered Network Status broadcast
        let now = self.core_now();
        let window = self.tunables.broadcast_delivery_time();
        let report_jitter = self.broadcast_jitter();

        let is_new =
            self.core()
                .address_conflicts
                .detect(address, source, now, window, report_jitter);

        if !is_new {
            return;
        }

        tracing::warn!("Address conflict detected on {address:?}");

        if source == AddrConflictSource::Local {
            self.address_conflict_wake.notify_one();
        }

        let network_address = self.core().nib.network_address;
        if address == network_address {
            // A coordinator never changes its address (spec 3.6.1.10.5); the
            // notification tells the conflicting device to move
            tracing::error!("Another device is using our own network address");
            return;
        }

        if let Some(child_eui64) = self.end_device_child_eui64(address) {
            self.reassign_child_address(child_eui64, address);
            return;
        }

        // Routers resolve their own conflicts after hearing the notification. Until
        // one announces itself we cannot tell which device a frame to the address
        // would reach, so sends held for it fail
        let mut core = self.core();
        core.nib.address_map.forget_address(address);
        self.forget_nwk_state_in(core, address);
    }

    /// The address-conflict report reactor: a single long-lived task owning the
    /// jittered Network Status broadcasts (spec 3.6.1.10.5). Sleeps to the earliest
    /// owed report, then sends every due report another device hasn't already made.
    pub(super) async fn address_conflict_task(&self) {
        loop {
            let next_report = self.core().address_conflicts.next_report();

            match next_report {
                Some(deadline) => {
                    let _ = self
                        .timeout_at_core(deadline, self.address_conflict_wake.notified())
                        .await;
                }
                None => self.address_conflict_wake.notified().await,
            }

            self.drive_conflict_reports();
        }
    }

    /// One reactor pass: broadcast every due report, unless another device's report
    /// arrived during the jitter window.
    fn drive_conflict_reports(&self) {
        let now = self.core_now();
        let (network_address, due) = {
            let mut core = self.core();
            let due = core.address_conflicts.take_due_reports(now);
            (core.nib.network_address, due)
        };

        for address in due {
            let conflict_frame = self.nwk_command_frame(
                network_address,
                BROADCAST_RX_ON_WHEN_IDLE,
                NwkCommand::NetworkStatus(NwkNetworkStatusCommand {
                    status_code: NwkNetworkStatus::AddressConflict,
                    network_address: address,
                }),
            );

            // The retransmit reactor owns the rebroadcasts; the jitter was applied by
            // the report deadline, and the cancel-if-already-reported check above.
            if let Err(err) = self.send_broadcast(Broadcast {
                frame: conflict_frame,
                security: NwkSecurityMode::NetworkKey,
                policy: TxPolicy {
                    priority: TxPriority::UserNormal,
                    class: TrafficClass::Critical,
                },
            }) {
                tracing::warn!("Failed to broadcast address conflict report: {err}");
            }
        }
    }

    /// Spec 3.6.1.10.5: pick a new address for an end device child caught in an
    /// address conflict, delivered with an unsolicited, encrypted rejoin response
    /// (indirectly for a sleepy child, so it arrives on its next keepalive poll).
    /// All local state keeps the old address until the child confirms the change
    /// with a device announcement.
    fn reassign_child_address(&self, eui64: Eui64, old_address: Nwk) {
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

    fn build_802154_association_response<Payload>(
        &self,
        destination_eui64: Eui64,
        short_address: Nwk,
        association_status: Ieee802154AssociationStatus,
    ) -> Ieee802154Frame<Payload> {
        let (sequence_number, pan_id) = {
            let core = self.core();
            (core.mac.ieee802154_sequence_number, core.mac.pan_id)
        };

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

    /// Reset a joining device's link key state, through the trust center.
    fn begin_join(&self, ieee: Eui64) {
        let mut guard = self.core();
        let core = &mut *guard;
        let action = core
            .trust_center
            .as_mut()
            .expect("only the trust center admits joining devices")
            .begin_join(&mut core.aib.aps_security, ieee);
        drop(guard);

        self.run_trust_center_actions(action);
    }

    /// The link key the network key goes out under: the trust center's choice. Without
    /// one, a device's stored key, otherwise the well-known one.
    #[allow(clippy::option_if_let_else)]
    fn link_key_for_network_key(&self, eui64: Eui64, join_kind: JoinKind) -> Key {
        let core = self.core();
        match &core.trust_center {
            Some(trust_center) => {
                trust_center.link_key_for_network_key(&core.aib.aps_security, eui64, join_kind)
            }
            None => {
                let unkeyed = ZigbeeCore::unkeyed_link_key(None, eui64);
                core.aib.aps_security.link_key(eui64, unkeyed).0
            }
        }
    }

    /// Build the APS Transport Key command that delivers the network key to a device,
    /// encrypted with the key-transport key derived from `link_key`.
    pub(super) fn build_encrypted_network_key_transport(
        &self,
        destination_eui64: Eui64,
        link_key: &Key,
    ) -> Nsdu {
        let (network_key, key_seq_number) = {
            let core = self.core();

            (
                core.nib.nwk_security.network_key(),
                core.nib.nwk_security.key_seq_number(),
            )
        };

        let transport_key_command = ApsCommandFrame {
            frame_control: ApsFrameControl {
                frame_type: ApsFrameType::Command,
                delivery_mode: ApsDeliveryMode::Unicast,
                reserved1: 0b0,
                security: true,
                ack_request: false,
                extended_header: false,
            },
            counter: self.next_aps_counter(),
            command: ApsCommandFrameCommand::TransportKey(ApsTransportKeyCommandFrame {
                standard_key_type: ApsStandardKeyType::StandardNetworkKey,
                key_descriptor: ApsTransportKeyDescriptor::NetworkKey(ApsNetworkKeyDescriptor {
                    key: network_key,
                    sequence_number: key_seq_number,
                    destination_address: destination_eui64,
                    source_address: self.state.ieee_address,
                }),
            }),
        };

        let encrypted = self
            .core()
            .aib
            .aps_security
            .encrypt_command_with_link_key(
                link_key,
                NwkSecurityHeaderKeyId::KeyTransportKey,
                &transport_key_command,
            )
            .to_bytes();

        self.persist_aps_frame_counter();
        encrypted
    }

    /// Zigbee spec 4.6.3.2: deliver the network key to a joining device. The NWK frame
    /// is unsecured; the APS command is encrypted with the key-transport key derived
    /// from the joiner's link key. `None` when the send is rejected at enqueue.
    fn send_network_key(
        &self,
        destination: Nwk,
        destination_eui64: Eui64,
        join_kind: JoinKind,
    ) -> Option<SendHandle> {
        let link_key = self.link_key_for_network_key(destination_eui64, join_kind);
        let encrypted_command =
            self.build_encrypted_network_key_transport(destination_eui64, &link_key);

        let network_address = self.core().nib.network_address;
        let nwk_frame = self
            .nwk_data_frame(network_address, destination, encrypted_command)
            .unsecured();

        // A direct one-hop unicast without an APS ack: next-hop acceptance is the
        // delivery verdict.
        let sent = self.send_unicast(Unicast {
            frame: nwk_frame,
            security: NwkSecurityMode::Unsecured,
            mode: SendMode::Direct,
            policy: TxPolicy::STACK_CRITICAL,
            confirm: Confirm::OnHandoff,
        });

        match sent {
            Ok(handle) => Some(handle),
            Err(err) => {
                tracing::warn!(
                    "Failed to send network key transport to {destination_eui64:?}: {err}"
                );
                None
            }
        }
    }

    pub fn handle_encrypted_aps_command_frame(
        &self,
        nwk_frame: &NwkFrame,
        encrypted_command_frame: &EncryptedApsCommandFrame,
    ) {
        let Some(extended_source) = encrypted_command_frame.aux_header.extended_source else {
            tracing::warn!("APS command frames without an extended nonce are not supported");
            return;
        };

        let mut guard = self.core();
        let core = &mut *guard;
        let network_key = core.nib.nwk_security.network_key();
        let unkeyed = ZigbeeCore::unkeyed_link_key(core.trust_center.as_ref(), extended_source);

        let decrypted = core.aib.aps_security.decrypt_command(
            extended_source,
            encrypted_command_frame,
            &network_key,
            unkeyed,
        );
        drop(guard);

        match decrypted {
            Some((command_frame, applied_key)) => {
                tracing::debug!("Decrypted APS command frame: {command_frame:?}");
                self.handle_aps_command_frame(
                    nwk_frame,
                    &command_frame,
                    Some(extended_source),
                    Some(applied_key),
                );
            }
            None => {
                tracing::warn!(
                    "Failed to decrypt APS command frame from {:?} (EUI {:?})",
                    nwk_frame.nwk_header.source,
                    extended_source
                );
                self.push_notification(ZigbeeNotification::ApsDecryptionFailure {
                    source: nwk_frame.nwk_header.source,
                    source_ieee: extended_source,
                    frame_counter: encrypted_command_frame.aux_header.frame_counter,
                    key_id: encrypted_command_frame.aux_header.security_control.key_id,
                });
            }
        }
    }

    pub fn handle_aps_command_frame(
        &self,
        nwk_frame: &NwkFrame,
        command_frame: &ApsCommandFrame,
        aps_source_ieee: Option<Eui64>,
        // Which key decrypted this command, when it was APS-secured.
        applied_key: Option<AppliedKey>,
    ) {
        let source = nwk_frame.nwk_header.source;
        let is_trust_center = self.is_trust_center(&self.core());

        match &command_frame.command {
            ApsCommandFrameCommand::TransportKey(cmd) => {
                tracing::warn!("Ignoring transport key from {source:?}: {cmd:?}");
            }
            ApsCommandFrameCommand::UpdateDevice(cmd) => {
                if is_trust_center {
                    self.handle_update_device(nwk_frame, cmd, aps_source_ieee.is_some());
                } else {
                    tracing::debug!("Ignoring update-device from {source:?}: not the trust center");
                }
            }
            ApsCommandFrameCommand::RemoveDevice(cmd) => {
                tracing::warn!("Remove device from {source:?} is not yet handled: {cmd:?}");
            }
            ApsCommandFrameCommand::RequestKey(cmd) => {
                if is_trust_center {
                    self.handle_request_key(
                        nwk_frame,
                        command_frame,
                        cmd,
                        aps_source_ieee,
                        applied_key,
                    );
                } else {
                    tracing::debug!("Ignoring request-key from {source:?}: not the trust center");
                }
            }
            ApsCommandFrameCommand::SwitchKey(cmd) => {
                tracing::warn!("Ignoring switch key from {source:?}: {cmd:?}");
            }
            ApsCommandFrameCommand::Tunnel(cmd) => {
                tracing::warn!("Tunnel command from {source:?} is not yet handled: {cmd:?}");
            }
            ApsCommandFrameCommand::VerifyKey(cmd) => {
                if is_trust_center {
                    self.handle_verify_key(nwk_frame, cmd);
                } else {
                    tracing::debug!("Ignoring verify-key from {source:?}: not the trust center");
                }
            }
            ApsCommandFrameCommand::ConfirmKey(cmd) => {
                tracing::warn!("Ignoring confirm key from {source:?}: {cmd:?}");
            }
        }
    }

    /// Process the rare NWK frames that arrive without encryption. The only one we
    /// accept is a trust center rejoin request from a device that lost the network key.
    pub(super) fn handle_unsecured_nwk_frame(&self, nwk_frame: &NwkFrame) {
        match &nwk_frame.payload {
            NwkPayload::Command(NwkCommand::RejoinRequest(cmd)) => {
                self.handle_rejoin_request(nwk_frame, cmd.clone(), false);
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
        // before it changes any state.
        if !secured && !self.may_rejoin_unsecured(source_ieee) {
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

        // A trust center rejoin means the device no longer has the network key
        if !secured {
            // The join is announced only once the key transport lands
            let stack = self
                .self_weak
                .upgrade()
                .expect("Unable to upgrade self reference");

            self.push_tasklet(async move {
                stack
                    .deliver_key_and_announce(assigned_nwk, source_ieee, JoinKind::Rejoin)
                    .await;
            });
        } else {
            self.announce_join(assigned_nwk, source_ieee);
        }
    }

    /// Zigbee spec 3.4.7: the response is secured exactly like the request it answers,
    /// and is sent to the address the device used in its request.
    fn send_rejoin_response(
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

    /// Zigbee spec 3.6.1.10.3: a device announces that it is leaving the network, or
    /// asks us to leave (which a coordinator ignores).
    pub(super) fn handle_leave(&self, nwk_frame: &NwkFrame, leave_cmd: NwkLeaveCommand) {
        let source = nwk_frame.nwk_header.source;

        if leave_cmd.request {
            // Spec 3.6.1.10.3.1: coordinators drop leave requests
            tracing::warn!("Ignoring leave request from {source:?}: {leave_cmd:?}");
            return;
        }

        tracing::info!(
            "Device {source:?} is leaving the network (rejoin: {})",
            leave_cmd.rejoin
        );

        let source_ieee = nwk_frame
            .nwk_header
            .source_ieee
            .or_else(|| self.core().nib.address_map.eui64_for(source));

        if let Some(source_ieee) = source_ieee {
            self.core().nib.neighbors.remove(source_ieee);
        }

        // The address map entry and any negotiated link key are kept around so that the
        // device can rejoin later
        self.drop_indirect_transactions(source_ieee, source);
        self.forget_nwk_state(source);

        self.push_notification(ZigbeeNotification::DeviceLeft {
            nwk: source,
            ieee: source_ieee,
            reason: DeviceLeaveReason::Announced {
                rejoin: leave_cmd.rejoin,
            },
        });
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
}
