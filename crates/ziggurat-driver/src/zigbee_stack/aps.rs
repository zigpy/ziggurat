use crate::runtime::Runtime;
use ziggurat_ieee_802154::types::{Eui64, Nwk};
use ziggurat_ieee_802154::{TooLong, write_frame};
use ziggurat_zigbee::aps::asdu::AsduWriter;
use ziggurat_zigbee::aps::frame::{
    ApsAckFrame, ApsAckFrameControl, ApsCommandFrame, ApsCommandFrameCommand, ApsDataFrame,
    ApsDataHeader, ApsDeliveryMode, ApsFrameControl, ApsFrameType, ApsStandardKeyType, Asdu,
    EncryptedApsAckFrame, EncryptedApsCommandFrame, EncryptedApsDataFrame,
};
use ziggurat_zigbee::aps::security::AppliedKey;
use ziggurat_zigbee::nwk::frame::{
    BROADCAST_RX_ON_WHEN_IDLE, Nsdu, NwkFrame, NwkPayload, NwkRouteDiscovery,
};

use alloc::vec::Vec;
use core::time::Duration;
use ziggurat_phy::{RadioPhy, SecondaryPhy};
use ziggurat_zigbee::flat_map::Entry;
use ziggurat_zigbee::nwk::security::Authenticated;

use super::TrafficClass;
use super::{
    ApsAck, ApsAckData, ApsCounter, Broadcast, Confirm, EnqueueError, NwkSecurityMode,
    PersistedKey, RouteDirective, SendHandle, SendMode, TxPolicy, TxPriority, Unicast, ZigbeeCore,
    ZigbeeNotification, ZigbeeStack,
};

impl<P: RadioPhy, S: SecondaryPhy, R: Runtime> ZigbeeStack<P, S, R> {
    /// The EUI64 an inbound secured APS frame was encrypted by: the auxiliary header's
    /// extended source when present, otherwise resolved from the NWK frame (spec
    /// 4.4.1.2 step 2).
    fn aps_frame_source(
        &self,
        nwk_frame: &NwkFrame,
        extended_source: Option<Eui64>,
    ) -> Option<Eui64> {
        if let Some(eui64) = extended_source.or(nwk_frame.nwk_header.source_ieee) {
            return Some(eui64);
        }

        let nwk_source = nwk_frame.nwk_header.source;
        let eui64 = self.core().nib.address_map.eui64_for(nwk_source);

        if eui64.is_none() {
            tracing::warn!("Cannot resolve the EUI64 of {nwk_source:?} to decrypt an APS frame");
        }

        eui64
    }

    /// Decrypt an inbound APS-secured data frame, returning it along with the
    /// originator's EUI64.
    pub(super) fn decrypt_aps_data_frame(
        &self,
        nwk_frame: &NwkFrame,
        frame: &EncryptedApsDataFrame,
    ) -> Option<(ApsDataFrame, Eui64)> {
        let source = self.aps_frame_source(nwk_frame, frame.aux_header.extended_source)?;

        let mut guard = self.core();
        let core = &mut *guard;
        let network_key = core.nib.nwk_security.network_key();
        let unkeyed = ZigbeeCore::unkeyed_link_key(core.trust_center.as_ref(), source);

        let decrypted = core
            .aib
            .aps_security
            .decrypt_data(source, frame, &network_key, unkeyed);
        drop(guard);

        let (data, applied_key) = decrypted?;
        self.note_replay_floor(source, applied_key);
        Some((data, source))
    }

    /// Decrypt an inbound APS-secured acknowledgement.
    pub(super) fn decrypt_aps_ack_frame(
        &self,
        nwk_frame: &NwkFrame,
        frame: &EncryptedApsAckFrame,
    ) -> Option<ApsAckFrame> {
        let source = self.aps_frame_source(nwk_frame, frame.aux_header.extended_source)?;

        let mut guard = self.core();
        let core = &mut *guard;
        let network_key = core.nib.nwk_security.network_key();
        let unkeyed = ZigbeeCore::unkeyed_link_key(core.trust_center.as_ref(), source);

        let decrypted = core
            .aib
            .aps_security
            .decrypt_ack(source, frame, &network_key, unkeyed);
        drop(guard);

        let (ack, applied_key) = decrypted?;
        self.note_replay_floor(source, applied_key);
        Some(ack)
    }

    /// A frame under a device's own link key raised its replay floor: store it.
    pub(super) fn note_replay_floor(&self, source: Eui64, applied_key: AppliedKey) {
        if applied_key == AppliedKey::Device {
            self.mark_dirty(PersistedKey::LinkKey(source));
        }
    }

    /// Resolve an inbound APS ACK against the send waiting for it.
    pub(super) fn handle_aps_ack(&self, nwk_frame: &NwkFrame, ack: &ApsAckFrame) {
        let ack_data = ApsAckData::from_aps_ack(nwk_frame.nwk_header.source, ack);
        tracing::trace!("Received APS ack: {ack_data:?}");

        let mut core = self.core();
        core.sends.aps_ack_received(&ack_data);
        self.commit_sends(core);
    }

    /// Spec 2.2.8.4.2: record an inbound APS data frame and report whether it duplicates
    /// one seen within the rejection window. Duplicates are still ACKed so the sender
    /// stops retransmitting, but must not reach the application twice. Expired entries
    /// are swept on each call.
    pub(super) fn is_duplicate_aps_frame(&self, source: Nwk, counter: u8) -> bool {
        let now = self.core_now();
        let timeout = self.tunables.aps_duplicate_rejection_timeout();

        let mut table = self.state.aps_duplicates.lock();
        table.retain(|_, seen| now.saturating_duration_since(*seen) < timeout);

        match table.entry((source, counter)) {
            Entry::Occupied(mut slot) => {
                slot.insert(now);
                true
            }
            Entry::Vacant(slot) => {
                slot.insert(now);
                false
            }
        }
    }

    pub(super) fn handle_aps_ack_request(
        &self,
        aps_frame: &ApsDataFrame,
        nwk_frame: &NwkFrame,
        source_eui64: Option<Eui64>,
    ) {
        tracing::debug!("Sending back an APS ACK");

        // An ACK mirrors the security of the frame it acknowledges
        let secured = aps_frame.frame_control.security;

        let ack_frame = ApsAckFrame {
            frame_control: ApsAckFrameControl {
                frame_type: ApsFrameType::Ack,
                delivery_mode: ApsDeliveryMode::Unicast,
                ack_format: false,
                security: secured,
                ack_request: false,
                extended_header: false,
            },
            destination_endpoint: Some(aps_frame.source_endpoint),
            cluster_id: Some(aps_frame.cluster_id),
            profile_id: Some(aps_frame.profile_id),
            source_endpoint: aps_frame.destination_endpoint,
            counter: aps_frame.counter,
        };

        let payload = if secured {
            let Some(source_eui64) = source_eui64 else {
                tracing::warn!("Cannot send a secured APS ACK without the originator's EUI64");
                return;
            };

            let mut guard = self.core();
            let core = &mut *guard;
            let unkeyed = ZigbeeCore::unkeyed_link_key(core.trust_center.as_ref(), source_eui64);
            let encrypted = core
                .aib
                .aps_security
                .encrypt_ack(source_eui64, &ack_frame, unkeyed);
            drop(guard);

            let Some(encrypted) = encrypted else {
                tracing::warn!("No usable link key to secure an APS ACK for {source_eui64:?}");
                return;
            };

            self.reserve_aps_frame_counters();
            encrypted.to_bytes()
        } else {
            ack_frame.to_bytes()
        };

        // Send our ACK back to the sender
        let network_address = self.core().nib.network_address;
        let aps_ack_frame = self
            .nwk_data_frame(network_address, nwk_frame.nwk_header.source, payload)
            .with_discover_route(NwkRouteDiscovery::Enable);

        let send = Unicast {
            frame: aps_ack_frame,
            security: NwkSecurityMode::NetworkKey,
            mode: SendMode::Route(RouteDirective::StackDecides),
            policy: TxPolicy::STACK_CRITICAL,
            confirm: Confirm::OnHandoff,
        };
        if let Err(err) = self.send_unicast(send) {
            tracing::warn!("Failed to send APS ack: {err}");
        }
    }

    /// How long to wait for a device's APS ack once the next hop accepts the frame. Our
    /// own sleepy child accepts it at its poll, after the indirect hold. A sleepy device
    /// behind a router is still ahead of that router's hold.
    fn aps_ack_timeout(&self, destination: Nwk, sleepy_destination: bool) -> Duration {
        if sleepy_destination && self.sleepy_child_eui64(destination).is_none() {
            self.tunables.aps_ack_timeout() + self.tunables.transaction_persistence_time()
        } else {
            self.tunables.aps_ack_timeout()
        }
    }

    /// Send a unicast APS data frame, returning a [`SendHandle`] over its two stages and
    /// its APS counter.
    /// `Err` rejects at admission (malformed, rate limited) and no handle is returned. On `Ok`, `handed_off` resolves on next-hop acceptance and `delivered` on
    /// the end-to-end APS ack (for an ack send) or on that same acceptance (rule 4, for a
    /// no-ack send).
    ///
    /// `aps_counter` reuses an earlier send's counter, so a retry is dropped as a duplicate.
    ///
    /// `aps_security` requests APS encryption of the ASDU with the link key shared with
    /// that device (link keys are pairwise, so this is unicast-only).
    #[allow(clippy::too_many_arguments)]
    pub fn send_aps_unicast(
        &self,
        destination: Nwk,
        profile_id: u16,
        cluster_id: u16,
        src_ep: u8,
        dst_ep: u8,
        aps_ack: ApsAck,
        aps_counter: Option<ApsCounter>,
        radius: u8,
        data: Vec<u8>,
        aps_security: Option<Eui64>,
        sleepy_destination: bool,
        priority: TxPriority,
        route: RouteDirective,
    ) -> Result<(SendHandle, ApsCounter), EnqueueError> {
        self.send_aps_unicast_with(
            destination,
            profile_id,
            cluster_id,
            src_ep,
            dst_ep,
            aps_ack,
            aps_counter,
            radius,
            |asdu| asdu.writer().extend(&data),
            aps_security,
            sleepy_destination,
            priority,
            route,
        )
    }

    /// [`Self::send_aps_unicast`], with the ASDU written by `write` into the room the
    /// frame leaves. See [`AsduWriter`] for its two limits.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_aps_unicast_with(
        &self,
        destination: Nwk,
        profile_id: u16,
        cluster_id: u16,
        src_ep: u8,
        dst_ep: u8,
        aps_ack: ApsAck,
        aps_counter: Option<ApsCounter>,
        radius: u8,
        write: impl FnOnce(&mut AsduWriter) -> Result<(), TooLong>,
        aps_security: Option<Eui64>,
        sleepy_destination: bool,
        priority: TxPriority,
        route: RouteDirective,
    ) -> Result<(SendHandle, ApsCounter), EnqueueError> {
        let aps_seq = aps_counter.unwrap_or_else(|| self.next_aps_counter());

        let header = ApsDataHeader {
            frame_control: ApsFrameControl {
                frame_type: ApsFrameType::Data,
                delivery_mode: ApsDeliveryMode::Unicast,
                reserved1: 0b0,
                security: aps_security.is_some(),
                ack_request: aps_ack == ApsAck::Request,
                extended_header: false,
            },
            group_id: None,
            destination_endpoint: Some(dst_ep),
            cluster_id,
            profile_id,
            source_endpoint: src_ep,
            counter: aps_seq,
        };

        let network_address = self.core().nib.network_address;
        let mut nwk_frame = self
            .nwk_data_frame(network_address, destination, Nsdu::new())
            .with_discover_route(NwkRouteDiscovery::Enable)
            .with_requested_radius(radius);

        // The APS header, and the auxiliary header and MIC of APS security, come off
        // both limits of the NWK payload
        let (nsdu_limit, nsdu_fill) = self.spare_room(&nwk_frame);
        let aps_overhead = header.to_bytes().len()
            + match aps_security {
                Some(_) => self.core().aib.aps_security.data_overhead(),
                None => 0,
            };

        let mut asdu = Asdu::new();
        write(&mut AsduWriter::new(
            &mut asdu,
            nsdu_limit - aps_overhead,
            nsdu_fill - aps_overhead,
        ))
        .map_err(|TooLong| EnqueueError::PayloadTooLong)?;

        let aps_frame = header.into_frame(asdu);

        tracing::trace!("Prepared unicast APS frame: {aps_frame:?}");

        let aps_payload = if let Some(destination_eui64) = aps_security {
            let mut guard = self.core();
            let core = &mut *guard;
            let unkeyed =
                ZigbeeCore::unkeyed_link_key(core.trust_center.as_ref(), destination_eui64);
            let encrypted =
                core.aib
                    .aps_security
                    .encrypt_data(destination_eui64, &aps_frame, unkeyed);
            drop(guard);
            match encrypted {
                Some(encrypted) => {
                    self.reserve_aps_frame_counters();
                    write_frame(|writer| encrypted.serialize(writer))
                }
                None => return Err(EnqueueError::SecurityUnavailable),
            }
        } else {
            write_frame(|writer| aps_frame.serialize(writer))
        }
        .map_err(|TooLong| EnqueueError::PayloadTooLong)?;

        nwk_frame.payload = NwkPayload::Opaque(aps_payload);

        // With an APS ack, next-hop acceptance is the handoff and the ack arrival (or
        // its timeout, counted from the handoff) is the delivery. Without one, next-hop
        // acceptance is the whole verdict.
        let confirm = match aps_ack {
            ApsAck::Request => Confirm::ApsAck {
                // The end-to-end ack correlates on the swapped endpoints (our
                // destination is the acker's source, and vice-versa).
                ack: ApsAckData {
                    src: destination,
                    destination_endpoint: Some(src_ep),
                    cluster_id: Some(cluster_id),
                    profile_id: Some(profile_id),
                    source_endpoint: Some(dst_ep),
                    counter: aps_seq,
                },
                wait: self.aps_ack_timeout(destination, sleepy_destination),
            },
            ApsAck::None => Confirm::OnHandoff,
        };

        self.send_unicast(Unicast {
            frame: nwk_frame,
            security: NwkSecurityMode::NetworkKey,
            mode: SendMode::Route(route),
            policy: TxPolicy {
                priority,
                class: TrafficClass::Host,
            },
            confirm,
        })
        .map(|handle| (handle, aps_seq))
    }

    /// Send a broadcast APS data frame to a broadcast sink, returning a [`SendHandle`].
    /// `Err` rejects at admission; on `Ok`, `handed_off` resolves when the first copy
    /// reaches the air and `delivered` once the retransmissions end. A broadcast is
    /// never APS-secured nor end-to-end acked, and missing passive acks never fail it.
    #[allow(clippy::too_many_arguments)]
    pub fn send_aps_broadcast(
        &self,
        destination: Nwk,
        profile_id: u16,
        cluster_id: u16,
        src_ep: u8,
        dst_ep: u8,
        radius: u8,
        data: Vec<u8>,
        priority: TxPriority,
    ) -> Result<SendHandle, EnqueueError> {
        let asdu = Asdu::from_slice(&data).map_err(|_| EnqueueError::PayloadTooLong)?;

        let aps_frame = ApsDataFrame {
            frame_control: ApsFrameControl {
                frame_type: ApsFrameType::Data,
                delivery_mode: ApsDeliveryMode::Broadcast,
                reserved1: 0b0,
                security: false,
                ack_request: false,
                extended_header: false,
            },
            group_id: None,
            destination_endpoint: Some(dst_ep),
            cluster_id,
            profile_id,
            source_endpoint: src_ep,
            counter: self.next_aps_counter(),
            asdu,
        };

        tracing::trace!("Prepared broadcast APS frame: {aps_frame:?}");

        let aps_payload = write_frame(|writer| aps_frame.serialize(writer))
            .map_err(|TooLong| EnqueueError::PayloadTooLong)?;
        let network_address = self.core().nib.network_address;
        let nwk_frame = self
            .nwk_data_frame(network_address, destination, aps_payload)
            .with_discover_route(NwkRouteDiscovery::Enable)
            .with_requested_radius(radius);

        self.send_broadcast(Broadcast {
            frame: nwk_frame,
            security: NwkSecurityMode::NetworkKey,
            policy: TxPolicy {
                priority,
                class: TrafficClass::Host,
            },
        })
    }

    /// Send a groupcast (APS multicast) data frame, returning a [`SendHandle`]. The group
    /// lives only in the APS header; the NWK frame is broadcast to all rx-on-when-idle
    /// devices (spec 2.2.4.1.1.1), so it rides the broadcast machinery and, like a
    /// broadcast, it is delivered once its retransmissions end and it is never
    /// APS-secured or acked.
    #[allow(clippy::too_many_arguments)]
    pub fn send_aps_groupcast(
        &self,
        group_id: u16,
        profile_id: u16,
        cluster_id: u16,
        src_ep: u8,
        radius: u8,
        data: Vec<u8>,
        priority: TxPriority,
    ) -> Result<SendHandle, EnqueueError> {
        let asdu = Asdu::from_slice(&data).map_err(|_| EnqueueError::PayloadTooLong)?;

        let aps_frame = ApsDataFrame {
            frame_control: ApsFrameControl {
                frame_type: ApsFrameType::Data,
                delivery_mode: ApsDeliveryMode::Multicast,
                reserved1: 0b0,
                security: false,
                ack_request: false,
                extended_header: false,
            },
            group_id: Some(group_id),
            destination_endpoint: None,
            cluster_id,
            profile_id,
            source_endpoint: src_ep,
            counter: self.next_aps_counter(),
            asdu,
        };

        tracing::trace!("Prepared group broadcast APS frame: {aps_frame:?}");

        let aps_payload = write_frame(|writer| aps_frame.serialize(writer))
            .map_err(|TooLong| EnqueueError::PayloadTooLong)?;
        let network_address = self.core().nib.network_address;
        let nwk_frame = self
            .nwk_data_frame(network_address, BROADCAST_RX_ON_WHEN_IDLE, aps_payload)
            .with_discover_route(NwkRouteDiscovery::Enable)
            .with_requested_radius(radius);

        self.send_broadcast(Broadcast {
            frame: nwk_frame,
            security: NwkSecurityMode::NetworkKey,
            policy: TxPolicy {
                priority,
                class: TrafficClass::Host,
            },
        })
    }

    pub fn handle_encrypted_aps_command_frame(
        &self,
        nwk_frame: &NwkFrame,
        authenticated: &Authenticated,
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
                self.note_replay_floor(extended_source, applied_key);
                self.handle_aps_command_frame(
                    nwk_frame,
                    authenticated,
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
        authenticated: &Authenticated,
        command_frame: &ApsCommandFrame,
        aps_source_ieee: Option<Eui64>,
        // Which key decrypted this command, when it was APS-secured.
        applied_key: Option<AppliedKey>,
    ) {
        let source = nwk_frame.nwk_header.source;
        let is_trust_center = self.is_trust_center(&self.core());

        match &command_frame.command {
            ApsCommandFrameCommand::TransportKey(cmd)
                if cmd.standard_key_type == ApsStandardKeyType::TrustCenterLinkKey
                    && !is_trust_center =>
            {
                self.handle_trust_center_link_key(cmd, aps_source_ieee, applied_key);
            }
            ApsCommandFrameCommand::TransportKey(cmd) => {
                tracing::warn!("Ignoring transport key from {source:?}: {cmd:?}");
            }
            ApsCommandFrameCommand::UpdateDevice(cmd) => {
                if is_trust_center {
                    self.handle_update_device(
                        nwk_frame,
                        authenticated,
                        cmd,
                        aps_source_ieee.is_some(),
                    );
                } else {
                    tracing::debug!("Ignoring update-device from {source:?}: not the trust center");
                }
            }
            ApsCommandFrameCommand::RemoveDevice(cmd) => {
                self.handle_remove_device(source, cmd, aps_source_ieee, applied_key);
            }
            ApsCommandFrameCommand::RequestKey(cmd) => {
                if is_trust_center {
                    self.handle_request_key(
                        nwk_frame,
                        authenticated,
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
                self.handle_tunnel(nwk_frame, cmd, command_frame.frame_control.security);
            }
            ApsCommandFrameCommand::VerifyKey(cmd) => {
                if is_trust_center {
                    self.handle_verify_key(nwk_frame, authenticated, cmd);
                } else {
                    tracing::debug!("Ignoring verify-key from {source:?}: not the trust center");
                }
            }
            ApsCommandFrameCommand::ConfirmKey(cmd) => {
                if is_trust_center {
                    tracing::warn!("Ignoring confirm key from {source:?}: {cmd:?}");
                } else {
                    self.handle_confirm_key(cmd, aps_source_ieee, applied_key);
                }
            }
        }
    }
}
