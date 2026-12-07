//! The only code that reads frames which passed no NWK security processing.
//!
//! Those are MAC commands, beacons, NWK frames sent without security, and GPDFs. Anyone
//! in radio range can send them. They may change only what needs no proof of
//! authentication: the unauthenticated children, the frames waiting for a poll, and our
//! own rejoin. Every other state change takes an `Authenticated` proof, which only
//! decryption creates.

use core::sync::atomic::Ordering as AtomicOrdering;

use abstract_bits::AbstractBits;
use arbitrary_int::prelude::*;
use ziggurat_ieee_802154::commands::{
    AssociationRequestDeviceType, Ieee802154AssociationRequestCommand,
};
use ziggurat_ieee_802154::types::{Nwk, PanId};
use ziggurat_ieee_802154::{
    Ieee802154Address, Ieee802154AssociationStatus, Ieee802154BeaconFrame, Ieee802154CommandFrame,
    Ieee802154DataFrame, Ieee802154Frame,
};
use ziggurat_phy::RadioPhy;
use ziggurat_zigbee::aps::frame::{
    ApsCommandFrameCommand, ApsFrame, ApsStandardKeyType, ApsTransportKeyDescriptor,
    ApsUpdateDeviceStatus, parse_aps_frame,
};
use ziggurat_zigbee::aps::security::AppliedKey;
use ziggurat_zigbee::beacon::ZigbeeBeacon;
use ziggurat_zigbee::nwk::NwkDeviceType;
use ziggurat_zigbee::nwk::commands::NwkCommand;
use ziggurat_zigbee::nwk::frame::{NwkFrame, NwkPayload, NwkSecurityHeaderKeyId};

use super::{NetworkBeacon, ZigbeeCore, ZigbeeNotification, ZigbeeStack};
use crate::runtime::Runtime;

/// A frame that passed no NWK security processing. Only this module reads it.
pub struct Unauthenticated<T>(T);

impl<T> Unauthenticated<T> {
    pub(super) const fn new(frame: T) -> Self {
        Self(frame)
    }
}

impl<P: RadioPhy, R: Runtime> ZigbeeStack<P, R> {
    /// `acked_frame_pending` is the frame-pending bit the radio put in its ACK to this
    /// frame.
    pub(super) fn handle_mac_command(
        &self,
        frame: Unauthenticated<&Ieee802154CommandFrame>,
        acked_frame_pending: bool,
    ) {
        let command_frame = frame.0;

        // Off the network, we answer no MAC command
        if !self.on_network() {
            return;
        }

        // Not every radio filters by address. Without this check, a data poll sent to a
        // parent in another PAN looks like a poll from an unknown child of ours.
        let (pan_id, network_address) = {
            let core = self.core();
            (core.nib.pan_id, core.nib.network_address)
        };

        match command_frame.header.dest_pan_id {
            Some(dest_pan_id) if dest_pan_id == pan_id || dest_pan_id == PanId(0xFFFF) => {}
            dest_pan_id => {
                tracing::trace!(
                    "Ignoring command frame, destination PAN ID {dest_pan_id:?} is not ours"
                );
                return;
            }
        }

        match command_frame.header.dest_address {
            Some(Ieee802154Address::Nwk(nwk)) if nwk == network_address || nwk == Nwk(0xFFFF) => {}
            Some(Ieee802154Address::Eui64(eui64)) if eui64 == self.state.ieee_address => {}
            dest_address => {
                tracing::trace!("Ignoring command frame, destination {dest_address:?} is not us");
                return;
            }
        }

        tracing::debug!(
            "Received 802.15.4 command frame: {:?}",
            command_frame.command_payload.command_id()
        );

        match &command_frame.command_payload {
            ziggurat_ieee_802154::Ieee802154CommandPayload::BeaconRequest(_) => {
                let spam = self.tunables.hack_beacon_spam_duration();
                if spam.is_zero() || !self.permitting_joins() {
                    self.send_802154_beacon();
                } else {
                    // Open/extend the spray window and let the beacon-spam reactor drive
                    // the cadence, so a storm of requests can't exceed one beacon per
                    // BEACON_SPAM_INTERVAL.
                    self.core().beacon_spam_until = Some(self.core_now() + spam);
                    self.beacon_spam_wake.notify_one();
                }
            }
            ziggurat_ieee_802154::Ieee802154CommandPayload::AssociationRequest(
                ieee802154_association_request_command,
            ) => {
                // Accepted only while we permit joining
                self.process_802154_association_request(
                    command_frame,
                    ieee802154_association_request_command,
                );
            }
            ziggurat_ieee_802154::Ieee802154CommandPayload::DataRequest(_) => {
                self.handle_data_request(command_frame, acked_frame_pending);
            }
            _ => {
                // Unsupported command frame
            }
        }
    }

    #[allow(clippy::significant_drop_tightening)]
    fn process_802154_association_request(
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

        // Joiners retry association requests if they miss our response, so a retry gets
        // the address of the first attempt
        let short_address = self.allocate_network_address(source_eui64);

        if !self.insert_unauthenticated_child(
            source_eui64,
            short_address,
            device_type,
            request.receive_on_when_idle,
            ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin,
        ) {
            tracing::info!("Denying association request from {source_eui64:?}: too many joins");
            self.queue_association_response(
                source_eui64,
                Nwk(0xFFFF),
                Ieee802154AssociationStatus::PanAtCapacity,
            );
            return;
        }
        tracing::info!("Device {source_eui64:?} is joining as {short_address:?}");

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

    /// 802.15.4 spec 6.7.3: a MAC Data Request extracts the oldest frame awaiting the
    /// polling device. The poll doubles as the child keepalive (spec 3.6.10.4).
    /// `acked_frame_pending` is the frame-pending bit the radio put in its ACK to the
    /// poll.
    fn handle_data_request(
        &self,
        command_frame: &Ieee802154CommandFrame,
        acked_frame_pending: bool,
    ) {
        // Polls during association use extended addressing (the device has no short
        // address yet); joined children poll with their short address
        let poll_source = command_frame.header.src_address;

        let (source_eui64, source_nwk) = match poll_source {
            Some(Ieee802154Address::Eui64(eui64)) => {
                let nwk = self.core().nib.poll_short_address(eui64);

                (Some(eui64), nwk)
            }
            Some(Ieee802154Address::Nwk(nwk)) => {
                let eui64 = self.core().nib.poll_source_eui64(nwk);

                (eui64, Some(nwk))
            }
            _ => return,
        };

        // Spec 3.6.10.4: a poll from a known device refreshes its keepalive deadline. A
        // device attaching to us is known too: it polls for its network key.
        let now = self.core_now();
        let mut core = self.core();
        let child = core
            .nib
            .neighbors
            .refresh_child_timeout(source_eui64, source_nwk, now);
        let unauthenticated = source_eui64
            .is_some_and(|eui64| core.nib.unauthenticated_children.child(eui64).is_some());
        drop(core);
        let known_device = child || unauthenticated;

        // A device acked with frame-pending=0 is already asleep again; its frames wait
        // for the next poll
        let delivered = acked_frame_pending && {
            let mut core = self.core();
            let queued = core.sends.poll(source_eui64, source_nwk, now);
            self.commit_sends(core);
            queued
        };

        if delivered {
            tracing::debug!("Delivering queued indirect frame to {poll_source:?}");
        }

        // Spec 3.6.10.4: polls from devices without a neighbor table entry are
        // answered with an indirectly delivered leave, steering the stale child
        // toward a rejoin
        if !known_device
            && !delivered
            && let Some(nwk) = source_nwk
        {
            self.queue_leave_for_stale_child(nwk);
        }
    }

    /// Decode a received beacon and, if a network scan is in flight, collect it into
    /// the scan's outbox for the collector to drain. Beacons received outside a scan
    /// are dropped.
    pub(super) fn handle_beacon(
        &self,
        frame: Unauthenticated<&Ieee802154BeaconFrame>,
        channel: u8,
        lqi: u8,
        rssi: i8,
    ) {
        let beacon = frame.0;

        // Skip the decode entirely when no scan is collecting.
        if !self.scan_active.load(AtomicOrdering::Relaxed) {
            return;
        }
        self.scan_beacon_frames
            .fetch_add(1, AtomicOrdering::Relaxed);

        let payload = match ZigbeeBeacon::from_abstract_bytes(&beacon.beacon_payload) {
            Ok(payload) => payload,
            Err(e) => {
                tracing::debug!("Ignoring non-Zigbee beacon: {e:?}");
                return;
            }
        };

        let source = match beacon.header.src_address {
            Some(Ieee802154Address::Nwk(nwk)) => Some(nwk),
            Some(Ieee802154Address::Eui64(_)) | None => None,
        };
        let Some(pan_id) = beacon.header.src_pan_id else {
            return;
        };

        let network_beacon = NetworkBeacon {
            channel,
            source,
            pan_id,
            extended_pan_id: payload.extended_pan_id,
            permit_joining: beacon.superframe_specification.association_permit,
            stack_profile: payload.stack_profile.value(),
            protocol_version: payload.protocol_version.value(),
            router_capacity: payload.router_capacity,
            end_device_capacity: payload.end_device_capacity,
            device_depth: payload.device_depth.value(),
            update_id: payload.update_id,
            lqi,
            rssi,
        };

        self.scan_beacons.lock().push_back(network_beacon);
        self.scan_beacon_wake.notify_one();
    }

    /// A beacon, for the scans of our rejoin.
    pub(super) fn handle_rejoin_beacon(
        &self,
        frame: Unauthenticated<&Ieee802154Frame<&[u8]>>,
        channel: u8,
        lqi: u8,
    ) {
        let frame = frame.0;

        if let Some(active) = self.core().rejoin.as_mut() {
            active.rejoin.handle_frame(frame, channel, lqi);
        }
    }

    /// Process the rare NWK frames that arrive without encryption: a trust center rejoin
    /// request from a device that lost the network key, and during our own trust center
    /// rejoin, the rejoin response and the network key.
    pub(super) fn handle_unsecured_nwk_frame(&self, frame: Unauthenticated<&NwkFrame>, lqi: u8) {
        let nwk_frame = frame.0;

        let rejoining = self.core().rejoin.is_some();
        match &nwk_frame.payload {
            // Off the network, we are no parent
            NwkPayload::Command(NwkCommand::RejoinRequest(cmd)) if self.on_network() => {
                self.handle_rejoin_request(nwk_frame, cmd.clone(), None, lqi);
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

    /// Spec 4.6.3.3: after a trust center rejoin, the trust center sends the network key
    /// unsecured at the NWK layer, encrypted with the key-transport key of our link key
    /// with it. Only our verified link key counts, never the well-known one.
    fn handle_rejoin_network_key(&self, aps_payload: &[u8]) {
        let Ok(ApsFrame::EncryptedCommand(encrypted)) = parse_aps_frame(aps_payload) else {
            return;
        };

        let mut guard = self.core();
        let core = &mut *guard;
        let trust_center = core.aib.trust_center_address;
        if encrypted.aux_header.security_control.key_id != NwkSecurityHeaderKeyId::KeyTransportKey
            || encrypted.aux_header.extended_source != Some(trust_center)
        {
            return;
        }

        let network_key = core.nib.nwk_security.network_key();
        let unkeyed = ZigbeeCore::unkeyed_link_key(core.trust_center.as_ref(), trust_center);
        let Some((command_frame, applied_key)) =
            core.aib
                .aps_security
                .decrypt_command(trust_center, &encrypted, &network_key, unkeyed)
        else {
            tracing::warn!("Could not decrypt a key transport from the trust center");
            return;
        };
        if applied_key != AppliedKey::Device {
            return;
        }

        let ApsCommandFrameCommand::TransportKey(transport_key) = command_frame.command else {
            return;
        };
        let ApsTransportKeyDescriptor::NetworkKey(descriptor) = transport_key.key_descriptor else {
            return;
        };
        if transport_key.standard_key_type != ApsStandardKeyType::StandardNetworkKey
            || descriptor.destination_address != self.state.ieee_address
            || descriptor.source_address != trust_center
        {
            return;
        }

        // The rejoin may have ended since the caller checked
        let Some(active) = core.rejoin.as_mut() else {
            return;
        };
        active
            .rejoin
            .handle_network_key(descriptor.key, descriptor.sequence_number);
        drop(guard);
        self.rejoin_wake.notify_one();
    }

    pub(super) fn handle_gpdf(
        &self,
        frame: Unauthenticated<&Ieee802154DataFrame<&[u8]>>,
        pan_id: PanId,
        lqi: u8,
        rssi: i8,
        timestamp_us: u64,
    ) {
        let data_frame = frame.0;

        // A GPD is not part of the PAN and usually sends to the broadcast PAN ID
        // (GP A.1.4.1.1)
        match data_frame.header.dest_pan_id {
            Some(dest_pan_id) if dest_pan_id == pan_id || dest_pan_id == PanId(0xFFFF) => (),
            dest_pan_id => {
                tracing::debug!("Ignoring GPDF, destination PAN ID {dest_pan_id:?} is not ours");
                return;
            }
        }

        let Some(mac_sequence_number) = data_frame.header.sequence_number else {
            tracing::debug!("Ignoring GPDF, MAC sequence number is suppressed");
            return;
        };

        // Only an IEEE source identifies the GPD, for ApplicationID 0b010 (GP A.1.4.1.1)
        let source_ieee = match data_frame.header.src_address {
            Some(Ieee802154Address::Eui64(eui64)) => Some(eui64),
            _ => None,
        };

        self.answer_gpdf(data_frame.payload, source_ieee, timestamp_us);

        self.push_notification(ZigbeeNotification::ReceivedGpdf {
            mac_sequence_number,
            source_ieee,
            lqi,
            rssi,
            data: data_frame.payload.to_vec(),
        });
    }
}
