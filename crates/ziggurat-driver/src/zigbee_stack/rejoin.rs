//! Runs our rejoin of the network ([`Rejoin`], BDB 10.1) in the running stack: programs
//! the radio and sends what it decides, feeds it beacons, rejoin responses and the
//! network key, and applies the identity it ends with.

use alloc::vec::Vec;
use core::sync::atomic::Ordering as AtomicOrdering;
use core::time::Duration;

use ziggurat_ieee_802154::types::{Nwk, PanId};
use ziggurat_ieee_802154::{
    Ieee802154Address, Ieee802154AddressingMode, Ieee802154DataFrame, Ieee802154Frame,
    Ieee802154FrameControl, Ieee802154FrameHeader, Ieee802154FrameType, Ieee802154FrameVersion,
    Psdu,
};
use ziggurat_nwk_join::discovery::ChannelMask;
use ziggurat_nwk_join::{Action, RadioSetup, Rejoin, RejoinConfig, RejoinError, Rejoined};
use ziggurat_phy::{RadioError, RadioPhy, TxFrame, TxResult};
use ziggurat_zigbee::aps::frame::{
    ApsCommandFrameCommand, ApsFrame, ApsStandardKeyType, ApsTransportKeyDescriptor,
    parse_aps_frame,
};
use ziggurat_zigbee::aps::security::{AppliedKey, KeyAttributes};
use ziggurat_zigbee::constants::APS_SECURITY_TIMEOUT;
use ziggurat_zigbee::nwk::commands::{
    NwkCommand, NwkRejoinCapabilityInformation, NwkRejoinCapabilityInformationDeviceType,
    NwkRejoinCapabilityInformationPowerSource, NwkRejoinRequestCommand, NwkRejoinResponseCommand,
};
use ziggurat_zigbee::nwk::frame::{NwkFrame, NwkSecurityHeaderKeyId, OutgoingNwkFrame};
use ziggurat_zigbee::zdp::{NodeDescReq, NodeDescRsp, ZdpCommand};

use super::key_exchange::TRUST_CENTER_NWK;
use super::{NwkSecurityMode, Persisted, StackError, ZigbeeCore, ZigbeeStack};
use crate::runtime::Runtime;

/// bdbcfScanDuration: the minimum for the 2.4 GHz band (BDB Table 6).
const SCAN_DURATION: u8 = 3;

/// BDB 7.3: how often a router checks that it reaches the trust center.
const TRUST_CENTER_CONTACT_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// BDB 7.3.3: contact is lost after this many unanswered node descriptor requests.
const TRUST_CENTER_CONTACT_ATTEMPTS: u8 = 3;

/// Spec Table 3-71: the capabilities of a router.
const ROUTER_CAPABILITY: NwkRejoinCapabilityInformation = NwkRejoinCapabilityInformation {
    alternate_pan_coordinator: false,
    device_type: NwkRejoinCapabilityInformationDeviceType::Router,
    power_source: NwkRejoinCapabilityInformationPowerSource::MainsPowered,
    receiver_on_when_idle: true,
    reserved1: 0b0,
    reserved2: 0b0,
    security_capability: false,
    allocate_address: true,
};

/// Our rejoin while it runs: the machine, and during a trip, the radio setup the trip
/// asked for.
// During a trip, received frames are filtered by that setup's PAN ID and short address
// instead of ours, and radio recovery programs that setup.
#[derive(Debug)]
pub struct ActiveRejoin {
    pub rejoin: Rejoin,
    pub radio: Option<RadioSetup>,
}

impl<P: RadioPhy, R: Runtime> ZigbeeStack<P, R> {
    /// Rejoin our network (BDB 10.1) until it works, unless a rejoin runs.
    /// `trust_center_lost` says that contact with the trust center was lost (BDB 7.3).
    pub fn start_rejoin(&self, trust_center_lost: bool) {
        if self.rejoining.swap(true, AtomicOrdering::AcqRel) {
            tracing::debug!("Not starting a rejoin: one runs");
            return;
        }

        let arc_self = self
            .self_weak
            .upgrade()
            .expect("Unable to upgrade self reference");

        self.push_tasklet(async move {
            arc_self.rejoin_until_rejoined(trust_center_lost).await;
        });
    }

    /// Rejoin until a rejoin succeeds, waiting longer after each failure. We keep the
    /// network throughout and never leave it on our own.
    async fn rejoin_until_rejoined(&self, trust_center_lost: bool) {
        let mut delay = self.tunables.rejoin_retry_initial_delay();
        loop {
            match self.run_rejoin(trust_center_lost).await {
                Ok(Ok(())) => {
                    tracing::info!("Rejoined the network");
                    self.rejoining.store(false, AtomicOrdering::Release);
                    return;
                }
                Ok(Err(error)) => tracing::warn!("Rejoin failed: {error:?}, retrying in {delay:?}"),
                Err(StackError::Radio(error)) => {
                    tracing::warn!("Rejoin failed: {error}, retrying in {delay:?}");
                }
                Err(StackError::ShutDown(_)) => return,
            }

            R::sleep(delay).await;
            delay = (delay * 2).min(self.tunables.rejoin_retry_max_delay());
        }
    }

    /// Run one rejoin to its end, then take its identity, or give the radio ours back.
    async fn run_rejoin(
        &self,
        trust_center_lost: bool,
    ) -> Result<Result<(), RejoinError>, StackError> {
        self.begin_rejoin(trust_center_lost);
        let outcome = self.drive_rejoin().await;
        self.core().rejoin = None;

        let result = match outcome {
            Ok(Ok(rejoined)) => self.apply_rejoin(rejoined).await.map(Ok),
            Ok(Err(error)) => match self.apply_radio_configuration().await {
                Ok(()) => Ok(Err(error)),
                Err(e) => Err(e.into()),
            },
            Err(error) => match self.apply_radio_configuration().await {
                Ok(()) => Err(error.into()),
                Err(e) => Err(e.into()),
            },
        };
        // However the last trip ended, we are back on our network
        self.end_trip();
        result
    }

    /// Leave our network for a trip, once the transmit in flight is done. No other
    /// transmit starts until the trip ends.
    async fn start_trip(&self) {
        if !self.away.swap(true, AtomicOrdering::AcqRel) {
            drop(self.transmit_gate.lock().await);
        }
    }

    /// Back on our network after a trip: what waited in the queue goes out.
    fn end_trip(&self) {
        self.away.store(false, AtomicOrdering::Release);
        self.send_wake.notify_one();
    }

    #[allow(clippy::significant_drop_tightening)] // the rejoin is built under the core lock
    fn begin_rejoin(&self, trust_center_lost: bool) {
        let now = self.core_now();
        let mut guard = self.core();
        let core = &mut *guard;

        let centralized = has_verified_trust_center_key(core);
        // `apsChannelMaskList` limits the channels the network may have moved to
        let channel_mask = core.aib.channel_mask;

        let config = RejoinConfig {
            extended_pan_id: core.nib.extended_pan_id,
            pan_id: core.nib.pan_id,
            network_address: core.nib.network_address,
            channel: core.nib.channel,
            centralized,
            trust_center_lost,
            primary_channels: ChannelMask(ChannelMask::BDB_PRIMARY.0 & channel_mask),
            secondary_channels: ChannelMask(ChannelMask::BDB_SECONDARY.0 & channel_mask),
            scan_duration: SCAN_DURATION,
            mac_response_wait_time: self.tunables.mac_response_wait_time(),
            rest: self.tunables.rejoin_rest(),
        };
        core.rejoin = Some(ActiveRejoin {
            rejoin: Rejoin::new(config, now),
            radio: None,
        });
    }

    /// BDB 7.3: check that the trust center answers, a link status period after the
    /// stack starts and then every 24 hours. Contact is lost when it does not answer
    /// three node descriptor requests in a row (BDB 7.3.3).
    pub(super) async fn trust_center_contact_task(&self) {
        // The check needs a route to the trust center, and neighbors drop route requests
        // from a sender whose cost they do not know. Once a neighbor link exists, list
        // our neighbors in a link status so they learn their cost to us.
        self.wait_for_router_link().await;
        if let Ok(link_status) = self.send_link_status_broadcast(false) {
            let _ = link_status.handed_off().await;
        }

        loop {
            // A router still exchanging its link key cannot secure the request. A join
            // that completes its key exchange has just shown contact anyway.
            let checkable = has_verified_trust_center_key(&self.core());
            if checkable
                && !self.rejoining.load(AtomicOrdering::Acquire)
                && !self.trust_center_answers().await
            {
                tracing::warn!("Lost contact with the trust center");
                self.start_rejoin(true);
            }

            R::sleep(TRUST_CENTER_CONTACT_INTERVAL).await;
        }
    }

    /// BDB 7.3: the requests are APS-secured. The responses need not be.
    async fn trust_center_answers(&self) -> bool {
        let trust_center = self.core().aib.trust_center_address;

        for attempt in 1..=TRUST_CENTER_CONTACT_ATTEMPTS {
            let tsn = self.next_aps_counter();
            *self.trust_center_contact_tsn.lock() = Some(tsn);

            let request = NodeDescReq {
                nwk_addr_of_interest: TRUST_CENTER_NWK,
            };
            match self.send_zdp_unicast(TRUST_CENTER_NWK, tsn, request, Some(trust_center)) {
                Ok(_) => {
                    if self.trust_center_answered(tsn).await {
                        return true;
                    }
                }
                Err(err) => {
                    tracing::warn!("Failed to ask the trust center for its node descriptor: {err}");
                }
            }

            tracing::debug!(
                "No node descriptor from the trust center, attempt \
                 {attempt}/{TRUST_CENTER_CONTACT_ATTEMPTS}"
            );
        }

        false
    }

    /// Wait up to apsSecurityTimeOutPeriod for the response to the request `tsn`.
    async fn trust_center_answered(&self, tsn: u8) -> bool {
        let deadline = self.core_now() + APS_SECURITY_TIMEOUT;
        loop {
            if *self.trust_center_contact_tsn.lock() != Some(tsn) {
                return true;
            }
            if self
                .timeout_at_core(deadline, self.trust_center_contact_wake.notified())
                .await
                .is_err()
            {
                return false;
            }
        }
    }

    /// A Node_Desc_rsp from the trust center, for the contact check.
    pub(super) fn handle_trust_center_contact_rsp(&self, asdu: &[u8]) {
        let Ok((tsn, _)) = NodeDescRsp::deserialize(asdu) else {
            return;
        };

        let mut awaited = self.trust_center_contact_tsn.lock();
        if *awaited == Some(tsn) {
            *awaited = None;
            drop(awaited);
            self.trust_center_contact_wake.notify_one();
        }
    }

    /// Execute the rejoin's actions until it is done, waking for replies and its
    /// deadlines.
    #[allow(clippy::significant_drop_tightening)] // the rejoin is used under the core lock
    async fn drive_rejoin(&self) -> Result<Result<Rejoined, RejoinError>, RadioError> {
        loop {
            let (action, deadline) = {
                let mut core = self.core();
                let rejoin = &mut core.rejoin.as_mut().expect("the rejoin runs").rejoin;
                (rejoin.poll_action(), rejoin.next_timeout())
            };

            match action {
                Some(Action::Radio(setup)) => {
                    self.start_trip().await;
                    // Recovery reads the setup under the same lock, so it never programs
                    // an older one over this
                    let _settings = self.radio_settings.lock().await;
                    self.core().rejoin.as_mut().expect("the rejoin runs").radio =
                        Some(setup.clone());
                    self.reconfigure_radio(&setup).await?;
                }
                Some(Action::ReturnToNetwork) => {
                    self.core().rejoin.as_mut().expect("the rejoin runs").radio = None;
                    self.apply_radio_configuration().await?;
                    self.end_trip();
                }
                Some(Action::SendBeaconRequest) => {
                    let acked = self
                        .transmit_rejoin_frame(self.beacon_request_psdu(), 0)
                        .await?;
                    self.rejoin_transmitted(acked);
                }
                Some(Action::SendRejoinRequest {
                    pan_id,
                    parent,
                    secured,
                }) => {
                    let psdu = self.rejoin_request_psdu(pan_id, parent, secured).await;
                    let acked = self
                        .transmit_rejoin_frame(psdu, self.tunables.mac_max_frame_retries())
                        .await?;
                    self.rejoin_transmitted(acked);
                }
                Some(Action::RejoinDone(result)) => return Ok(result),
                Some(
                    action @ (Action::SendAssociationRequest { .. }
                    | Action::SendDataRequest { .. }
                    | Action::WaitBeforeRetry { .. }
                    | Action::Done(_)),
                ) => unreachable!("a rejoin does not associate or retry steering: {action:?}"),
                None => {
                    let deadline = deadline.expect("an unfinished rejoin has a deadline");
                    let _ = self
                        .timeout_at_core(deadline, self.rejoin_wake.notified())
                        .await;
                    let now = self.core_now();
                    self.core()
                        .rejoin
                        .as_mut()
                        .expect("the rejoin runs")
                        .rejoin
                        .handle_timeout(now);
                }
            }
        }
    }

    /// Transmit on the channel the rejoin gave the radio, not on ours.
    async fn transmit_rejoin_frame(
        &self,
        psdu: Psdu,
        max_frame_retries: u8,
    ) -> Result<bool, RadioError> {
        let result = self
            .radio
            .transmit(TxFrame {
                psdu,
                channel: None,
                csma_ca: true,
                max_frame_retries,
                max_csma_backoffs: self.tunables.mac_max_csma_backoffs(),
                security_processed: true,
                tx_at: None,
            })
            .await?;
        Ok(result == TxResult::Acked)
    }

    fn rejoin_transmitted(&self, acked: bool) {
        let now = self.core_now();
        self.core()
            .rejoin
            .as_mut()
            .expect("the rejoin runs")
            .rejoin
            .handle_transmitted(now, acked);
    }

    /// Spec 3.4.6: a rejoin request from our current address, with a radius of 1.
    async fn rejoin_request_psdu(&self, pan_id: PanId, parent: Nwk, secured: bool) -> Psdu {
        let network_address = self.core().nib.network_address;
        let mut nwk_frame = self
            .nwk_command_frame(
                network_address,
                parent,
                NwkCommand::RejoinRequest(NwkRejoinRequestCommand {
                    capability_information: ROUTER_CAPABILITY,
                }),
            )
            .with_radius(1);
        nwk_frame.nwk_header.sequence_number = self.next_nwk_sequence_number();

        let security = if secured {
            NwkSecurityMode::NetworkKey
        } else {
            nwk_frame = nwk_frame.unsecured();
            NwkSecurityMode::Unsecured
        };
        let key = self.secure_nwk_frame(&mut nwk_frame, security).await;

        let mut frame = rejoin_request_mac_frame(
            pan_id,
            parent,
            network_address,
            OutgoingNwkFrame {
                frame: &nwk_frame,
                key,
            },
        );
        self.assign_mac_sequence_number(&mut frame);
        Self::serialize_psdu(&frame).expect("a rejoin request fits in a frame")
    }

    /// A beacon, for the scans of our rejoin.
    pub(super) fn handle_rejoin_beacon(
        &self,
        frame: &Ieee802154Frame<&[u8]>,
        channel: u8,
        lqi: u8,
    ) {
        if let Some(active) = self.core().rejoin.as_mut() {
            active.rejoin.handle_frame(frame, channel, lqi);
        }
    }

    /// Spec 3.6.1.6.1.2: a rejoin response counts only if it names us as its
    /// destination.
    #[allow(clippy::significant_drop_tightening)] // the rejoin is used under the core lock
    pub(super) fn handle_rejoin_response(
        &self,
        nwk_frame: &NwkFrame,
        response: &NwkRejoinResponseCommand,
        secured: bool,
    ) {
        let header = &nwk_frame.nwk_header;
        let Some(source_ieee) = header.source_ieee else {
            return;
        };
        if header.destination_ieee != Some(self.state.ieee_address) {
            return;
        }

        let now = self.core_now();
        {
            let mut core = self.core();
            let Some(active) = core.rejoin.as_mut() else {
                tracing::debug!("Ignoring a rejoin response from {source_ieee:?}: no rejoin runs");
                return;
            };
            active.rejoin.handle_rejoin_response(
                now,
                header.source,
                source_ieee,
                response.network_address,
                response.rejoin_status,
                secured,
            );
        }
        self.rejoin_wake.notify_one();
    }

    /// Spec 4.6.3.3: after a trust center rejoin, the trust center sends the network key
    /// unsecured at the NWK layer, encrypted with the key-transport key of our link key
    /// with it. Only our verified link key counts, never the well-known one.
    pub(super) fn handle_rejoin_network_key(&self, aps_payload: &[u8]) {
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

    /// Take the identity the rejoin gave us: store what changed, apply it in place, and
    /// announce it. The tables and children stay.
    #[allow(clippy::significant_drop_tightening)] // the rejoin is used under the core lock
    async fn apply_rejoin(&self, rejoined: Rejoined) -> Result<(), StackError> {
        let (change, key_changed) = {
            let core = self.core();
            let nib = &core.nib;
            let key_changed = rejoined.network_key.as_ref().is_some_and(|(key, seq)| {
                *key != nib.nwk_security.network_key() || *seq != nib.nwk_security.key_seq_number()
            });

            let mut change = Vec::new();
            if rejoined.channel != nib.channel {
                change.push(Persisted::Channel(rejoined.channel));
            }
            if rejoined.pan_id != nib.pan_id {
                change.push(Persisted::PanId(rejoined.pan_id));
            }
            if rejoined.network_address != nib.network_address {
                change.push(Persisted::NwkAddress(rejoined.network_address));
            }
            if rejoined.depth != nib.depth {
                change.push(Persisted::Depth(rejoined.depth));
            }
            if let Some((key, seq)) = &rejoined.network_key
                && key_changed
            {
                change.push(Persisted::NetworkKey {
                    key: key.clone(),
                    seq: *seq,
                });
            }
            // Last: it identifies the settings stored before it
            if rejoined.update_id != nib.update_id {
                change.push(Persisted::UpdateId(rejoined.update_id));
            }
            (change, key_changed)
        };

        let _change = self.store_network_change(change).await?;
        {
            let mut core = self.core();
            core.nib.channel = rejoined.channel;
            core.nib.pan_id = rejoined.pan_id;
            core.nib.network_address = rejoined.network_address;
            core.nib.depth = rejoined.depth;
            core.nib.update_id = rejoined.update_id;
            if let Some((key, seq)) = rejoined.network_key
                && key_changed
            {
                core.nib.nwk_security.replace_network_key(key, seq);
            }
            core.nib
                .address_map
                .claim(self.state.ieee_address, rejoined.network_address);
        }
        self.apply_radio_configuration().await?;

        self.add_parent(rejoined.parent_ieee, rejoined.parent, rejoined.parent_lqi);
        self.send_device_annce();
        Ok(())
    }
}

/// Spec 3.4.6.1: from our short address to the parent's, on the parent's PAN.
const fn rejoin_request_mac_frame<'a>(
    pan_id: PanId,
    parent: Nwk,
    network_address: Nwk,
    payload: OutgoingNwkFrame<'a>,
) -> Ieee802154Frame<OutgoingNwkFrame<'a>> {
    Ieee802154Frame::Data(Ieee802154DataFrame {
        header: Ieee802154FrameHeader {
            frame_control: Ieee802154FrameControl {
                frame_type: Ieee802154FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                reserved1: false,
                sequence_number_suppression: false,
                information_elements_present: false,
                dest_addr_mode: Ieee802154AddressingMode::Short,
                frame_version: Ieee802154FrameVersion::Ieee2003,
                src_addr_mode: Ieee802154AddressingMode::Short,
            },
            // Assigned when the frame is sent
            sequence_number: Some(0),
            dest_pan_id: Some(pan_id),
            dest_address: Some(Ieee802154Address::Nwk(parent)),
            src_pan_id: None,
            src_address: Some(Ieee802154Address::Nwk(network_address)),
        },
        payload,
        fcs: 0x0000,
    })
}

/// BDB 10.1: the network counts as centralized once our trust center link key is
/// verified.
fn has_verified_trust_center_key(core: &ZigbeeCore) -> bool {
    core.aib
        .aps_security
        .device_key(core.aib.trust_center_address)
        .is_some_and(|key| key.attributes == KeyAttributes::Verified)
}
