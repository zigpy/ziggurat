//! Runs off-network steering ([`ziggurat_nwk_join::Steering`]) on a radio, before a
//! stack exists. The result configures the router's [`ZigbeeStack`].
//!
//! [`ZigbeeStack`]: crate::zigbee_stack::ZigbeeStack

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, Ordering as AtomicOrdering};

use ziggurat_ieee_802154::commands::{
    AssociationRequestDeviceType, AssociationRequestPowerSource,
    Ieee802154AssociationRequestCommand, Ieee802154BeaconRequestCommand,
    Ieee802154DataRequestCommand,
};
use ziggurat_ieee_802154::types::{Eui64, Key, Nwk, PanId};
use ziggurat_ieee_802154::{
    Ieee802154Address, Ieee802154AddressingMode, Ieee802154CommandFrame, Ieee802154CommandPayload,
    Ieee802154Frame, Ieee802154FrameControl, Ieee802154FrameHeader, Ieee802154FrameType,
    Ieee802154FrameVersion,
};
use ziggurat_nwk_join::{Action, Joined, Steering, SteeringConfig, SteeringError, SteeringRetries};
use ziggurat_phy::{RadioConfig, RadioError, RadioPhy, Receiver, TxFrame, TxResult};
use ziggurat_zigbee::Instant as CoreInstant;
use ziggurat_zigbee::constants::Tunables;
use ziggurat_zigbee::nwk::NwkDeviceType;

use crate::runtime::{RtInstant, Runtime};
use crate::zigbee_stack::Persisted;

/// Scan for networks and join one as a router. The outer error is the radio failing;
/// the inner one is steering giving up. Every frame takes the radio's next MAC sequence
/// number from `mac_sequence_number`.
pub(crate) async fn steer<P: RadioPhy, R: Runtime>(
    radio: &P,
    mac_sequence_number: &AtomicU8,
    config: SteeringConfig,
    tunables: &Tunables,
) -> Result<Result<Joined, SteeringError>, RadioError> {
    let start = R::now();
    let now = || {
        let micros = R::now().saturating_duration_since(start).as_micros();
        CoreInstant::from_micros(micros as u64)
    };

    let ieee_address = config.ieee_address;
    let mut rx = radio.subscribe_rx();
    let retries = SteeringRetries {
        same_network_join_attempts: tunables.same_network_join_attempts(),
        mac_response_wait_time: tunables.mac_response_wait_time(),
        retries: tunables.steering_retries(),
        max_wait: tunables.steering_retry_max_wait(),
    };
    let mut steering = Steering::new(config, retries, now());

    loop {
        while let Some(action) = steering.poll_action() {
            let sequence_number = mac_sequence_number
                .fetch_add(1, AtomicOrdering::Relaxed)
                .wrapping_add(1);
            let frame = match action {
                Action::Radio(setup) => {
                    radio
                        .reconfigure(&RadioConfig {
                            channel: setup.channel,
                            short_address: setup.short_address,
                            extended_address: ieee_address,
                            pan_id: setup.pan_id,
                            promiscuous: setup.promiscuous,
                            rx_on_when_idle: true,
                            frame_pending_short: alloc::vec![],
                            frame_pending_extended: alloc::vec![],
                        })
                        .await?;
                    continue;
                }
                Action::SendBeaconRequest => beacon_request(sequence_number),
                Action::SendAssociationRequest { pan_id, parent } => {
                    association_request(sequence_number, ieee_address, pan_id, parent)
                }
                Action::SendDataRequest { pan_id, parent } => {
                    data_request(sequence_number, ieee_address, pan_id, parent)
                }
                Action::WaitBeforeRetry { max_wait } => {
                    let wait = max_wait.mul_f32(crate::rng::random_f32::<R>());
                    steering.retry_after(now(), wait);
                    continue;
                }
                Action::Done(result) => return Ok(result),
                Action::SendRejoinRequest { .. }
                | Action::ReturnToNetwork
                | Action::RejoinDone(_) => {
                    unreachable!("steering does not rejoin")
                }
            };
            let ack_request = frame.header().frame_control.ack_request;
            let result = radio
                .transmit(TxFrame {
                    psdu: frame.to_bytes_without_fcs(),
                    channel: None,
                    csma_ca: true,
                    max_frame_retries: if ack_request {
                        tunables.mac_max_frame_retries()
                    } else {
                        0
                    },
                    max_csma_backoffs: tunables.mac_max_csma_backoffs(),
                    security_processed: true,
                    tx_at: None,
                })
                .await?;
            steering.handle_transmitted(now(), result == TxResult::Acked);
        }

        // A deadline is checked after every event, not only when the wait times out:
        // a stream of frames during a scan would otherwise hold the timeout off.
        let received = match steering.next_timeout() {
            Some(deadline) => R::timeout(deadline.saturating_duration_since(now()), rx.recv())
                .await
                .ok(),
            None => Some(rx.recv().await),
        };

        if let Some(received) = received {
            let Some(packet) = received else {
                return Err(RadioError::TransportClosed);
            };
            if let Ok(frame) = Ieee802154Frame::from_bytes_without_fcs(&packet.psdu) {
                steering.handle_frame(now(), &frame, packet.channel, packet.lqi);
            }
        }

        steering.handle_timeout(now());
    }
}

/// The NVRAM entries of a router that joined with `joined`. The last one completes the
/// network, so a write cut short leaves no network to start.
pub(crate) fn persisted(
    joined: &Joined,
    ieee_address: Eui64,
    tc_link_key: Key,
    tx_power: i8,
) -> Vec<Persisted> {
    alloc::vec![
        Persisted::TrustCenterAddress(joined.trust_center),
        Persisted::DeviceType(NwkDeviceType::Router),
        Persisted::Depth(joined.depth),
        Persisted::PanId(joined.pan_id),
        Persisted::ExtendedPanId(joined.extended_pan_id),
        Persisted::NwkAddress(joined.network_address),
        Persisted::IeeeAddress(ieee_address),
        Persisted::NetworkKey {
            key: joined.network_key.clone(),
            seq: joined.network_key_seq_number,
        },
        Persisted::TcLinkKey(tc_link_key),
        Persisted::Channel(joined.channel),
        Persisted::UpdateId(joined.update_id),
        Persisted::TxPower(tx_power),
        Persisted::Concentrator(false),
        Persisted::ApsFrameCounter(0),
    ]
}

const fn beacon_request(sequence_number: u8) -> Ieee802154Frame {
    Ieee802154Frame::Command(Ieee802154CommandFrame {
        header: Ieee802154FrameHeader {
            frame_control: Ieee802154FrameControl {
                frame_type: Ieee802154FrameType::Command,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: false,
                reserved1: false,
                sequence_number_suppression: false,
                information_elements_present: false,
                dest_addr_mode: Ieee802154AddressingMode::Short,
                frame_version: Ieee802154FrameVersion::Ieee2003,
                src_addr_mode: Ieee802154AddressingMode::None,
            },
            sequence_number: Some(sequence_number),
            dest_pan_id: Some(PanId(0xFFFF)),
            dest_address: Some(Ieee802154Address::Nwk(Nwk(0xFFFF))),
            src_pan_id: None,
            src_address: None,
        },
        command_payload: Ieee802154CommandPayload::BeaconRequest(Ieee802154BeaconRequestCommand),
        fcs: 0x0000,
    })
}

/// 802.15.4 7.5.2: from our extended address on the broadcast PAN, to the parent.
const fn association_request(
    sequence_number: u8,
    ieee_address: Eui64,
    pan_id: PanId,
    parent: Nwk,
) -> Ieee802154Frame {
    Ieee802154Frame::Command(Ieee802154CommandFrame {
        header: Ieee802154FrameHeader {
            frame_control: Ieee802154FrameControl {
                frame_type: Ieee802154FrameType::Command,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: false,
                reserved1: false,
                sequence_number_suppression: false,
                information_elements_present: false,
                dest_addr_mode: Ieee802154AddressingMode::Short,
                frame_version: Ieee802154FrameVersion::Ieee2003,
                src_addr_mode: Ieee802154AddressingMode::Long,
            },
            sequence_number: Some(sequence_number),
            dest_pan_id: Some(pan_id),
            dest_address: Some(Ieee802154Address::Nwk(parent)),
            src_pan_id: Some(PanId(0xFFFF)),
            src_address: Some(Ieee802154Address::Eui64(ieee_address)),
        },
        // Spec Table 3-71: the capabilities of a router
        command_payload: Ieee802154CommandPayload::AssociationRequest(
            Ieee802154AssociationRequestCommand {
                alternate_pan_coordinator: false,
                device_type: AssociationRequestDeviceType::FullFunctionDevice,
                power_source: AssociationRequestPowerSource::MainsPower,
                receive_on_when_idle: true,
                reserved1: 0,
                security_capable: false,
                allocate_address: true,
            },
        ),
        fcs: 0x0000,
    })
}

/// The poll for our association response. We have no short address yet, so it comes
/// from our extended address.
const fn data_request(
    sequence_number: u8,
    ieee_address: Eui64,
    pan_id: PanId,
    parent: Nwk,
) -> Ieee802154Frame {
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
                dest_addr_mode: Ieee802154AddressingMode::Short,
                frame_version: Ieee802154FrameVersion::Ieee2003,
                src_addr_mode: Ieee802154AddressingMode::Long,
            },
            sequence_number: Some(sequence_number),
            dest_pan_id: Some(pan_id),
            dest_address: Some(Ieee802154Address::Nwk(parent)),
            src_pan_id: None,
            src_address: Some(Ieee802154Address::Eui64(ieee_address)),
        },
        command_payload: Ieee802154CommandPayload::DataRequest(Ieee802154DataRequestCommand),
        fcs: 0x0000,
    })
}
