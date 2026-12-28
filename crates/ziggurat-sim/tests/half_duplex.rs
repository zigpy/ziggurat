//! A radio puts one frame on air at a time, its own ACKs included.

use std::sync::Arc;
use std::time::Duration;

use ziggurat_ieee_802154::Psdu;
use ziggurat_ieee_802154::types::{Eui64, Nwk, PanId};
use ziggurat_phy::{RadioConfig, RadioPhy, TxAt, TxFrame, TxResult};
use ziggurat_sim::topology::Params;
use ziggurat_sim::{MediumDriver, Sim, SimRadio, executor, init_logging};

const RSSI: f64 = -60.0;
const PAN_ID: PanId = PanId(0x1A2B);
const RECEIVER: Nwk = Nwk(0x0001);
const SENDER: Nwk = Nwk(0x0002);

/// When the sender's frame leaves the air, and the receiver is about to transmit
const FRAME_END_US: u64 = 10_000;
/// The preamble and SFD, whose end times a transmit
const SFD_US: u64 = 5 * 32;

/// The time `length` bytes of PSDU take on air, with the PHY header and FCS.
const fn airtime_us(length: usize) -> u64 {
    32 * (6 + length as u64 + 2)
}

async fn radio(medium: &Arc<MediumDriver>, name: &str, nwk: Nwk) -> Arc<SimRadio> {
    let eui64 = Eui64([0x5A, 0x16, 0, 0, 0, 0, 0, nwk.0 as u8]);
    let radio = SimRadio::new(medium, name, eui64);
    radio
        .reconfigure(&RadioConfig {
            channel: 15,
            short_address: nwk,
            extended_address: eui64,
            pan_id: PAN_ID,
            promiscuous: false,
            rx_on_when_idle: true,
            frame_pending_short: Vec::new(),
            frame_pending_extended: Vec::new(),
        })
        .await
        .unwrap();
    radio
}

/// A data frame that asks for an ACK.
fn data(source: Nwk, destination: Nwk) -> Psdu {
    let mut psdu = Psdu::new();
    psdu.extend_from_slice(&[0x61, 0x88, 0x01]).unwrap();
    for field in [PAN_ID.0, destination.0, source.0] {
        psdu.extend_from_slice(&field.to_le_bytes()).unwrap();
    }
    psdu.extend_from_slice(&[0xAA; 10]).unwrap();
    psdu
}

/// Send `psdu` once, starting at `start_us`.
const fn timed(psdu: Psdu, start_us: u64) -> TxFrame {
    TxFrame {
        psdu,
        channel: None,
        csma_ca: false,
        max_frame_retries: 0,
        max_csma_backoffs: 0,
        security_processed: true,
        tx_at: Some(TxAt {
            base_us: start_us + SFD_US,
            delay_us: 0,
        }),
    }
}

#[test]
fn test_transmit_waits_for_the_ack_to_a_frame_that_just_ended() {
    init_logging();

    Sim::new(1).block_on(async {
        let medium = MediumDriver::new(Params::default());
        let run = medium.clone();
        executor::spawn(async move { run.run().await });

        let receiver = radio(&medium, "receiver", RECEIVER).await;
        let sender = radio(&medium, "sender", SENDER).await;
        medium.change_topology(|topology| {
            topology.link(receiver.id(), sender.id(), RSSI);
        });
        medium.record();

        let to_receiver = data(SENDER, RECEIVER);
        let to_sender = data(RECEIVER, SENDER);
        let sent_at = FRAME_END_US - airtime_us(to_receiver.len());

        // The receiver sets its timer first, so it wakes before the medium delivers the
        // frame that ends at the same instant
        let (receiver_result, sender_result) = futures::future::join(
            receiver.transmit(timed(to_sender, FRAME_END_US)),
            sender.transmit(timed(to_receiver, sent_at)),
        )
        .await;
        executor::sleep(Duration::from_millis(10)).await;

        let frames: Vec<_> = medium
            .take_log()
            .into_iter()
            .filter(|frame| frame.sender == receiver.id())
            .collect();
        for pair in frames.windows(2) {
            let end = pair[0].start.as_micros() + airtime_us(pair[0].psdu.len());
            assert!(
                pair[1].start.as_micros() >= end,
                "a frame starts at {} us, but the one before it ends at {end} us",
                pair[1].start.as_micros(),
            );
        }
        assert_eq!(frames.len(), 2, "one ACK and one frame");

        assert_eq!(sender_result.unwrap(), TxResult::Acked);
        assert_eq!(receiver_result.unwrap(), TxResult::Acked);
    });
}
