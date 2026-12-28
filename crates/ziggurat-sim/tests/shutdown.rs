//! A node that stopped its network, or failed to join one, takes its radio off it.

use std::ops::RangeInclusive;
use std::time::Duration;

use ziggurat_driver::zigbee_stack::WELL_KNOWN_LINK_KEY;
use ziggurat_driver::ziggurat::SteerError;
use ziggurat_driver::ziggurat_ieee_802154::types::{Key, Nwk};
use ziggurat_driver::ziggurat_nwk_join::{ChannelMask, SteeringConfig};
use ziggurat_ieee_802154::{Ieee802154Address, Ieee802154Frame, Psdu};
use ziggurat_phy::{RadioError, RadioPhy, Receiver, TxFrame, TxResult};
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::network::{CHANNEL, SCAN_DURATION};
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimNode, SimRuntime, init_logging};

const SEED: u64 = 1;
const RSSI: f64 = -60.0;
const ROUTER_NWK: Nwk = Nwk(0x1234);
const SETTLE: Duration = Duration::from_secs(10);
const JOIN_WINDOW: u64 = 600;
const CHANNELS: RangeInclusive<u8> = 11..=26;
/// Long enough for a coordinator to send a link status.
const LINK_STATUS_WAIT: Duration = Duration::from_secs(60);

/// The last frame `sender` sent to a short address with a MAC ACK asked for, of those
/// recorded since the last call.
fn last_unicast(network: &Network, sender: &SimNode) -> Psdu {
    network
        .medium
        .take_log()
        .into_iter()
        .rfind(|frame| {
            let parsed = Ieee802154Frame::from_bytes_without_fcs(&frame.psdu).unwrap();
            let header = parsed.header();
            frame.sender == sender.id
                && header.frame_control.ack_request
                && matches!(header.dest_address, Some(Ieee802154Address::Nwk(_)))
        })
        .expect("the sender sent a unicast")
        .psdu
}

/// Send `psdu` again on every channel, and return whether a radio ACKed it. On the
/// network's channel alone, a radio that was only retuned would pass for one without the
/// addresses.
async fn repeat(sender: &SimNode, psdu: &Psdu) -> bool {
    let mut acked = false;

    for channel in CHANNELS {
        let result = sender
            .radio
            .transmit(TxFrame {
                psdu: psdu.clone(),
                channel: Some(channel),
                csma_ca: true,
                max_frame_retries: 3,
                max_csma_backoffs: 4,
                security_processed: true,
                tx_at: None,
            })
            .await
            .unwrap();
        acked |= result == TxResult::Acked;
    }

    acked
}

/// Run `stop` on a router and return whether it ACKs a repeated frame before and after.
fn stop_router(stop: impl AsyncFnOnce(&SimNode) -> Result<(), RadioError>) -> [bool; 2] {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let coordinator = network.add_coordinator("coordinator");
        let router = network.add_router("router", ROUTER_NWK);
        network.medium.change_topology(|topology| {
            topology.link(coordinator, router, RSSI);
        });
        network.start().await;
        SimRuntime::sleep(SETTLE).await;

        let coordinator = &network[coordinator];
        network.medium.record();
        coordinator.send(ROUTER_NWK).await.unwrap();
        let psdu = last_unicast(&network, coordinator);

        let before = repeat(coordinator, &psdu).await;
        stop(&network[router]).await.unwrap();
        [before, repeat(coordinator, &psdu).await]
    })
}

#[test]
fn test_radio_acks_nothing_after_a_shutdown() {
    let acks = stop_router(async |node| node.act(node.ziggurat.shutdown()).await);
    assert_eq!(acks, [true, false]);
}

#[test]
fn test_radio_acks_nothing_after_a_leave() {
    let acks = stop_router(async |node| node.act(node.ziggurat.leave()).await);
    assert_eq!(acks, [true, false]);
}

#[test]
fn test_radio_acks_nothing_after_a_factory_reset() {
    let acks = stop_router(async |node| node.act(node.ziggurat.factory_reset()).await);
    assert_eq!(acks, [true, false]);
}

#[test]
fn test_radio_acks_nothing_after_a_failed_join() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let coordinator = network.add_coordinator("coordinator");
        let joiner = network.add_unjoined("joiner");
        network.medium.change_topology(|topology| {
            topology.link(coordinator, joiner, RSSI);
        });
        network.start().await;
        SimRuntime::sleep(SETTLE).await;

        let coordinator = &network[coordinator];
        let joiner = &network[joiner];
        coordinator.stack().permit_joins(JOIN_WINDOW, true);
        network.medium.record();

        // It gets an address, but cannot decrypt the network key sent to it
        let wrong_key = Key([0x55; 16]);
        assert_ne!(wrong_key, WELL_KNOWN_LINK_KEY);
        let steered = joiner
            .act(joiner.ziggurat.steer(SteeringConfig {
                ieee_address: joiner.eui64,
                tc_link_key: wrong_key,
                extended_pan_id: None,
                primary_channels: ChannelMask(1 << CHANNEL),
                secondary_channels: ChannelMask(0),
                scan_duration: SCAN_DURATION,
            }))
            .await;
        assert!(matches!(steered, Err(SteerError::Steering(_))));

        let psdu = last_unicast(&network, coordinator);
        assert!(!repeat(coordinator, &psdu).await);
    });
}

#[test]
fn test_shutdown_without_a_network_keeps_a_capture() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let coordinator = network.add_coordinator("coordinator");
        let sniffer = network.add_unjoined("sniffer");
        network.medium.change_topology(|topology| {
            topology.link(coordinator, sniffer, RSSI);
        });
        network.start().await;

        let sniffer = &network[sniffer];
        let mut capture = sniffer.ziggurat.capture(CHANNEL).await.unwrap();
        // From another client: a client's own shutdown ends its capture
        sniffer.act(sniffer.ziggurat.shutdown()).await.unwrap();

        let captured = SimRuntime::timeout(LINK_STATUS_WAIT, capture.recv()).await;
        assert!(matches!(captured, Ok(Some(_))));
    });
}
