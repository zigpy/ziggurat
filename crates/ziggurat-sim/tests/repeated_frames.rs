//! Frames a node must drop: replays, retries it already has, and frames out of radius.
//! And a node whose radio reset receives again.

use std::time::Duration;

use ziggurat_driver::zigbee_stack::{ApsAck, RouteDirective, TxPriority, ZigbeeNotification};
use ziggurat_driver::ziggurat_ieee_802154::types::Nwk;
use ziggurat_driver::ziggurat_zigbee::nwk::frame::BROADCAST_RX_ON_WHEN_IDLE;
use ziggurat_phy::{RadioPhy, TxFrame, TxResult};
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::network::CHANNEL;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, NodeId, Sim, SimNode, SimRuntime, init_logging};

const SEED: u64 = 1;
const RSSI: f64 = -60.0;
const NEAR: Nwk = Nwk(0x0001);
const FAR: Nwk = Nwk(0x0002);
const FARTHEST: Nwk = Nwk(0x0003);

/// Time for link statuses and many-to-one routes to settle
const WARMUP: Duration = Duration::from_secs(60);
/// Longer than any retry or retransmission of a frame
const DELIVERY: Duration = Duration::from_secs(10);
/// Longer than the APS duplicate rejection and the broadcast transaction table remember
const FORGOTTEN: Duration = Duration::from_secs(60);

/// The coordinator and three routers in a line, each hearing only the nodes next to it.
async fn line() -> (Network, [NodeId; 4]) {
    let mut network = Network::new(Params::default());
    let nodes = [
        network.add_coordinator("coordinator"),
        network.add_router("near", NEAR),
        network.add_router("far", FAR),
        network.add_router("farthest", FARTHEST),
    ];
    network.medium.change_topology(|topology| {
        topology.link_all(&nodes, RSSI);
        topology.cut(nodes[0], nodes[2]);
        topology.cut(nodes[0], nodes[3]);
        topology.cut(nodes[1], nodes[3]);
    });
    network.start().await;
    SimRuntime::sleep(WARMUP).await;

    (network, nodes)
}

fn unicast(from: &SimNode, to: Nwk, payload: u8, aps_counter: Option<u8>, radius: u8) -> u8 {
    let (_, counter) = from
        .stack()
        .send_aps_unicast(
            to,
            0x0104,
            0x0006,
            1,
            1,
            ApsAck::None,
            aps_counter,
            radius,
            vec![payload],
            None,
            false,
            TxPriority::UserNormal,
            RouteDirective::StackDecides,
        )
        .unwrap();
    counter
}

/// How many frames carrying `payload` reach `node`'s client within `DELIVERY`.
async fn received(node: &SimNode, payload: u8) -> usize {
    let mut count = 0;
    let deadline = SimRuntime::now() + DELIVERY;

    while SimRuntime::timeout_at(
        deadline,
        node.notification(|notification| {
            matches!(
                notification,
                ZigbeeNotification::ReceivedApsCommand { data, .. } if *data == [payload]
            )
        }),
    )
    .await
    .is_ok()
    {
        count += 1;
    }

    count
}

#[test]
fn test_replayed_frame_is_dropped() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let (network, nodes) = line().await;
        let coordinator = &network[nodes[0]];

        network.medium.record();
        unicast(&network[nodes[1]], Nwk(0x0000), 0xA1, None, 0);
        assert_eq!(received(coordinator, 0xA1).await, 1);

        // Everything the near router sent meanwhile, the payload among it
        let sent = network.medium.take_log();
        let sent = sent.iter().filter(|frame| frame.sender == nodes[1]);
        SimRuntime::sleep(FORGOTTEN).await;

        for frame in sent {
            let result = network[nodes[1]]
                .radio
                .transmit(TxFrame {
                    psdu: frame.psdu.clone(),
                    channel: Some(CHANNEL),
                    csma_ca: true,
                    max_frame_retries: 0,
                    max_csma_backoffs: 4,
                    security_processed: true,
                    tx_at: None,
                })
                .await;
            assert_eq!(result.unwrap(), TxResult::Acked);
        }

        assert_eq!(received(coordinator, 0xA1).await, 0);
    });
}

#[test]
fn test_retry_with_the_same_aps_counter_is_delivered_once() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let (network, nodes) = line().await;
        let (coordinator, near) = (&network[nodes[0]], &network[nodes[1]]);

        let counter = unicast(near, Nwk(0x0000), 0xB1, None, 0);
        unicast(near, Nwk(0x0000), 0xB1, Some(counter), 0);
        assert_eq!(received(coordinator, 0xB1).await, 1);

        unicast(near, Nwk(0x0000), 0xB2, None, 0);
        unicast(near, Nwk(0x0000), 0xB2, None, 0);
        assert_eq!(received(coordinator, 0xB2).await, 2);
    });
}

#[test]
fn test_relay_stops_a_frame_at_its_radius() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let (network, nodes) = line().await;
        let [coordinator, near, far, farthest] = nodes.map(|node| &network[node]);
        let broadcast = |payload, radius| {
            coordinator
                .stack()
                .send_aps_broadcast(
                    BROADCAST_RX_ON_WHEN_IDLE,
                    0x0104,
                    0x0006,
                    1,
                    1,
                    radius,
                    vec![payload],
                    TxPriority::UserNormal,
                )
                .unwrap();
        };

        unicast(coordinator, FAR, 0xC1, None, 1);
        assert_eq!(received(far, 0xC1).await, 0);
        unicast(coordinator, FAR, 0xC2, None, 2);
        assert_eq!(received(far, 0xC2).await, 1);
        unicast(coordinator, FARTHEST, 0xC5, None, 2);
        assert_eq!(received(farthest, 0xC5).await, 0);
        unicast(coordinator, FARTHEST, 0xC6, None, 3);
        assert_eq!(received(farthest, 0xC6).await, 1);

        broadcast(0xC3, 1);
        assert_eq!(received(far, 0xC3).await, 0);
        assert_eq!(received(near, 0xC3).await, 1);
        broadcast(0xC4, 2);
        assert_eq!(received(far, 0xC4).await, 1);
        assert_eq!(received(farthest, 0xC4).await, 0);
        broadcast(0xC7, 3);
        assert_eq!(received(farthest, 0xC7).await, 1);
    });
}

#[test]
fn test_reset_radio_is_programmed_again() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let (network, nodes) = line().await;
        let coordinator = &network[nodes[0]];

        // The reset wipes the radio's channel and addresses
        coordinator.radio.reset().await.unwrap();
        SimRuntime::sleep(DELIVERY).await;

        unicast(&network[nodes[1]], Nwk(0x0000), 0xD1, None, 0);
        assert_eq!(received(coordinator, 0xD1).await, 1);
    });
}
