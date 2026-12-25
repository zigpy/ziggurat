//! A router rejoins after a channel change while it was off, and on a leave request. It
//! stops rejoining once a lost trust center answers again.

use std::time::Duration;

use ziggurat_driver::zigbee_stack::{ApsAck, RouteDirective, TxPriority, neighbors};
use ziggurat_driver::ziggurat_zigbee::nwk::frame::BROADCAST_RX_ON_WHEN_IDLE;
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::network::CREDENTIALS;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimNode, SimRuntime, init_logging};

const SEED: u64 = 1;
const RSSI: f64 = -60.0;

/// A BDB primary channel, which a rejoin scans before the secondary ones
const NEW_CHANNEL: u8 = 20;

const JOIN_WINDOW: u64 = 60;
const JOIN_TIMEOUT: Duration = Duration::from_secs(300);
const SETTLE: Duration = Duration::from_secs(10);
/// Long enough for every router's first trust center contact check
const WARMUP: Duration = Duration::from_secs(60);
/// nwkcBroadcastDeliveryTime: routers change channel this long after the request
const BROADCAST_DELIVERY_TIME: Duration = Duration::from_secs(9);

const ZDP_PROFILE_ID: u16 = 0x0000;
const MGMT_LEAVE_REQ: u16 = 0x0034;
const MGMT_NWK_UPDATE_REQ: u16 = 0x0038;
/// Mgmt_NWK_Update_req ScanDuration that changes channel
const CHANGE_CHANNEL: u8 = 0xFE;
/// Mgmt_Leave_req Rejoin flag
const LEAVE_AND_REJOIN: u8 = 0x80;

/// Check that `node` has a parent on the coordinator's channel, PAN ID and update ID.
fn assert_on_network(coordinator: &SimNode, node: &SimNode) {
    let (channel, update_id) = {
        let stack = coordinator.stack();
        let core = stack.state.core.lock();
        (core.nib.channel, core.nib.update_id)
    };

    let stack = node.stack();
    let core = stack.state.core.lock();
    let has_parent = core
        .nib
        .neighbors
        .entries()
        .any(|entry| entry.relationship == neighbors::Relationship::Parent);

    assert_eq!(core.nib.channel, channel, "{} channel", node.name);
    assert_eq!(core.nib.pan_id, CREDENTIALS.pan_id, "{} PAN ID", node.name);
    assert_eq!(core.nib.update_id, update_id, "{} update ID", node.name);
    assert!(has_parent, "{} has no parent", node.name);
}

/// Send `node` a leave request with Rejoin set, from `sender`.
fn ask_to_rejoin(sender: &SimNode, node: &SimNode) {
    let mut request = vec![sender.stack().next_aps_counter()];
    request.extend_from_slice(&node.eui64.0);
    request.push(LEAVE_AND_REJOIN);
    sender
        .stack()
        .send_aps_unicast(
            node.nwk(),
            ZDP_PROFILE_ID,
            MGMT_LEAVE_REQ,
            0,
            0,
            ApsAck::None,
            None,
            30,
            request,
            None,
            false,
            TxPriority::UserNormal,
            RouteDirective::StackDecides,
        )
        .unwrap();
}

#[test]
fn test_router_rejoins_after_channel_change_and_on_leave_request() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let nodes = [
            network.add_coordinator("coordinator"),
            network.add_unjoined("router-1"),
            network.add_unjoined("router-2"),
            network.add_unjoined("rejoiner"),
        ];
        network.medium.change_topology(|topology| {
            topology.link_all(&nodes, RSSI);
        });
        network.start().await;

        let coordinator = &network[nodes[0]];
        let rejoiner = &network[nodes[3]];

        for joiner in &network.nodes[1..] {
            coordinator.stack().permit_joins(JOIN_WINDOW, true);
            joiner
                .steer()
                .await
                .unwrap_or_else(|e| panic!("{} failed to join: {e}", joiner.name));
            SimRuntime::timeout(JOIN_TIMEOUT, coordinator.joined(joiner))
                .await
                .unwrap_or_else(|_| panic!("the coordinator never learned of {}", joiner.name));
            SimRuntime::sleep(SETTLE).await;
        }

        SimRuntime::sleep(WARMUP).await;

        // Off while the rest of the network moves to another channel
        rejoiner.kill().await;

        let update_id = coordinator.stack().state.core.lock().nib.update_id + 1;
        let mut request = vec![coordinator.stack().next_aps_counter()];
        request.extend_from_slice(&(1u32 << NEW_CHANNEL).to_le_bytes());
        request.extend_from_slice(&[CHANGE_CHANNEL, update_id]);
        coordinator
            .stack()
            .send_aps_broadcast(
                BROADCAST_RX_ON_WHEN_IDLE,
                ZDP_PROFILE_ID,
                MGMT_NWK_UPDATE_REQ,
                0,
                0,
                0,
                request,
                TxPriority::UserNormal,
            )
            .unwrap();

        // The coordinator moves once the routers have had time to hear the request
        SimRuntime::sleep(BROADCAST_DELIVERY_TIME).await;
        coordinator
            .act(coordinator.ziggurat.set_nwk_update_id(update_id))
            .await
            .unwrap();
        coordinator
            .act(coordinator.ziggurat.set_channel(NEW_CHANNEL))
            .await
            .unwrap();

        SimRuntime::sleep(SETTLE).await;
        for router in &network.nodes[1..3] {
            assert_on_network(coordinator, router);
            assert_eq!(router.stack().state.core.lock().nib.channel, NEW_CHANNEL);
        }

        rejoiner.power_on().await;
        let nwk = SimRuntime::timeout(JOIN_TIMEOUT, coordinator.joined(rejoiner))
            .await
            .expect("the rejoiner never rejoined after power-on");
        assert_eq!(nwk, rejoiner.nwk());

        SimRuntime::sleep(SETTLE).await;
        assert_on_network(coordinator, rejoiner);
        assert_eq!(rejoiner.stack().state.core.lock().nib.channel, NEW_CHANNEL);
        coordinator.send(rejoiner.nwk()).await.unwrap();

        // A leave request with Rejoin set
        ask_to_rejoin(coordinator, rejoiner);

        let nwk = SimRuntime::timeout(JOIN_TIMEOUT, coordinator.joined(rejoiner))
            .await
            .expect("the rejoiner never rejoined after the leave request");
        assert_eq!(nwk, rejoiner.nwk());

        SimRuntime::sleep(SETTLE).await;
        assert_on_network(coordinator, rejoiner);
        coordinator.send(rejoiner.nwk()).await.unwrap();
    });
}

/// Routers that reach the coordinator only through the gateway: more than one rejoin
/// tries as parents
const ROUTERS_BEHIND_GATEWAY: usize = 6;
/// The coordinator is off longer than the gateway's first rejoin takes
const OUTAGE: Duration = Duration::from_secs(300);
/// Longer than the wait before the first retry after the outage
const RECOVERY: Duration = Duration::from_secs(20 * 60);
/// Longer than any wait before a retry that starts in it
const OBSERVATION: Duration = Duration::from_secs(60 * 60);
const POLL: Duration = Duration::from_secs(1);

fn rejoins(node: &SimNode) -> bool {
    node.stack().state.core.lock().rejoin.is_some()
}

async fn wait_until_rejoins(node: &SimNode, rejoining: bool) {
    while rejoins(node) != rejoining {
        SimRuntime::sleep(POLL).await;
    }
}

/// A coordinator, a gateway and the routers behind it, in this order. The coordinator is
/// off, and the gateway lost its trust center and rejoins.
async fn network_in_outage() -> Network {
    let mut network = Network::new(Params::default());
    let coordinator = network.add_coordinator("coordinator");
    let gateway = network.add_unjoined("gateway");
    let behind: Vec<_> = (0..ROUTERS_BEHIND_GATEWAY)
        .map(|router| network.add_unjoined(&format!("behind-{router}")))
        .collect();
    network.medium.change_topology(|topology| {
        topology.link_all(&behind, RSSI);
        topology.link(coordinator, gateway, RSSI);
        for &router in &behind {
            topology.link(gateway, router, RSSI);
            topology.cut(coordinator, router);
        }
    });
    network.start().await;

    let coordinator = &network.nodes[0];
    let gateway = &network.nodes[1];

    for joiner in &network.nodes[1..] {
        coordinator.stack().permit_joins(JOIN_WINDOW, true);
        SimRuntime::sleep(SETTLE).await;
        joiner
            .steer()
            .await
            .unwrap_or_else(|e| panic!("{} failed to join: {e}", joiner.name));
        SimRuntime::timeout(JOIN_TIMEOUT, coordinator.joined(joiner))
            .await
            .unwrap_or_else(|_| panic!("the coordinator never learned of {}", joiner.name));
        SimRuntime::sleep(SETTLE).await;
    }

    // A router checks its contact with the trust center when it starts
    coordinator.kill().await;
    gateway.kill().await;
    gateway.power_on().await;
    SimRuntime::timeout(OUTAGE, wait_until_rejoins(gateway, true))
        .await
        .expect("the gateway never noticed that the trust center is gone");
    network
}

/// The network once the coordinator came back. On this seed, a gateway that doesn't stop
/// keeps failing to rejoin after the outage too.
async fn network_after_outage() -> Network {
    let network = network_in_outage().await;
    SimRuntime::sleep(OUTAGE).await;

    network.nodes[0].power_on().await;
    network
}

#[test]
fn test_router_stops_rejoining_once_the_trust_center_is_back() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let network = network_after_outage().await;
        let gateway = &network.nodes[1];

        SimRuntime::sleep(RECOVERY).await;
        SimRuntime::timeout(OBSERVATION, wait_until_rejoins(gateway, true))
            .await
            .expect_err("the gateway still rejoins");
        network.nodes[0].send(network.nodes[2].nwk()).await.unwrap();
    });
}

#[test]
fn test_leave_request_keeps_a_rejoin_going_once_the_trust_center_is_back() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let network = network_after_outage().await;
        let gateway = &network.nodes[1];

        // The request comes while the gateway waits to rejoin again
        wait_until_rejoins(gateway, false).await;
        SimRuntime::sleep(SETTLE).await;
        ask_to_rejoin(&network.nodes[0], gateway);

        SimRuntime::timeout(RECOVERY, wait_until_rejoins(gateway, true))
            .await
            .expect("the gateway never rejoined after the leave request");

        wait_until_rejoins(gateway, false).await;
        SimRuntime::timeout(OBSERVATION, wait_until_rejoins(gateway, true))
            .await
            .expect_err("the rejoin after the leave request didn't work");
    });
}

#[test]
fn test_leave_request_during_the_outage_waits_for_the_trust_center() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let network = network_in_outage().await;
        let gateway = &network.nodes[1];

        // The request comes from a router behind the gateway, between two rejoins
        wait_until_rejoins(gateway, false).await;
        SimRuntime::sleep(SETTLE).await;
        ask_to_rejoin(&network.nodes[2], gateway);

        // A secure rejoin through a router behind the gateway would work without the
        // trust center, and end the rejoins
        SimRuntime::sleep(OUTAGE).await;
        SimRuntime::timeout(RECOVERY, wait_until_rejoins(gateway, true))
            .await
            .expect("the gateway rejoined without its trust center");
        wait_until_rejoins(gateway, false).await;

        network.nodes[0].power_on().await;
        SimRuntime::timeout(RECOVERY, wait_until_rejoins(gateway, true))
            .await
            .expect("the gateway forgot the leave request");

        wait_until_rejoins(gateway, false).await;
        SimRuntime::timeout(OBSERVATION, wait_until_rejoins(gateway, true))
            .await
            .expect_err("the rejoin after the leave request didn't work");
    });
}
