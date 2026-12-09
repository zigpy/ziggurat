//! A router rejoins after a channel change while it was off, and on a leave request.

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
        let mut request = vec![coordinator.stack().next_aps_counter()];
        request.extend_from_slice(&rejoiner.eui64.0);
        request.push(LEAVE_AND_REJOIN);
        coordinator
            .stack()
            .send_aps_unicast(
                rejoiner.nwk(),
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

        let nwk = SimRuntime::timeout(JOIN_TIMEOUT, coordinator.joined(rejoiner))
            .await
            .expect("the rejoiner never rejoined after the leave request");
        assert_eq!(nwk, rejoiner.nwk());

        SimRuntime::sleep(SETTLE).await;
        assert_on_network(coordinator, rejoiner);
        coordinator.send(rejoiner.nwk()).await.unwrap();
    });
}
