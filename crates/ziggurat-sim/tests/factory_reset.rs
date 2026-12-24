//! A router that lost its NWK frame counter joins the same network again.

use std::time::Duration;

use ziggurat_driver::zigbee_stack::Persisted;
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimNode, SimRuntime, init_logging};

const SEED: u64 = 1;
const RSSI: f64 = -60.0;

const JOIN_WINDOW: u64 = 60;
const JOIN_TIMEOUT: Duration = Duration::from_secs(30);
/// Enough link status frames to put the counter past what a join uses
const UPTIME: Duration = Duration::from_secs(1800);

async fn join(coordinator: &SimNode, router: &SimNode) {
    coordinator.stack().permit_joins(JOIN_WINDOW, true);
    steer(coordinator, router).await;
}

async fn steer(coordinator: &SimNode, router: &SimNode) {
    router
        .steer()
        .await
        .unwrap_or_else(|e| panic!("{} failed to join: {e}", router.name));
    SimRuntime::timeout(JOIN_TIMEOUT, coordinator.joined(router))
        .await
        .unwrap_or_else(|_| panic!("the coordinator never learned of {}", router.name));
}

async fn factory_reset(router: &SimNode) {
    router.act(router.ziggurat.factory_reset()).await.unwrap();
    // The reset erased the counter, and a node needs one to start
    router
        .ziggurat
        .write(Persisted::NwkFrameCounter(0))
        .await
        .unwrap();
}

/// `leaves` has the router announce that it leaves before its reset, which removes it
/// from the coordinator's neighbor table.
fn join_again_after_factory_reset(leaves: bool) {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let nodes = [
            network.add_coordinator("coordinator"),
            network.add_unjoined("router"),
        ];
        network.medium.change_topology(|topology| {
            topology.link_all(&nodes, RSSI);
        });
        network.start().await;

        let coordinator = &network[nodes[0]];
        let router = &network[nodes[1]];

        join(coordinator, router).await;
        SimRuntime::sleep(UPTIME).await;

        if leaves {
            router.act(router.ziggurat.leave()).await.unwrap();
        }
        factory_reset(router).await;

        join(coordinator, router).await;
        coordinator.send(router.nwk()).await.unwrap();
    });
}

#[test]
fn test_router_joins_again_after_a_factory_reset() {
    join_again_after_factory_reset(false);
}

#[test]
fn test_router_joins_again_after_a_leave_and_a_factory_reset() {
    join_again_after_factory_reset(true);
}

/// The parent is a router, and the trust center's network key reaches the device through it.
#[test]
fn test_router_joins_again_through_a_router_after_a_factory_reset() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let nodes = [
            network.add_coordinator("coordinator"),
            network.add_unjoined("parent"),
            network.add_unjoined("router"),
        ];
        network.medium.change_topology(|topology| {
            topology.link(nodes[0], nodes[1], RSSI);
            topology.link(nodes[1], nodes[2], RSSI);
        });
        network.start().await;

        let coordinator = &network[nodes[0]];
        let parent = &network[nodes[1]];
        let router = &network[nodes[2]];

        let join_through_parent = async || {
            coordinator.stack().permit_joins(JOIN_WINDOW, false);
            parent.stack().permit_joins(JOIN_WINDOW, true);
            steer(coordinator, router).await;
        };

        join(coordinator, parent).await;
        join_through_parent().await;
        SimRuntime::sleep(UPTIME).await;

        factory_reset(router).await;

        join_through_parent().await;
        coordinator.send(router.nwk()).await.unwrap();
    });
}
