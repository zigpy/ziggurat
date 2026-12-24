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
    router
        .steer()
        .await
        .unwrap_or_else(|e| panic!("{} failed to join: {e}", router.name));
    SimRuntime::timeout(JOIN_TIMEOUT, coordinator.joined(router))
        .await
        .unwrap_or_else(|_| panic!("the coordinator never learned of {}", router.name));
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
        router.act(router.ziggurat.factory_reset()).await.unwrap();
        // The reset erased the counter, and a node needs one to start
        router
            .ziggurat
            .write(Persisted::NwkFrameCounter(0))
            .await
            .unwrap();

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
