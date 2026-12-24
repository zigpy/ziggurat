//! A relay that has no route for a frame tells the sender, which then finds another way.

use std::time::Duration;

use ziggurat_driver::zigbee_stack::DeliveryError;
use ziggurat_driver::ziggurat_ieee_802154::types::Nwk;
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimNode, SimRuntime, init_logging};

const SEED: u64 = 1;
const RSSI: f64 = -60.0;
/// Time for link statuses to build the neighbor tables
const WARMUP: Duration = Duration::from_secs(60);
/// Long enough for a silent router to age out of its neighbors' tables
const AGING: Duration = Duration::from_secs(120);

/// The next hop `node` has a route to `destination` through.
fn next_hop(node: &SimNode, destination: Nwk) -> Option<Nwk> {
    let stack = node.stack();
    let core = stack.state.core.lock();
    core.nib.routing.next_hop(destination)
}

/// Without the report, the sender keeps its route: the relay acks every frame, then
/// drops it.
#[test]
fn test_relay_without_a_route_reports_the_lost_frame() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let coordinator = network.add_coordinator("coordinator");
        let sender = network.add_router("sender", Nwk(1));
        let relay = network.add_router("relay", Nwk(2));
        let left = network.add_router("left", Nwk(3));
        let right = network.add_router("right", Nwk(4));
        let target = network.add_router("target", Nwk(5));

        // Two ways from the relay to the target
        network.medium.change_topology(|topology| {
            topology
                .link(coordinator, sender, RSSI)
                .link(sender, relay, RSSI)
                .link(relay, left, RSSI)
                .link(relay, right, RSSI)
                .link(left, target, RSSI)
                .link(right, target, RSSI);
        });

        network.start().await;
        SimRuntime::sleep(WARMUP).await;

        let target_nwk = network[target].nwk();
        network[sender].send(target_nwk).await.expect("delivered");

        // The hop in use dies while nothing is sent, so the relay drops its route
        let used = next_hop(&network[relay], target_nwk).expect("the relay has a route");
        let dead = if used == network[left].nwk() {
            left
        } else {
            right
        };
        network[dead].kill().await;
        SimRuntime::sleep(AGING).await;
        assert_eq!(next_hop(&network[relay], target_nwk), None);

        // The frame that reaches the relay now is lost. Its report makes the sender drop
        // the route, so the next frame takes the other way
        let sender = &network[sender];
        let lost = sender.send(target_nwk).await;
        assert!(
            matches!(lost, Err(DeliveryError::ApsAckTimeout)),
            "{lost:?}"
        );
        for _ in 0..3 {
            sender.send(target_nwk).await.expect("delivered");
        }
    });
}
