//! Routers whose path to the coordinator breaks do not send its frames in a circle.

use std::time::Duration;

use ziggurat_driver::ziggurat_ieee_802154::types::Nwk;
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimNode, SimRuntime, init_logging};

const SEED: u64 = 1;
const RSSI: f64 = -60.0;
/// Time for link statuses and many-to-one routes to settle
const WARMUP: Duration = Duration::from_secs(120);
/// Long enough for a lost neighbor to age out, and for a few many-to-one route requests
const REPAIR: Duration = Duration::from_secs(240);

/// The next hop `node` has a route to `destination` through.
fn next_hop(node: &SimNode, destination: Nwk) -> Option<Nwk> {
    let stack = node.stack();
    let core = stack.state.core.lock();
    core.nib.routing.next_hop(destination)
}

/// The near router loses its link to the coordinator, and takes the far router's detour.
/// The far router has to take the detour too: its old route through the near router is
/// cheaper, but it no longer exists.
#[test]
fn test_lost_link_does_not_leave_a_routing_loop() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let coordinator = network.add_coordinator("coordinator");
        let near = network.add_router("near", Nwk(1));
        let far = network.add_router("far", Nwk(2));
        let detour_a = network.add_router("detour-a", Nwk(3));
        let detour_b = network.add_router("detour-b", Nwk(4));

        // Two hops from the far router to the coordinator, or three over the detour
        network.medium.change_topology(|topology| {
            topology
                .link(coordinator, near, RSSI)
                .link(near, far, RSSI)
                .link(far, detour_a, RSSI)
                .link(detour_a, detour_b, RSSI)
                .link(detour_b, coordinator, RSSI);
        });

        network.start().await;
        SimRuntime::sleep(WARMUP).await;

        let destination = network[coordinator].nwk();
        assert_eq!(
            next_hop(&network[far], destination),
            Some(network[near].nwk())
        );

        network.medium.change_topology(|topology| {
            topology.cut(coordinator, near);
        });
        SimRuntime::sleep(REPAIR).await;

        assert_eq!(
            next_hop(&network[near], destination),
            Some(network[far].nwk())
        );
        assert_eq!(
            next_hop(&network[far], destination),
            Some(network[detour_a].nwk())
        );

        for router in [near, far] {
            network[router].send(destination).await.expect("delivered");
        }
    });
}
