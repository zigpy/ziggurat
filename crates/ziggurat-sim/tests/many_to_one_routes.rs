//! A relay reports a frame it could not deliver to a concentrator.

use std::time::Duration;

use ziggurat_driver::zigbee_stack::DeliveryError;
use ziggurat_driver::ziggurat_ieee_802154::types::Nwk;
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimNode, SimRuntime, init_logging};

const SEED: u64 = 1;
const RSSI: f64 = -60.0;
/// Time for link statuses and a many-to-one route request to build the tables
const WARMUP: Duration = Duration::from_secs(90);
/// Time for a many-to-one route request to reach every router
const ADVERTISEMENT: Duration = Duration::from_secs(2);

/// The next hop `node` has a route to `destination` through.
fn next_hop(node: &SimNode, destination: Nwk) -> Option<Nwk> {
    let stack = node.stack();
    let core = stack.state.core.lock();
    core.nib.routing.next_hop(destination)
}

/// The relay loses its link to the coordinator, but still takes it for a neighbor in
/// range and sends to it directly. Its many-to-one route goes another way by then, so
/// that route is not what broke: the sender must hear of it and find another way.
#[test]
fn test_failed_direct_send_is_reported_to_the_sender() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let coordinator = network.add_coordinator("coordinator");
        let relay = network.add_router("relay", Nwk(1));
        let sender = network.add_router("sender", Nwk(2));
        let detour = network.add_router("detour", Nwk(3));
        let last = network.add_router("last", Nwk(4));

        // The sender's shortest way is through the relay. Without the relay's link to the
        // coordinator, it is through the detour
        network.medium.change_topology(|topology| {
            topology
                .link(coordinator, relay, RSSI)
                .link(relay, sender, RSSI)
                .link(relay, detour, RSSI)
                .link(sender, detour, RSSI)
                .link(detour, last, RSSI)
                .link(last, coordinator, RSSI);
        });

        network.start().await;
        SimRuntime::sleep(WARMUP).await;

        network.medium.change_topology(|topology| {
            topology.cut(coordinator, relay);
        });

        let coordinator = &network[coordinator];
        let relay = &network[relay];
        let sender = &network[sender];

        // The relay notices with a frame of its own, and the next advertisement gives it
        // a route through the detour
        let lost = relay.send(coordinator.nwk()).await;
        assert!(
            matches!(lost, Err(DeliveryError::NwkNoAck { .. })),
            "{lost:?}"
        );
        drop(
            coordinator
                .stack()
                .send_many_to_one_route_request()
                .expect("the send table has room"),
        );
        SimRuntime::sleep(ADVERTISEMENT).await;
        assert_eq!(
            next_hop(relay, coordinator.nwk()),
            Some(network[detour].nwk())
        );
        assert_eq!(next_hop(sender, coordinator.nwk()), Some(relay.nwk()));

        // The sender's frame is lost, and the relay's report makes it drop the route
        let lost = sender.send(coordinator.nwk()).await;
        assert!(
            matches!(lost, Err(DeliveryError::ApsAckTimeout)),
            "{lost:?}"
        );
        for _ in 0..3 {
            sender.send(coordinator.nwk()).await.expect("delivered");
        }
        assert_eq!(
            next_hop(sender, coordinator.nwk()),
            Some(network[detour].nwk())
        );
    });
}
