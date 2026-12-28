//! The coordinator stops using a relay that no longer answers.

use std::time::Duration;

use ziggurat_driver::zigbee_stack::ZigbeeNotification;
use ziggurat_driver::ziggurat_ieee_802154::types::Nwk;
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimRuntime, init_logging};

const SEED: u64 = 1;
const RSSI: f64 = -60.0;
/// Usable, but costlier than `RSSI`
const WEAK_RSSI: f64 = -91.0;
/// Time for link statuses and a many-to-one route request
const WARMUP: Duration = Duration::from_secs(90);
/// Time for the last frames to pass the relay before it loses power
const SETTLE: Duration = Duration::from_secs(5);
/// Longer than a route discovery takes
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(5);

/// Whether this is the toggle `SimNode::send` sends.
fn is_toggle(notification: &ZigbeeNotification) -> bool {
    matches!(
        notification,
        ZigbeeNotification::ReceivedApsCommand { cluster_id: 0x0006, data, .. }
            if data[..] == [0x01, 0x00, 0x02]
    )
}

/// Every router reaches the coordinator through either of two relays, and uses the one
/// with the better links. It loses power.
#[test]
fn test_one_failed_send_drops_every_source_route_through_a_dead_relay() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let coordinator = network.add_coordinator("coordinator");
        let relay = network.add_router("relay", Nwk(0x0001));
        let backup = network.add_router("backup", Nwk(0x0002));
        let routers = [
            network.add_router("router-1", Nwk(0x0011)),
            network.add_router("router-2", Nwk(0x0012)),
            network.add_router("router-3", Nwk(0x0013)),
        ];
        network.medium.change_topology(|topology| {
            topology.link(relay, coordinator, RSSI);
            topology.link(backup, coordinator, WEAK_RSSI);
            topology.link(relay, backup, RSSI);
            topology.link_all(&routers, RSSI);
            for router in routers {
                topology.link(relay, router, RSSI);
                topology.link(backup, router, WEAK_RSSI);
            }
        });
        network.start().await;
        SimRuntime::sleep(WARMUP).await;

        // A route record goes out with each message
        let coordinator = &network[coordinator];
        for router in routers {
            network[router].send(coordinator.nwk()).await.unwrap();
        }
        SimRuntime::sleep(SETTLE).await;

        {
            let stack = coordinator.stack();
            let core = stack.state.core.lock();
            for router in routers {
                assert_eq!(
                    core.nib.routing.route_record(network[router].nwk()),
                    Some(&[Nwk(0x0001)][..])
                );
            }
        }

        network[relay].kill().await;

        // Nothing told the coordinator yet, so the first message is lost
        coordinator
            .send(network[routers[0]].nwk())
            .await
            .expect_err("the relay is off");

        // Every router loses its first APS ack to the same relay, so whether a message
        // arrives is checked at the router
        for router in routers {
            let router = &network[router];
            let (_, received) = futures::future::join(
                coordinator.send(router.nwk()),
                SimRuntime::timeout(DELIVERY_TIMEOUT, router.notification(is_toggle)),
            )
            .await;
            assert!(received.is_ok(), "the message to {} was lost", router.name);
        }
    });
}
