//! A radio that cannot send for a while, such as over a lost USB connection. The mesh around
//! it has not changed, so the routes through it stay.

use std::time::Duration;

use ziggurat_driver::zigbee_stack::DeliveryError;
use ziggurat_driver::ziggurat_ieee_802154::types::Nwk;
use ziggurat_phy::{RadioError, TxResult};
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::topology::{NodeId, Params};
use ziggurat_sim::{Network, Sim, SimNode, SimRuntime, init_logging};

const SEED: u64 = 1;
const RSSI: f64 = -60.0;
/// Time for link statuses to build the neighbor tables
const WARMUP: Duration = Duration::from_secs(60);
/// Time for a route record to arrive
const SETTLE: Duration = Duration::from_secs(2);
/// Time for a relay to give up on a frame, before anything repairs the route
const RELAY_ATTEMPTS: Duration = Duration::from_millis(500);

const ROUTER: Nwk = Nwk(1);
const FAR: Nwk = Nwk(2);

/// A coordinator, a router, and a router only the first router reaches. The coordinator
/// has a route to the far one.
async fn line() -> (Network, [NodeId; 3]) {
    let mut network = Network::new(Params::default());
    let line = [
        network.add_coordinator("coordinator"),
        network.add_router("router", ROUTER),
        network.add_router("far", FAR),
    ];
    network.medium.change_topology(|topology| {
        for pair in line.windows(2) {
            topology.link(pair[0], pair[1], RSSI);
        }
    });
    network.start().await;
    SimRuntime::sleep(WARMUP).await;

    network[line[0]].send(FAR).await.unwrap();
    SimRuntime::sleep(SETTLE).await;
    assert_eq!(next_hop(&network[line[0]], FAR), Some(ROUTER));

    (network, line)
}

fn next_hop(node: &SimNode, destination: Nwk) -> Option<Nwk> {
    let stack = node.stack();
    let core = stack.state.core.lock();
    core.nib.routing.next_hop(destination)
}

fn has_route_record(node: &SimNode, destination: Nwk) -> bool {
    let stack = node.stack();
    let core = stack.state.core.lock();
    core.nib.routing.route_record(destination).is_some()
}

#[test]
fn test_routes_stay_while_the_radio_cannot_send() {
    init_logging();

    for fault in [Err(RadioError::TransportClosed), Ok(TxResult::Failed)] {
        Sim::new(SEED).block_on(async {
            let (network, line) = line().await;
            let coordinator = &network[line[0]];
            assert!(has_route_record(coordinator, FAR));

            coordinator.radio.set_fault(Some(fault));
            let error = coordinator.send(FAR).await.unwrap_err();
            assert!(matches!(
                error,
                DeliveryError::Radio(_) | DeliveryError::TransmitFailed(_)
            ));
            coordinator.radio.set_fault(None);

            assert_eq!(next_hop(coordinator, FAR), Some(ROUTER));
            assert!(has_route_record(coordinator, FAR));
            coordinator.send(FAR).await.unwrap();
        });
    }
}

#[test]
fn test_relay_keeps_its_route_while_its_radio_cannot_send() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let (network, line) = line().await;
        let far = &network[line[2]];
        let router = &network[line[1]];
        far.send(Nwk(0)).await.unwrap();
        assert_eq!(next_hop(router, Nwk(0)), Some(Nwk(0)));

        // It still receives the frame it is to relay
        router
            .radio
            .set_fault(Some(Err(RadioError::TransportClosed)));
        SimRuntime::timeout(RELAY_ATTEMPTS, far.send(Nwk(0)))
            .await
            .unwrap_err();
        router.radio.set_fault(None);

        assert_eq!(next_hop(router, Nwk(0)), Some(Nwk(0)));
    });
}

#[test]
fn test_routes_through_a_dead_next_hop_are_dropped() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let (network, line) = line().await;
        let coordinator = &network[line[0]];

        network[line[1]].kill().await;
        let error = coordinator.send(FAR).await.unwrap_err();
        assert!(matches!(error, DeliveryError::NwkNoAck { .. }));

        assert_eq!(next_hop(coordinator, FAR), None);
        assert!(!has_route_record(coordinator, FAR));
    });
}
