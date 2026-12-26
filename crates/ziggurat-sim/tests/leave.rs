//! The coordinator removes a router from the network.

use std::time::Duration;

use ziggurat_driver::zigbee_stack::{ApsAck, RouteDirective, TxPriority, ZigbeeNotification};
use ziggurat_driver::ziggurat::StartError;
use ziggurat_driver::ziggurat_ieee_802154::types::Nwk;
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimRuntime, init_logging};

const SEED: u64 = 1;
const ROUTER: Nwk = Nwk(0x1234);

/// Time for the first link statuses
const SETTLE: Duration = Duration::from_secs(60);
const LEAVE_TIMEOUT: Duration = Duration::from_secs(10);

#[test]
fn test_client_is_told_that_the_network_was_left() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let coordinator = network.add_coordinator("coordinator");
        let router = network.add_router("router", ROUTER);
        network.medium.change_topology(|topology| {
            topology.place(coordinator, 0.0, 0.0);
            topology.place(router, 5.0, 0.0);
        });
        network.start().await;
        SimRuntime::sleep(SETTLE).await;

        let (request, _) = network[coordinator]
            .stack()
            .send_aps_unicast(
                ROUTER,
                0x0000,
                0x0034,
                0,
                0,
                ApsAck::None,
                None,
                30,
                // Mgmt_Leave_req: TSN, a zero address for the receiver itself, no flags
                vec![0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0x00],
                None,
                false,
                TxPriority::UserNormal,
                RouteDirective::StackDecides,
            )
            .expect("the send table has room");
        request.delivered().await.expect("the router is in range");

        let left = network[router]
            .notification(|notification| matches!(notification, ZigbeeNotification::NetworkLeft));
        SimRuntime::timeout(LEAVE_TIMEOUT, left)
            .await
            .expect("the client is not told that the network was left");

        // The router has no network left to start
        assert!(network[router].ziggurat.stack().is_none());
        assert!(matches!(
            network[router].ziggurat.start().await,
            Err(StartError::NoNetwork)
        ));
    });
}
