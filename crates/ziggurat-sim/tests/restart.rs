//! A node whose network is stopped and started again within the broadcast delivery time.

use std::time::Duration;

use ziggurat_driver::zigbee_stack::ZigbeeNotification;
use ziggurat_driver::ziggurat_ieee_802154::types::Nwk;
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimNode, SimRuntime, init_logging};

const SEED: u64 = 1;
const RSSI: f64 = -60.0;
const ROUTER: Nwk = Nwk(0x1234);

const DEVICE_ANNCE: u16 = 0x0013;
/// Well within the 9 s for which a neighbor remembers a broadcast
const ANNOUNCE_TIMEOUT: Duration = Duration::from_secs(3);

/// Wait for `node` to receive a Device_annce from `source`.
async fn announced(node: &SimNode, source: Nwk) -> bool {
    let announcement = node.notification(|notification| {
        matches!(
            notification,
            ZigbeeNotification::ReceivedApsCommand {
                source: from,
                cluster_id: DEVICE_ANNCE,
                ..
            } if *from == source
        )
    });

    SimRuntime::timeout(ANNOUNCE_TIMEOUT, announcement)
        .await
        .is_ok()
}

/// The neighbors still remember the broadcasts sent before the restart, by their source
/// and sequence number.
#[test]
fn test_broadcasts_after_a_quick_restart_are_not_duplicates() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let nodes = [
            network.add_coordinator("coordinator"),
            network.add_router("router", ROUTER),
        ];
        network.medium.change_topology(|topology| {
            topology.link_all(&nodes, RSSI);
        });
        network.start().await;

        let coordinator = &network[nodes[0]];
        let router = &network[nodes[1]];
        assert!(announced(coordinator, ROUTER).await);

        router.kill().await;
        router.power_on().await;
        assert!(
            announced(coordinator, ROUTER).await,
            "the announcement after the restart was dropped as a duplicate"
        );
    });
}
