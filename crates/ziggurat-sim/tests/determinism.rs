//! The same seed puts the same frames on air, here on four nodes in a line.

use std::time::Duration;

use ziggurat_driver::zigbee_stack::ZigbeeNotification;
use ziggurat_driver::ziggurat_ieee_802154::types::Nwk;
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::medium::AirFrame;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimRuntime, init_logging};

const RSSI: f64 = -60.0;
const ON_OFF_CLUSTER: u16 = 0x0006;
/// Time for link statuses to build the neighbor tables
const WARMUP: Duration = Duration::from_secs(60);

/// The frames on air while the coordinator reaches the far end of the line.
fn send_down_the_line(seed: u64) -> Vec<AirFrame> {
    Sim::new(seed).block_on(async {
        let mut network = Network::new(Params::default());
        let line = [
            network.add_coordinator("coordinator"),
            network.add_router("router-1", Nwk(1)),
            network.add_router("router-2", Nwk(2)),
            network.add_router("router-3", Nwk(3)),
        ];
        network.medium.change_topology(|topology| {
            for pair in line.windows(2) {
                topology.link(pair[0], pair[1], RSSI);
            }
        });

        network.medium.record();
        network.start().await;
        SimRuntime::sleep(WARMUP).await;

        let coordinator = &network[line[0]];
        let far = &network[line[3]];
        coordinator.send(far.nwk()).await.unwrap();

        let received = far
            .notification(|notification| {
                matches!(
                    notification,
                    ZigbeeNotification::ReceivedApsCommand {
                        cluster_id: ON_OFF_CLUSTER,
                        ..
                    }
                )
            })
            .await;
        let ZigbeeNotification::ReceivedApsCommand { source, .. } = received else {
            unreachable!();
        };
        assert_eq!(source, coordinator.nwk());

        network.medium.take_log()
    })
}

#[test]
fn test_same_seed_same_air() {
    init_logging();
    assert_eq!(send_down_the_line(7), send_down_the_line(7));
}
