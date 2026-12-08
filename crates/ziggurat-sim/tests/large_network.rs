//! Delivery rates of a large scattered network through router loss, a partition and joins.

use std::time::Duration;

use futures::future::join_all;
use rand::rngs::Xoshiro256PlusPlus;
use rand::{RngExt, SeedableRng};
use ziggurat_driver::ziggurat_ieee_802154::types::Nwk;
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, NodeId, Sim, SimRuntime, init_logging};

const SEED: u64 = 1;
const ROUTERS: u16 = 40;
const JOINERS: usize = 4;
/// Metres
const WIDTH: f64 = 250.0;
const HEIGHT: f64 = 150.0;

/// Time for link statuses and many-to-one routes to settle
const WARMUP: Duration = Duration::from_secs(60);
const SETTLE: Duration = Duration::from_secs(30);
const TRAFFIC: Duration = Duration::from_secs(120);
const SEND_INTERVAL: Duration = Duration::from_secs(1);
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
const KILLED: usize = 4;
const JOIN_WINDOW: u64 = 180;
const JOIN_TIMEOUT: Duration = Duration::from_secs(60);

struct Phase {
    name: &'static str,
    sent: usize,
    delivered: usize,
    /// The least share of sends that must be delivered
    floor: f64,
}

/// Sends and deliveries between the coordinator and random `routers`, over `TRAFFIC`.
async fn traffic(
    network: &Network,
    coordinator: NodeId,
    routers: &[NodeId],
    rng: &mut Xoshiro256PlusPlus,
) -> (usize, usize) {
    let count = (TRAFFIC.as_secs() / SEND_INTERVAL.as_secs()) as u32;

    let sends: Vec<_> = (0..count)
        .map(|i| {
            let router = routers[rng.random_range(0..routers.len())];
            let (from, to) = if rng.random() {
                (&network[coordinator], &network[router])
            } else {
                (&network[router], &network[coordinator])
            };

            async move {
                SimRuntime::sleep(SEND_INTERVAL * i).await;
                SimRuntime::timeout(SEND_TIMEOUT, from.send(to.nwk()))
                    .await
                    .is_ok_and(|result| result.is_ok())
            }
        })
        .collect();

    let results = join_all(sends).await;
    (
        results.len(),
        results.iter().filter(|&&delivered| delivered).count(),
    )
}

#[test]
fn test_large_network() {
    init_logging();

    let phases = Sim::new(SEED).block_on(async {
        let mut rng = Xoshiro256PlusPlus::seed_from_u64(SEED);
        let mut phases = Vec::new();

        let mut network = Network::new(Params {
            seed: SEED,
            path_loss_exponent: 3.5,
            ..Params::default()
        });
        let coordinator = network.add_coordinator("coordinator");
        let routers: Vec<NodeId> = (1..=ROUTERS)
            .map(|router| network.add_router(&format!("router-{router:02}"), Nwk(router)))
            .collect();
        let joiners: Vec<NodeId> = (1..=JOINERS)
            .map(|joiner| network.add_unjoined(&format!("joiner-{joiner}")))
            .collect();

        network
            .medium
            .change_topology(|topology| topology.scatter(WIDTH, HEIGHT));
        network.start().await;
        SimRuntime::sleep(WARMUP).await;

        let (sent, delivered) = traffic(&network, coordinator, &routers, &mut rng).await;
        phases.push(Phase {
            name: "steady",
            sent,
            delivered,
            floor: 0.9,
        });

        // Routers lose power
        let mut killed = Vec::new();
        while killed.len() < KILLED {
            let router = routers[rng.random_range(0..routers.len())];
            if !killed.contains(&router) {
                killed.push(router);
            }
        }
        for &router in &killed {
            network[router].kill().await;
        }

        let survivors: Vec<NodeId> = routers
            .iter()
            .copied()
            .filter(|router| !killed.contains(router))
            .collect();
        let (sent, delivered) = traffic(&network, coordinator, &survivors, &mut rng).await;
        phases.push(Phase {
            name: "routers lost",
            sent,
            delivered,
            floor: 0.85,
        });

        for &router in &killed {
            network[router].power_on().await;
        }
        SimRuntime::sleep(SETTLE).await;

        let (sent, delivered) = traffic(&network, coordinator, &routers, &mut rng).await;
        phases.push(Phase {
            name: "routers back",
            sent,
            delivered,
            floor: 0.85,
        });

        // A partition: every link across the middle of the floor is cut
        let west = |node: NodeId| {
            network
                .medium
                .topology(|topology| topology.position(node).0 < WIDTH / 2.0)
        };
        let (near, far): (Vec<NodeId>, Vec<NodeId>) = network
            .nodes
            .iter()
            .map(|node| node.id)
            .partition(|&node| west(node) == west(coordinator));

        network.medium.change_topology(|topology| {
            for &a in &near {
                for &b in &far {
                    topology.cut(a, b);
                }
            }
        });

        let near_routers: Vec<NodeId> = routers
            .iter()
            .copied()
            .filter(|router| near.contains(router))
            .collect();
        let (sent, delivered) = traffic(&network, coordinator, &near_routers, &mut rng).await;
        phases.push(Phase {
            name: "partitioned, near side",
            sent,
            delivered,
            floor: 0.8,
        });

        network.medium.change_topology(|topology| {
            for &a in &near {
                for &b in &far {
                    topology.restore(a, b);
                }
            }
        });
        SimRuntime::sleep(SETTLE).await;

        let (sent, delivered) = traffic(&network, coordinator, &routers, &mut rng).await;
        phases.push(Phase {
            name: "healed",
            sent,
            delivered,
            floor: 0.75,
        });

        // New routers join through whichever node they pick
        for &node in std::iter::once(&coordinator).chain(&routers) {
            network[node].stack().permit_joins(JOIN_WINDOW, true);
        }

        let mut joined = Vec::new();
        for &joiner in &joiners {
            if network[joiner].steer().await.is_ok()
                && SimRuntime::timeout(JOIN_TIMEOUT, network[coordinator].joined(&network[joiner]))
                    .await
                    .is_ok()
            {
                joined.push(joiner);
            }
        }
        phases.push(Phase {
            name: "joins",
            sent: JOINERS,
            delivered: joined.len(),
            floor: 0.75,
        });
        SimRuntime::sleep(SETTLE).await;

        let everyone: Vec<NodeId> = routers.iter().copied().chain(joined).collect();
        let (sent, delivered) = traffic(&network, coordinator, &everyone, &mut rng).await;
        phases.push(Phase {
            name: "after joins",
            sent,
            delivered,
            floor: 0.85,
        });

        phases
    });

    for phase in &phases {
        println!(
            "{:<24} {:>4}/{:<4} {:>5.1}%",
            phase.name,
            phase.delivered,
            phase.sent,
            100.0 * phase.delivered as f64 / phase.sent as f64
        );
    }

    for phase in &phases {
        let share = phase.delivered as f64 / phase.sent as f64;
        assert!(
            share >= phase.floor,
            "{}: {:.1}% delivered, below the floor of {:.1}%",
            phase.name,
            100.0 * share,
            100.0 * phase.floor
        );
    }
}
