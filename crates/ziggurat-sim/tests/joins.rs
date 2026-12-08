//! Routers join one at a time, each through a parent drawn from the nodes already joined.

// Only the chosen parent permits direct joins, so its beacon is the only one offering
// association. The trust center keeps its join window open to authorize the joins
// routers report.

use std::f64::consts::TAU;
use std::time::Duration;

use rand::rngs::Xoshiro256PlusPlus;
use rand::{RngExt, SeedableRng};
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, NodeId, Sim, SimRuntime, init_logging};

const SEED: u64 = 1;
const ROUTERS: usize = 30;

/// Metres between a router and its parent
const MIN_PARENT_DISTANCE: f64 = 5.0;
const MAX_PARENT_DISTANCE: f64 = 15.0;

const JOIN_WINDOW: u64 = 60;
const JOIN_TIMEOUT: Duration = Duration::from_secs(30);
/// Time for a join permit to reach every router before the next join closes it
const SETTLE: Duration = Duration::from_secs(10);

#[test]
fn test_routers_join_through_random_parents() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        network.add_coordinator("coordinator");
        for router in 1..=ROUTERS {
            network.add_unjoined(&format!("router-{router:02}"));
        }

        // Every router stands near a parent drawn from the nodes before it
        let mut rng = Xoshiro256PlusPlus::seed_from_u64(SEED);
        let mut parents = vec![0];
        let mut positions = vec![(0.0, 0.0)];

        for router in 1..=ROUTERS {
            let parent = rng.random_range(0..router);
            let angle = rng.random::<f64>() * TAU;
            let distance = rng.random_range(MIN_PARENT_DISTANCE..MAX_PARENT_DISTANCE);
            let (x, y) = positions[parent];

            parents.push(parent);
            positions.push((
                distance.mul_add(angle.cos(), x),
                distance.mul_add(angle.sin(), y),
            ));
        }

        network.medium.change_topology(|topology| {
            for (node, &(x, y)) in positions.iter().enumerate() {
                topology.place(NodeId(node), x, y);
            }
        });
        network.start().await;

        let coordinator = &network.nodes[0];

        for (router, &parent) in parents.iter().enumerate().skip(1) {
            let parent_node = &network.nodes[parent];
            let joiner = &network.nodes[router];

            // The previous join opened every router
            for node in &network.nodes[..router] {
                node.stack().permit_joins(0, true);
            }
            coordinator.stack().permit_joins(JOIN_WINDOW, parent == 0);
            parent_node.stack().permit_joins(JOIN_WINDOW, true);

            let stack = joiner
                .steer()
                .await
                .unwrap_or_else(|e| panic!("{} failed to join: {e}", joiner.name));
            let nwk = SimRuntime::timeout(JOIN_TIMEOUT, coordinator.joined(joiner))
                .await
                .unwrap_or_else(|_| panic!("the coordinator never learned of {}", joiner.name));

            let parent_stack = parent_node.stack();
            let (parent_depth, is_child) = {
                let core = parent_stack.state.core.lock();
                let is_child = core
                    .nib
                    .neighbors
                    .entries()
                    .any(|entry| entry.extended_address == joiner.eui64 && entry.is_child());
                (core.nib.depth, is_child)
            };
            let (joiner_nwk, joiner_depth, joiner_has_key) = {
                let core = stack.state.core.lock();
                (
                    core.nib.network_address,
                    core.nib.depth,
                    core.has_unique_link_key(coordinator.eui64),
                )
            };

            assert_eq!(nwk, joiner_nwk);
            assert!(
                is_child,
                "{} does not hold {} as a child",
                parent_node.name, joiner.name
            );
            assert_eq!(joiner_depth, parent_depth + 1);
            assert!(
                joiner_has_key,
                "{} holds no unique trust center link key",
                joiner.name
            );

            assert!(
                coordinator
                    .stack()
                    .state
                    .core
                    .lock()
                    .has_unique_link_key(joiner.eui64),
                "the trust center holds no unique link key for {}",
                joiner.name
            );

            SimRuntime::sleep(SETTLE).await;
        }
    });
}
