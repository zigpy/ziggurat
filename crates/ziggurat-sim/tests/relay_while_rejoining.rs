//! A router rejoins while the coordinator is off, and goes on relaying for its neighbors.

use std::time::Duration;

use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimRuntime, init_logging};

const SEED: u64 = 1;
const RSSI: f64 = -60.0;

const JOIN_WINDOW: u64 = 60;
const JOIN_TIMEOUT: Duration = Duration::from_secs(60);
const SETTLE: Duration = Duration::from_secs(10);
/// Long enough for every router's first trust center contact check
const WARMUP: Duration = Duration::from_secs(60);
/// Before the first rejoin, which follows three unanswered node descriptor requests
const RESTARTED: Duration = Duration::from_secs(20);

const REJOINS: usize = 2;
/// Over these rejoins
const MESSAGES: u32 = 220;
const SEND_INTERVAL: Duration = Duration::from_secs(1);
/// The longest trip away is two seconds, in the second rejoin
const LOST_IN_A_ROW: usize = 2;

#[test]
fn test_router_relays_while_it_rejoins_without_a_trust_center() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let coordinator = network.add_coordinator("coordinator");
        let relay = network.add_unjoined("relay");
        let ends = [
            network.add_unjoined("router-1"),
            network.add_unjoined("router-2"),
        ];
        network.medium.change_topology(|topology| {
            for other in [coordinator, ends[0], ends[1]] {
                topology.link(relay, other, RSSI);
            }
        });
        network.start().await;

        let coordinator = &network[coordinator];
        let relay = &network[relay];
        let [from, to] = ends.map(|end| &network[end]);

        for joiner in [relay, from, to] {
            coordinator.stack().permit_joins(JOIN_WINDOW, true);
            if joiner.id != relay.id {
                relay.stack().permit_joins(JOIN_WINDOW, true);
            }
            joiner
                .steer()
                .await
                .unwrap_or_else(|e| panic!("{} failed to join: {e}", joiner.name));
            SimRuntime::timeout(JOIN_TIMEOUT, coordinator.joined(joiner))
                .await
                .unwrap_or_else(|_| panic!("the coordinator never learned of {}", joiner.name));
            SimRuntime::sleep(SETTLE).await;
        }
        SimRuntime::sleep(WARMUP).await;

        // The relay restarts and finds no trust center
        coordinator.kill().await;
        relay.kill().await;
        relay.power_on().await;
        SimRuntime::sleep(RESTARTED).await;

        // One message a second, whatever became of the one before
        let to = to.nwk();
        let sends = (0..MESSAGES).map(|i| async move {
            SimRuntime::sleep(SEND_INTERVAL * i).await;
            let rejoining = relay.stack().state.core.lock().rejoin.is_some();
            (rejoining, from.send(to).await.is_ok())
        });
        let (rejoining, delivered): (Vec<_>, Vec<_>) =
            futures::future::join_all(sends).await.into_iter().unzip();

        // Without the rejoins, the relay would lose nothing either
        let rejoins = rejoining
            .chunk_by(|a, b| a == b)
            .filter(|run| run[0])
            .count();
        assert_eq!(rejoins, REJOINS, "the relay did not rejoin twice");

        let longest = delivered
            .split(|&delivered| delivered)
            .map(<[bool]>::len)
            .max()
            .unwrap();

        assert!(
            longest <= LOST_IN_A_ROW,
            "{longest} messages in a row were lost"
        );
    });
}
