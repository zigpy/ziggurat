//! A NWK command broadcast to the whole network is relayed.

use std::time::Duration;

use ziggurat_driver::ziggurat_ieee_802154::types::{Eui64, Nwk};
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimNode, SimRuntime, init_logging};

const SEED: u64 = 1;
const RSSI: f64 = -60.0;
const CONTESTED_NWK: Nwk = Nwk(3);
/// Time for link statuses to build the neighbor tables
const WARMUP: Duration = Duration::from_secs(60);
/// Longer than a link status period and the broadcast it sets off
const CONFLICT_TIMEOUT: Duration = Duration::from_secs(30);

/// The device `node` believes to own the network address `nwk`.
fn owner(node: &SimNode, nwk: Nwk) -> Option<Eui64> {
    let stack = node.stack();
    let core = stack.state.core.lock();
    core.nib.address_map.eui64_for(nwk)
}

/// Make `node` believe that `eui64` owns the network address `nwk`.
fn claim(node: &SimNode, eui64: Eui64, nwk: Nwk) {
    let stack = node.stack();
    let mut core = stack.state.core.lock();
    core.nib.address_map.claim(eui64, nwk);
}

/// The Network Status command that reports an address conflict is a broadcast for the
/// whole network (spec 3.6.1.10.5), so the coordinator between two routers relays it.
#[test]
fn test_address_conflict_report_is_relayed() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let coordinator = network.add_coordinator("coordinator");
        let reporter = network.add_router("reporter", Nwk(1));
        let listener = network.add_router("listener", Nwk(2));
        let contested = network.add_router("contested", CONTESTED_NWK);
        network.medium.change_topology(|topology| {
            for pair in [contested, reporter, coordinator, listener].windows(2) {
                topology.link(pair[0], pair[1], RSSI);
            }
        });

        network.start().await;
        SimRuntime::sleep(WARMUP).await;

        // The reporter knows another device at the contested address, so the next link
        // status it hears from there is a conflict. No other node sees one.
        let contested = &network[contested];
        claim(&network[reporter], Eui64([0xEE; 8]), CONTESTED_NWK);
        claim(&network[coordinator], contested.eui64, CONTESTED_NWK);
        claim(&network[listener], contested.eui64, CONTESTED_NWK);

        SimRuntime::sleep(CONFLICT_TIMEOUT).await;

        // A node that hears the report forgets who owns the address
        assert_eq!(owner(&network[coordinator], CONTESTED_NWK), None);
        assert_eq!(owner(&network[listener], CONTESTED_NWK), None);
    });
}
