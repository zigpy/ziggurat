//! A router joins while several networks are in range, and only one of them lets it in.

// - a closed network beacons without permitting joins
// - a denying network permits joins in its beacon, then closes before the joiner
//   associates, so its association responses deny the joiner
// - a blackhole network accepts the association, but its trust center withholds the
//   network key
// - the good network is open and correct
//
// The good coordinator is heard more weakly than the bad parents, so steering ranks it
// last and tries the bad networks first.

use std::time::Duration;

use ziggurat_driver::zigbee_stack::NwkDeviceType;
use ziggurat_driver::ziggurat_ieee_802154::types::{Eui64, Key, Nwk, PanId};
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::network::{CREDENTIALS, Credentials, Provisioning};
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimRuntime, init_logging};

const SEED: u64 = 1;

const RSSI: f64 = -60.0;
/// A good link, but weaker than the bad parents
const GOOD_COORDINATOR_RSSI: f64 = -90.0;

/// Longer than steering takes when every attempt on every open network fails
const JOIN_TIMEOUT: Duration = Duration::from_secs(600);
/// After the joiner heard the denying network's beacon, before it associates
const DENY_AFTER: Duration = Duration::from_millis(150);
const SETTLE: Duration = Duration::from_secs(5);

const CLOSED: Credentials = Credentials {
    pan_id: PanId(0x2001),
    extended_pan_id: Eui64([0x01, 0, 0, 0, 0, 0, 0, 0xDD]),
    network_key: Key([0x11; 16]),
};

const DENYING: Credentials = Credentials {
    pan_id: PanId(0x2002),
    extended_pan_id: Eui64([0x02, 0, 0, 0, 0, 0, 0, 0xDD]),
    network_key: Key([0x22; 16]),
};

const BLACKHOLE: Credentials = Credentials {
    pan_id: PanId(0x2003),
    extended_pan_id: Eui64([0x03, 0, 0, 0, 0, 0, 0, 0xDD]),
    network_key: Key([0x33; 16]),
};

#[test]
fn test_router_joins_the_one_good_network() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let good = network.add_coordinator("good-coordinator");

        let closed = network.add_provisioned(
            "closed-coordinator",
            Provisioning {
                device_type: NwkDeviceType::Coordinator,
                nwk: Nwk(0x0000),
                depth: 0,
                trust_center: None,
                credentials: CLOSED,
            },
        );
        let denying = network.add_provisioned(
            "denying-coordinator",
            Provisioning {
                device_type: NwkDeviceType::Coordinator,
                nwk: Nwk(0x0000),
                depth: 0,
                trust_center: None,
                credentials: DENYING,
            },
        );
        let blackhole = network.add_provisioned(
            "blackhole-coordinator",
            Provisioning {
                device_type: NwkDeviceType::Coordinator,
                nwk: Nwk(0x0000),
                depth: 0,
                trust_center: None,
                credentials: BLACKHOLE,
            },
        );
        let blackhole_router = network.add_provisioned(
            "blackhole-router",
            Provisioning {
                device_type: NwkDeviceType::Router,
                nwk: Nwk(0x0001),
                depth: 1,
                trust_center: Some(blackhole),
                credentials: BLACKHOLE,
            },
        );
        let joiner = network.add_unjoined("joiner");

        network.medium.change_topology(|topology| {
            topology.link_all(
                &[good, closed, denying, blackhole, blackhole_router, joiner],
                RSSI,
            );
            topology.link(good, joiner, GOOD_COORDINATOR_RSSI);
        });

        network.start().await;
        SimRuntime::sleep(SETTLE).await;

        let good = &network[good];
        let denying = &network[denying];
        let joiner = &network[joiner];

        // The closed network and the blackhole's trust center never permit joins
        good.stack().permit_joins(JOIN_TIMEOUT.as_secs(), true);
        denying.stack().permit_joins(JOIN_TIMEOUT.as_secs(), true);
        network[blackhole_router]
            .stack()
            .permit_joins(JOIN_TIMEOUT.as_secs(), true);

        let (steered, ()) =
            futures::future::join(SimRuntime::timeout(JOIN_TIMEOUT, joiner.steer()), async {
                SimRuntime::sleep(DENY_AFTER).await;
                denying.stack().permit_joins(0, true);
            })
            .await;

        let stack = steered
            .unwrap_or_else(|_| panic!("the join took longer than {JOIN_TIMEOUT:?}"))
            .unwrap_or_else(|e| panic!("the joiner failed to join: {e}"));

        let (pan_id, extended_pan_id, has_key) = {
            let core = stack.state.core.lock();
            (
                core.nib.pan_id,
                core.nib.extended_pan_id,
                core.has_unique_link_key(good.eui64),
            )
        };
        assert_eq!(pan_id, CREDENTIALS.pan_id);
        assert_eq!(extended_pan_id, CREDENTIALS.extended_pan_id);
        assert!(
            has_key,
            "the joiner holds no unique link key with the good trust center"
        );

        SimRuntime::timeout(Duration::from_secs(30), good.joined(joiner))
            .await
            .expect("the good coordinator never learned of the joiner");
    });
}
