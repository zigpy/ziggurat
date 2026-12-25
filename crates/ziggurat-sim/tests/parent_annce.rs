//! A router announces its end device children, and their new parent claims them back.

use std::time::Duration;

use ziggurat_driver::zigbee_stack::neighbors::ChildDescriptor;
use ziggurat_driver::zigbee_stack::{NwkDeviceType, TxPriority};
use ziggurat_driver::ziggurat_ieee_802154::types::{Eui64, Nwk};
use ziggurat_driver::ziggurat_zigbee::nwk::activity::ActivityParams;
use ziggurat_driver::ziggurat_zigbee::nwk::frame::BROADCAST_ALL_ROUTERS_AND_COORDINATOR;
use ziggurat_driver::ziggurat_zigbee::zdp::{ZDP_PROFILE_ID, ZdpClusterId};
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::network::SimNode;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimRuntime, init_logging};

const RSSI: f64 = -60.0;
/// Time for link statuses to build the neighbor tables
const WARMUP: Duration = Duration::from_secs(60);
const SETTLE: Duration = Duration::from_secs(5);

/// The most children one Parent_annce has room for. A Parent_annce_rsp is a byte longer
/// and has room for nine.
const CHILD_COUNT: u8 = 10;

const fn child_eui64(index: u8) -> Eui64 {
    Eui64([index, 0, 0, 0, 0, 0, 0, 0xCC])
}

/// Give `node` end device children, restored or heard from since.
fn add_children(node: &SimNode, heard_from: bool) {
    let stack = node.stack();
    let now = stack.core_now();
    let mut core = stack.state.core.lock();

    for index in 0..CHILD_COUNT {
        core.nib.neighbors.restore_child(
            ChildDescriptor {
                eui64: child_eui64(index),
                network_address: Nwk(0x4000 + u16::from(index)),
                device_type: NwkDeviceType::EndDevice,
                rx_on_when_idle: false,
                device_timeout: None,
            },
            now,
            ActivityParams {
                initial_count: 0,
                period: Duration::from_secs(15),
            },
        );

        if heard_from {
            core.nib
                .neighbors
                .refresh_child_timeout(Some(child_eui64(index)), None, now);
        }
    }
}

fn child_count(node: &SimNode) -> usize {
    let stack = node.stack();
    let core = stack.state.core.lock();
    core.nib.neighbors.end_device_children().len()
}

#[test]
fn test_a_full_parent_announcement_is_answered() {
    init_logging();

    Sim::new(1).block_on(async {
        let mut network = Network::new(Params::default());
        let new_parent = network.add_coordinator("new-parent");
        let old_parent = network.add_router("old-parent", Nwk(1));
        network.medium.change_topology(|topology| {
            topology.link(new_parent, old_parent, RSSI);
        });
        network.start().await;
        SimRuntime::sleep(WARMUP).await;

        let new_parent = &network[new_parent];
        let old_parent = &network[old_parent];
        add_children(new_parent, true);
        add_children(old_parent, false);

        // Our own announcements hold fewer children, other stacks fill the frame
        let mut announcement = vec![0x01, CHILD_COUNT];
        for index in 0..CHILD_COUNT {
            announcement.extend(child_eui64(index).0);
        }
        old_parent
            .stack()
            .send_aps_broadcast(
                BROADCAST_ALL_ROUTERS_AND_COORDINATOR,
                ZDP_PROFILE_ID,
                ZdpClusterId::ParentAnnce as u16,
                0,
                0,
                0,
                announcement,
                TxPriority::UserNormal,
            )
            .expect("the announcement fits one frame");
        SimRuntime::sleep(SETTLE).await;

        assert_eq!(child_count(new_parent), usize::from(CHILD_COUNT));
        assert_eq!(child_count(old_parent), 0);
    });
}
