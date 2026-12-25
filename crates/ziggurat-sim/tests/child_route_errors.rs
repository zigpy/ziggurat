//! A router repairs a broken route for its end device child, which cannot do it itself.

use std::sync::Arc;
use std::time::Duration;

use ziggurat_driver::zigbee_stack::{NwkDeviceType, Persisted, ZigbeeNotification};
use ziggurat_driver::ziggurat_ieee_802154::types::{Eui64, Nwk};
use ziggurat_driver::ziggurat_zigbee::nwk::frame::{
    Nsdu, NwkAuxHeader, NwkFrame, NwkFrameControl, NwkFrameType, NwkHeader, NwkPayload,
    NwkRouteDiscovery, NwkSecurityHeaderControlField, NwkSecurityHeaderKeyId, NwkSecurityLevel,
};
use ziggurat_ieee_802154::{
    Ieee802154Address, Ieee802154AddressingMode, Ieee802154DataFrame, Ieee802154Frame,
    Ieee802154FrameControl, Ieee802154FrameHeader, Ieee802154FrameType, Ieee802154FrameVersion,
};
use ziggurat_phy::{RadioConfig, RadioPhy, TxFrame, TxResult};
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::network::{CHANNEL, CREDENTIALS};
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimNode, SimRadio, SimRuntime, init_logging};

const SEED: u64 = 1;
const RSSI: f64 = -60.0;
const CHILD_NWK: Nwk = Nwk(0x6666);
const CHILD_EUI64: Eui64 = Eui64([0x5A, 0x16, 0, 0, 0, 0, 0xEE, 0xEE]);
/// Time for link statuses to build the neighbor tables
const WARMUP: Duration = Duration::from_secs(60);
/// Time for the target's MAC ack to reach the router in use, so the first frame does not
/// fail after its arrival
const SETTLE: Duration = Duration::from_secs(2);
/// Longer than the parent holds a frame while it discovers a route
const SEND_TIMEOUT: Duration = Duration::from_secs(20);

/// An end device without a stack: it sends On/Off toggles through its parent.
struct Child {
    radio: Arc<SimRadio>,
    parent: Nwk,
}

impl Child {
    /// Send `target` a toggle numbered `counter`. Returns whether it arrived.
    async fn send(&self, target: &SimNode, counter: u8) -> bool {
        let asdu = [0x01, counter, 0x02];
        // An APS unicast to endpoint 1, without an ack: On/Off, Home Automation
        let mut nsdu = vec![0x00, 0x01, 0x06, 0x00, 0x04, 0x01, 0x01, counter];
        nsdu.extend(asdu);

        let nwk_frame = NwkFrame {
            nwk_header: NwkHeader {
                frame_control: NwkFrameControl {
                    frame_type: NwkFrameType::Data,
                    protocol_version: 2,
                    discover_route: NwkRouteDiscovery::Enable,
                    multicast: false,
                    security: true,
                    source_route: false,
                    destination: false,
                    extended_source: false,
                    end_device_initiator: true,
                    reserved1: 0,
                },
                destination: target.nwk(),
                source: CHILD_NWK,
                radius: 30,
                sequence_number: counter,
                destination_ieee: None,
                source_ieee: None,
                multicast_control: None,
                source_route: None,
            },
            aux_header: Some(NwkAuxHeader {
                security_control: NwkSecurityHeaderControlField {
                    security_level: NwkSecurityLevel::NoSecurity,
                    key_id: NwkSecurityHeaderKeyId::NetworkKey,
                    extended_nonce: true,
                    require_verified_frame_counter: false,
                },
                frame_counter: u32::from(counter),
                extended_source: Some(CHILD_EUI64),
                key_sequence_number: 0,
            }),
            payload: NwkPayload::Opaque(Nsdu::from_slice(&nsdu).unwrap()),
        };

        let frame = Ieee802154Frame::Data(Ieee802154DataFrame {
            header: Ieee802154FrameHeader {
                frame_control: Ieee802154FrameControl {
                    frame_type: Ieee802154FrameType::Data,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: true,
                    reserved1: false,
                    sequence_number_suppression: false,
                    information_elements_present: false,
                    dest_addr_mode: Ieee802154AddressingMode::Short,
                    frame_version: Ieee802154FrameVersion::Ieee2003,
                    src_addr_mode: Ieee802154AddressingMode::Short,
                },
                sequence_number: Some(counter),
                dest_pan_id: Some(CREDENTIALS.pan_id),
                dest_address: Some(Ieee802154Address::Nwk(self.parent)),
                src_pan_id: None,
                src_address: Some(Ieee802154Address::Nwk(CHILD_NWK)),
            },
            payload: nwk_frame.encrypt(&CREDENTIALS.network_key),
            fcs: 0x0000,
        });

        let sent = self
            .radio
            .transmit(TxFrame {
                psdu: frame.to_bytes_without_fcs(),
                channel: None,
                csma_ca: true,
                max_frame_retries: 3,
                max_csma_backoffs: 4,
                security_processed: true,
                tx_at: None,
            })
            .await
            .unwrap();
        assert!(matches!(sent, TxResult::Acked), "the parent is in range");

        let arrival = target.notification(|notification| {
            matches!(
                notification,
                ZigbeeNotification::ReceivedApsCommand { source, data, .. }
                    if *source == CHILD_NWK && *data == asdu
            )
        });
        SimRuntime::timeout(SEND_TIMEOUT, arrival).await.is_ok()
    }
}

/// The next hop `node` has a route to `destination` through.
fn next_hop(node: &SimNode, destination: Nwk) -> Option<Nwk> {
    let stack = node.stack();
    let core = stack.state.core.lock();
    core.nib.routing.next_hop(destination)
}

/// The report of a broken route goes to the end device that sent the frame. Its parent,
/// which relays the report, drops the route (spec 3.6.4.8.1).
#[test]
fn test_parent_repairs_the_route_of_its_child() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let coordinator = network.add_coordinator("coordinator");
        let parent = network.add_router("parent", Nwk(1));
        let left = network.add_router("left", Nwk(2));
        let right = network.add_router("right", Nwk(3));
        let target = network.add_router("target", Nwk(4));
        let radio = SimRadio::new(&network.medium, "child", CHILD_EUI64);

        // Two ways from the parent to the target
        network.medium.change_topology(|topology| {
            topology
                .link(coordinator, parent, RSSI)
                .link(radio.id(), parent, RSSI)
                .link(parent, left, RSSI)
                .link(parent, right, RSSI)
                .link(left, target, RSSI)
                .link(right, target, RSSI);
        });

        network[parent]
            .ziggurat
            .write(Persisted::Child {
                ieee: CHILD_EUI64,
                nwk: CHILD_NWK,
                device_type: NwkDeviceType::EndDevice,
                rx_on_when_idle: true,
                timeout: None,
            })
            .await
            .expect("no network runs yet");
        network.start().await;

        radio
            .reconfigure(&RadioConfig {
                channel: CHANNEL,
                short_address: CHILD_NWK,
                extended_address: CHILD_EUI64,
                pan_id: CREDENTIALS.pan_id,
                promiscuous: false,
                rx_on_when_idle: true,
                frame_pending_short: Vec::new(),
                frame_pending_extended: Vec::new(),
            })
            .await
            .unwrap();
        let child = Child {
            radio,
            parent: network[parent].nwk(),
        };
        SimRuntime::sleep(WARMUP).await;

        let target = &network[target];
        assert!(child.send(target, 1).await);
        SimRuntime::sleep(SETTLE).await;

        // The router in use loses its link to the target
        let used = next_hop(&network[parent], target.nwk()).expect("the parent has a route");
        let used = if used == network[left].nwk() {
            left
        } else {
            right
        };
        network.medium.change_topology(|topology| {
            topology.cut(used, target.id);
        });

        // The next frame is lost, and the parent finds the other way for those after it
        assert!(!child.send(target, 2).await);
        for counter in 3..6 {
            assert!(child.send(target, counter).await);
        }
    });
}
