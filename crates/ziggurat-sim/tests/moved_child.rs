//! A sleepy end device moves from one router to the next.

use std::sync::Arc;
use std::time::Duration;

use ziggurat_driver::zigbee_stack::{ApsAck, NwkDeviceType, Persisted, RouteDirective, TxPriority};
use ziggurat_driver::ziggurat_ieee_802154::types::{Eui64, Nwk};
use ziggurat_driver::ziggurat_zigbee::nwk::commands::{
    NwkCommand, NwkRejoinCapabilityInformation, NwkRejoinCapabilityInformationDeviceType,
    NwkRejoinCapabilityInformationPowerSource, NwkRejoinRequestCommand,
};
use ziggurat_driver::ziggurat_zigbee::nwk::frame::{
    BROADCAST_RX_ON_WHEN_IDLE, EncryptedNwkFrame, Nsdu, NwkAuxHeader, NwkFrame, NwkFrameControl,
    NwkFrameType, NwkHeader, NwkPayload, NwkRouteDiscovery, NwkSecurityHeaderControlField,
    NwkSecurityHeaderKeyId, NwkSecurityLevel,
};
use ziggurat_ieee_802154::commands::Ieee802154DataRequestCommand;
use ziggurat_ieee_802154::{
    Ieee802154Address, Ieee802154AddressingMode, Ieee802154CommandFrame, Ieee802154CommandPayload,
    Ieee802154DataFrame, Ieee802154Frame, Ieee802154FrameControl, Ieee802154FrameHeader,
    Ieee802154FrameType, Ieee802154FrameVersion, Psdu,
};
use ziggurat_phy::{RadioConfig, RadioPhy, Receiver, TxFrame};
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::network::{CHANNEL, CREDENTIALS};
use ziggurat_sim::radio::SimRx;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, NodeId, Sim, SimNode, SimRadio, SimRuntime, init_logging};

const SEED: u64 = 1;
const RSSI: f64 = -60.0;

const OLD_PARENT: Nwk = Nwk(0x1111);
const NEW_PARENT: Nwk = Nwk(0x2222);

const DEVICE_EUI64: Eui64 = Eui64([0x5A, 0x16, 0, 0, 0, 0, 0xEE, 0x01]);
const DEVICE_NWK: Nwk = Nwk(0x6666);
const OTHER_NWK: Nwk = Nwk(0x7777);
/// The default keepalive timeout, `nwkEndDeviceTimeoutDefault`
const TIMEOUT: Duration = Duration::from_secs(256 * 60);
/// A ZCL On/Off toggle
const TOGGLE: [u8; 3] = [0x01, 0x00, 0x02];

/// A stack ignores broadcasts for nwkcBroadcastDeliveryTime after it starts, and the
/// routers need link statuses from each other
const WARMUP: Duration = Duration::from_secs(60);
const SETTLE: Duration = Duration::from_secs(2);
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(1);

/// A sleepy end device without a stack.
struct Device {
    radio: Arc<SimRadio>,
    rx: SimRx,
    nwk: Nwk,
    counter: u8,
}

impl Device {
    fn new(network: &Network) -> Self {
        let radio = SimRadio::new(&network.medium, "device", DEVICE_EUI64);
        let rx = radio.subscribe_rx();
        Self {
            radio,
            rx,
            nwk: DEVICE_NWK,
            counter: 0,
        }
    }

    async fn set_address(&mut self, nwk: Nwk) {
        self.nwk = nwk;
        self.radio
            .reconfigure(&RadioConfig {
                channel: CHANNEL,
                short_address: nwk,
                extended_address: DEVICE_EUI64,
                pan_id: CREDENTIALS.pan_id,
                promiscuous: false,
                rx_on_when_idle: true,
                frame_pending_short: Vec::new(),
                frame_pending_extended: Vec::new(),
            })
            .await
            .unwrap();
    }

    async fn transmit(&self, psdu: Psdu) {
        self.radio
            .transmit(TxFrame {
                psdu,
                channel: None,
                csma_ca: true,
                max_frame_retries: 3,
                max_csma_backoffs: 4,
                security_processed: true,
                tx_at: None,
            })
            .await
            .unwrap();
    }

    const fn mac_header(
        &mut self,
        frame_type: Ieee802154FrameType,
        parent: Nwk,
    ) -> Ieee802154FrameHeader {
        self.counter += 1;

        Ieee802154FrameHeader {
            frame_control: Ieee802154FrameControl {
                frame_type,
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
            sequence_number: Some(self.counter),
            dest_pan_id: Some(CREDENTIALS.pan_id),
            dest_address: Some(Ieee802154Address::Nwk(parent)),
            src_pan_id: None,
            src_address: Some(Ieee802154Address::Nwk(self.nwk)),
        }
    }

    /// Send a NWK frame secured with the network key to `parent`, broadcasts too (spec
    /// 3.6.6).
    async fn send(&mut self, parent: Nwk, destination: Nwk, radius: u8, payload: NwkPayload) {
        let header = self.mac_header(Ieee802154FrameType::Data, parent);
        let frame_type = match payload {
            NwkPayload::Command(_) => NwkFrameType::Command,
            NwkPayload::Opaque(_) => NwkFrameType::Data,
        };
        let is_command = frame_type == NwkFrameType::Command;

        let nwk_frame = NwkFrame {
            nwk_header: NwkHeader {
                frame_control: NwkFrameControl {
                    frame_type,
                    protocol_version: 2,
                    discover_route: NwkRouteDiscovery::Suppress,
                    multicast: false,
                    security: true,
                    source_route: false,
                    destination: false,
                    extended_source: is_command,
                    end_device_initiator: !is_command,
                    reserved1: 0,
                },
                destination,
                source: self.nwk,
                radius,
                sequence_number: self.counter,
                destination_ieee: None,
                source_ieee: is_command.then_some(DEVICE_EUI64),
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
                frame_counter: u32::from(self.counter),
                extended_source: Some(DEVICE_EUI64),
                key_sequence_number: 0,
            }),
            payload,
        };

        let frame = Ieee802154Frame::Data(Ieee802154DataFrame {
            header,
            payload: nwk_frame.encrypt(&CREDENTIALS.network_key),
            fcs: 0x0000,
        });
        self.transmit(frame.to_bytes_without_fcs()).await;
    }

    /// Rejoin through `parent` with the network key, asking for `nwk`.
    async fn rejoin(&mut self, parent: Nwk, nwk: Nwk) {
        self.set_address(nwk).await;

        let request = NwkCommand::RejoinRequest(NwkRejoinRequestCommand {
            capability_information: NwkRejoinCapabilityInformation {
                alternate_pan_coordinator: false,
                device_type: NwkRejoinCapabilityInformationDeviceType::EndDevice,
                power_source: NwkRejoinCapabilityInformationPowerSource::OtherPowerSource,
                receiver_on_when_idle: false,
                reserved1: 0,
                reserved2: 0,
                security_capability: false,
                allocate_address: true,
            },
        });
        self.send(parent, parent, 1, NwkPayload::Command(request))
            .await;
        SimRuntime::sleep(SETTLE).await;

        let response = self.poll(parent).await.expect("no rejoin response");
        let NwkPayload::Command(NwkCommand::RejoinResponse(response)) = response.payload else {
            panic!("not a rejoin response: {response:?}");
        };
        assert_eq!(response.network_address, nwk);
    }

    /// Announce our address with a Device_annce, sent through `parent`.
    async fn announce(&mut self, parent: Nwk) {
        // An APS broadcast to the ZDO endpoint. The counter is the one of the next frame
        let counter = self.counter + 1;
        let mut nsdu = vec![0x08, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, counter, counter];
        nsdu.extend(self.nwk.as_u16().to_le_bytes());
        nsdu.extend(DEVICE_EUI64.0);
        nsdu.push(0x80);

        let payload = NwkPayload::Opaque(Nsdu::from_slice(&nsdu).unwrap());
        self.send(parent, BROADCAST_RX_ON_WHEN_IDLE, 30, payload)
            .await;
    }

    /// Poll `parent`, and decrypt the first NWK frame it answers with.
    async fn poll(&mut self, parent: Nwk) -> Option<NwkFrame> {
        // What was sent to us before the poll never reached a sleeping device
        while SimRuntime::timeout(Duration::ZERO, self.rx.recv())
            .await
            .is_ok()
        {}

        let header = self.mac_header(Ieee802154FrameType::Command, parent);
        let frame: Ieee802154Frame = Ieee802154Frame::Command(Ieee802154CommandFrame {
            header,
            command_payload: Ieee802154CommandPayload::DataRequest(Ieee802154DataRequestCommand),
            fcs: 0x0000,
        });
        self.transmit(frame.to_bytes_without_fcs()).await;

        let own_address = Some(Ieee802154Address::Nwk(self.nwk));
        let receive = async {
            loop {
                let received = self.rx.recv().await.unwrap();
                let frame = Ieee802154Frame::from_bytes_without_fcs(&received.psdu).unwrap();
                if let Ieee802154Frame::Data(data) = frame
                    && data.header.dest_address == own_address
                {
                    let encrypted = EncryptedNwkFrame::from_bytes(data.payload).unwrap();
                    return encrypted.decrypt(&CREDENTIALS.network_key).unwrap().0;
                }
            }
        };
        SimRuntime::timeout(RECEIVE_TIMEOUT, receive).await.ok()
    }

    /// Whether a message from `sender` reaches us when we poll `parent` after it was sent.
    async fn receives_from(&mut self, sender: &SimNode, parent: Nwk) -> bool {
        send_toggle(sender, self.nwk);
        SimRuntime::sleep(SETTLE).await;

        self.poll(parent).await.is_some_and(|frame| {
            matches!(&frame.payload, NwkPayload::Opaque(payload) if payload.ends_with(&TOGGLE))
        })
    }
}

fn send_toggle(sender: &SimNode, destination: Nwk) {
    sender
        .stack()
        .send_aps_unicast(
            destination,
            0x0104,
            0x0006,
            1,
            1,
            ApsAck::None,
            None,
            30,
            TOGGLE.to_vec(),
            None,
            true,
            TxPriority::UserNormal,
            RouteDirective::StackDecides,
        )
        .unwrap();
}

/// The address under which `node` keeps the device as its child.
fn child_address(node: &SimNode) -> Option<Nwk> {
    let stack = node.stack();
    let core = stack.state.core.lock();
    core.nib
        .neighbors
        .child(DEVICE_EUI64)
        .map(|entry| entry.network_address)
}

/// The coordinator, the old parent and the new parent in a row, and a child of the old
/// parent that reaches both parents. An end device child is sleepy.
async fn setup(device_type: NwkDeviceType) -> (Network, [NodeId; 3], Device) {
    let is_router = device_type == NwkDeviceType::Router;
    let mut network = Network::new(Params::default());
    let coordinator = network.add_coordinator("coordinator");
    let old_parent = network.add_router("old-parent", OLD_PARENT);
    let new_parent = network.add_router("new-parent", NEW_PARENT);
    let mut device = Device::new(&network);
    network.medium.change_topology(|topology| {
        topology.link(coordinator, old_parent, RSSI);
        topology.link(old_parent, new_parent, RSSI);
        topology.link(old_parent, device.radio.id(), RSSI);
        topology.link(new_parent, device.radio.id(), RSSI);
    });

    network[old_parent]
        .ziggurat
        .write(Persisted::Child {
            ieee: DEVICE_EUI64,
            nwk: DEVICE_NWK,
            device_type,
            rx_on_when_idle: is_router,
            timeout: (!is_router).then_some(TIMEOUT),
        })
        .await
        .expect("no network runs yet");
    network.start().await;
    device.set_address(DEVICE_NWK).await;
    SimRuntime::sleep(WARMUP).await;

    (network, [coordinator, old_parent, new_parent], device)
}

/// Move the device to the new parent, where it asks for `nwk`.
async fn move_device(nwk: Nwk) {
    let (network, [coordinator, old_parent, new_parent], mut device) =
        setup(NwkDeviceType::EndDevice).await;
    let coordinator = &network[coordinator];
    assert!(device.receives_from(coordinator, OLD_PARENT).await);

    device.rejoin(NEW_PARENT, nwk).await;
    device.announce(NEW_PARENT).await;
    SimRuntime::sleep(SETTLE).await;

    assert!(
        device.receives_from(coordinator, NEW_PARENT).await,
        "the message didn't reach the device at its new parent"
    );
    assert_eq!(child_address(&network[new_parent]), Some(nwk));
    assert_eq!(child_address(&network[old_parent]), None);
}

#[test]
fn test_moved_child_gets_messages() {
    init_logging();
    Sim::new(SEED).block_on(move_device(DEVICE_NWK));
}

#[test]
fn test_moved_child_with_new_address_gets_messages() {
    init_logging();
    Sim::new(SEED).block_on(move_device(OTHER_NWK));
}

/// After a restart, the new parent announces its children. The old parent must not claim
/// the device back.
#[test]
fn test_moved_child_stays_with_restarted_parent() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let (network, [_, old_parent, new_parent], mut device) =
            setup(NwkDeviceType::EndDevice).await;

        // A parent only claims a child that has polled it
        device.poll(OLD_PARENT).await;
        device.rejoin(NEW_PARENT, DEVICE_NWK).await;
        device.announce(NEW_PARENT).await;
        SimRuntime::sleep(SETTLE).await;

        network[new_parent].kill().await;
        network[new_parent].power_on().await;
        SimRuntime::sleep(WARMUP).await;

        assert_eq!(child_address(&network[new_parent]), Some(DEVICE_NWK));
        assert_eq!(child_address(&network[old_parent]), None);
    });
}

/// A child that announces a new address itself, as after an address conflict, stays.
#[test]
fn test_child_announcing_new_address_stays() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let (network, [coordinator, old_parent, _], mut device) =
            setup(NwkDeviceType::EndDevice).await;

        device.set_address(OTHER_NWK).await;
        device.announce(OLD_PARENT).await;
        SimRuntime::sleep(SETTLE).await;

        assert_eq!(child_address(&network[old_parent]), Some(OTHER_NWK));
        assert!(
            device
                .receives_from(&network[coordinator], OLD_PARENT)
                .await
        );
    });
}

/// All neighbors hear the broadcasts of a router, so a copy that another router relayed
/// can reach its parent first.
#[test]
fn test_router_child_with_relayed_announcement_stays() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let (network, [_, old_parent, _], mut device) = setup(NwkDeviceType::Router).await;

        // The new address shows that the announcement reached the parent
        device.set_address(OTHER_NWK).await;
        device.announce(NEW_PARENT).await;
        SimRuntime::sleep(SETTLE).await;

        assert_eq!(child_address(&network[old_parent]), Some(OTHER_NWK));
    });
}
