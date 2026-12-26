//! Another device announces the network address of an end device child.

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
    Ieee802154FrameType, Ieee802154FrameVersion, write_frame,
};
use ziggurat_phy::{RadioConfig, RadioPhy, Receiver, TxFrame};
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::network::{CHANNEL, CREDENTIALS};
use ziggurat_sim::radio::SimRx;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimNode, SimRadio, SimRuntime, init_logging};

const SEED: u64 = 1;
const RSSI: f64 = -60.0;
const COORDINATOR: Nwk = Nwk(0x0000);
const MAC_BROADCAST: Nwk = Nwk(0xFFFF);

const CHILD_EUI64: Eui64 = Eui64([0x5A, 0x16, 0, 0, 0, 0, 0xEE, 0x01]);
const OTHER_EUI64: Eui64 = Eui64([0x5A, 0x16, 0, 0, 0, 0, 0xEE, 0x02]);
const SHARED_NWK: Nwk = Nwk(0x6666);
const FREE_NWK: Nwk = Nwk(0x7777);
/// A ZCL On/Off toggle
const TOGGLE: [u8; 3] = [0x01, 0x00, 0x02];

/// A stack ignores broadcasts for nwkcBroadcastDeliveryTime after it starts
const WARMUP: Duration = Duration::from_secs(10);
/// The keepalive timeout of the child
const TIMEOUT: Duration = Duration::from_secs(60);
const POLL_INTERVAL: Duration = Duration::from_secs(20);
const SETTLE: Duration = Duration::from_millis(500);
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(1);

/// A device without a stack.
struct Device {
    eui64: Eui64,
    radio: Arc<SimRadio>,
    rx: SimRx,
    counter: u8,
}

impl Device {
    fn new(network: &Network, name: &str, eui64: Eui64) -> Self {
        let radio = SimRadio::new(&network.medium, name, eui64);
        let rx = radio.subscribe_rx();
        Self {
            eui64,
            radio,
            rx,
            counter: 0,
        }
    }

    async fn configure(&self, short_address: Nwk) {
        self.radio
            .reconfigure(&RadioConfig {
                channel: CHANNEL,
                short_address,
                extended_address: self.eui64,
                pan_id: CREDENTIALS.pan_id,
                promiscuous: false,
                rx_on_when_idle: true,
                frame_pending_short: Vec::new(),
                frame_pending_extended: Vec::new(),
            })
            .await
            .unwrap();
    }

    const fn header(
        &mut self,
        frame_type: Ieee802154FrameType,
        source: Nwk,
        destination: Nwk,
    ) -> Ieee802154FrameHeader {
        self.counter += 1;

        Ieee802154FrameHeader {
            frame_control: Ieee802154FrameControl {
                frame_type,
                security_enabled: false,
                frame_pending: false,
                ack_request: destination.as_u16() != MAC_BROADCAST.as_u16(),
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
            dest_address: Some(Ieee802154Address::Nwk(destination)),
            src_pan_id: None,
            src_address: Some(Ieee802154Address::Nwk(source)),
        }
    }

    async fn transmit(&self, psdu: ziggurat_ieee_802154::Psdu) {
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

    /// Poll the coordinator as `nwk`, and decrypt the first NWK frame it answers with.
    async fn poll(&mut self, nwk: Nwk) -> Option<NwkFrame> {
        let payload = self.poll_payload(nwk).await?;
        let encrypted = EncryptedNwkFrame::from_bytes(&payload).unwrap();
        Some(encrypted.decrypt(&CREDENTIALS.network_key).unwrap().0)
    }

    /// Poll the coordinator as `nwk`, and take the bytes of the first NWK frame it
    /// answers with.
    async fn poll_payload(&mut self, nwk: Nwk) -> Option<Vec<u8>> {
        // What was sent to the address before the poll never reached a sleeping device
        while SimRuntime::timeout(Duration::ZERO, self.rx.recv())
            .await
            .is_ok()
        {}

        let header = self.header(Ieee802154FrameType::Command, nwk, COORDINATOR);
        let frame: Ieee802154Frame = Ieee802154Frame::Command(Ieee802154CommandFrame {
            header,
            command_payload: Ieee802154CommandPayload::DataRequest(Ieee802154DataRequestCommand),
            fcs: 0x0000,
        });
        self.transmit(frame.to_bytes_without_fcs()).await;

        let receive = async {
            loop {
                let received = self.rx.recv().await.unwrap();
                let frame = Ieee802154Frame::from_bytes_without_fcs(&received.psdu).unwrap();
                let Ieee802154Frame::Data(data) = frame else {
                    continue;
                };
                if data.header.dest_address != Some(Ieee802154Address::Nwk(nwk)) {
                    continue;
                }
                return data.payload.to_vec();
            }
        };
        SimRuntime::timeout(RECEIVE_TIMEOUT, receive).await.ok()
    }

    /// Broadcast a Device_annce, with or without our EUI64 in its NWK header, too. Only
    /// one with it shows an address conflict to the coordinator.
    async fn announce(&mut self, nwk: Nwk, eui64_in_header: bool) {
        let header = self.header(Ieee802154FrameType::Data, nwk, MAC_BROADCAST);
        let counter = self.counter;

        // An APS broadcast to the ZDO endpoint: Device_annce
        let mut nsdu = vec![0x08, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, counter, counter];
        nsdu.extend(nwk.as_u16().to_le_bytes());
        nsdu.extend(self.eui64.0);
        nsdu.push(0x80);

        let nwk_frame = NwkFrame {
            nwk_header: NwkHeader {
                frame_control: NwkFrameControl {
                    frame_type: NwkFrameType::Data,
                    protocol_version: 2,
                    discover_route: NwkRouteDiscovery::Suppress,
                    multicast: false,
                    security: true,
                    source_route: false,
                    destination: false,
                    extended_source: eui64_in_header,
                    end_device_initiator: false,
                    reserved1: 0,
                },
                destination: BROADCAST_RX_ON_WHEN_IDLE,
                source: nwk,
                radius: 30,
                sequence_number: counter,
                destination_ieee: None,
                source_ieee: eui64_in_header.then_some(self.eui64),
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
                extended_source: Some(self.eui64),
                key_sequence_number: 0,
            }),
            payload: NwkPayload::Opaque(Nsdu::from_slice(&nsdu).unwrap()),
        };

        let frame = Ieee802154Frame::Data(Ieee802154DataFrame {
            header,
            payload: nwk_frame.encrypt(&CREDENTIALS.network_key),
            fcs: 0x0000,
        });
        self.transmit(frame.to_bytes_without_fcs()).await;
    }

    /// Ask to rejoin as a sleepy end device at `nwk`, without the network key.
    async fn request_unsecured_rejoin(&mut self, nwk: Nwk) {
        let header = self.header(Ieee802154FrameType::Data, nwk, COORDINATOR);
        let nwk_frame = NwkFrame {
            nwk_header: NwkHeader {
                frame_control: NwkFrameControl {
                    frame_type: NwkFrameType::Command,
                    protocol_version: 2,
                    discover_route: NwkRouteDiscovery::Suppress,
                    multicast: false,
                    security: false,
                    source_route: false,
                    destination: false,
                    extended_source: true,
                    end_device_initiator: false,
                    reserved1: 0,
                },
                destination: COORDINATOR,
                source: nwk,
                radius: 1,
                sequence_number: self.counter,
                destination_ieee: None,
                source_ieee: Some(self.eui64),
                multicast_control: None,
                source_route: None,
            },
            aux_header: None,
            payload: NwkPayload::Command(NwkCommand::RejoinRequest(NwkRejoinRequestCommand {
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
            })),
        };
        let payload = write_frame(|writer| nwk_frame.serialize(writer, None)).unwrap();

        let frame = Ieee802154Frame::Data(Ieee802154DataFrame {
            header,
            payload,
            fcs: 0x0000,
        });
        self.transmit(frame.to_bytes_without_fcs()).await;
    }
}

fn has_neighbor(node: &SimNode, eui64: Eui64) -> bool {
    let stack = node.stack();
    let core = stack.state.core.lock();
    core.nib.neighbors.contains(eui64)
}

async fn store_child(
    coordinator: &SimNode,
    ieee: Eui64,
    nwk: Nwk,
    device_type: NwkDeviceType,
    rx_on_when_idle: bool,
) {
    coordinator
        .ziggurat
        .write(Persisted::Child {
            ieee,
            nwk,
            device_type,
            rx_on_when_idle,
            timeout: Some(TIMEOUT),
        })
        .await
        .expect("no network runs yet");
}

/// A coordinator with a sleepy child, and another device in its reach.
async fn setup() -> (Network, Device, Device) {
    let mut network = Network::new(Params::default());
    let coordinator = network.add_coordinator("coordinator");
    let child = Device::new(&network, "child", CHILD_EUI64);
    let other = Device::new(&network, "other", OTHER_EUI64);
    network.medium.change_topology(|topology| {
        topology.link(coordinator, child.radio.id(), RSSI);
        topology.link(coordinator, other.radio.id(), RSSI);
    });

    store_child(
        &network[coordinator],
        CHILD_EUI64,
        SHARED_NWK,
        NwkDeviceType::EndDevice,
        false,
    )
    .await;
    network.start().await;
    child.configure(SHARED_NWK).await;
    other.configure(SHARED_NWK).await;
    SimRuntime::sleep(WARMUP).await;

    (network, child, other)
}

/// Queue an On/Off toggle for the child, and let it poll. Returns whether it got it.
async fn reaches_child(coordinator: &SimNode, child: &mut Device, nwk: Nwk) -> bool {
    let sent = coordinator
        .stack()
        .send_aps_unicast(
            nwk,
            0x0104,
            0x0006,
            1,
            1,
            ApsAck::None,
            None,
            30,
            TOGGLE.to_vec(),
            None,
            false,
            TxPriority::UserNormal,
            RouteDirective::StackDecides,
        )
        .unwrap();
    drop(sent);

    SimRuntime::sleep(SETTLE).await;
    let frame = child.poll(nwk).await;
    frame
        .as_ref()
        .and_then(|frame| frame.payload.as_opaque())
        .is_some_and(|payload| payload.ends_with(&TOGGLE))
}

#[test]
fn test_child_gets_its_frames_after_another_device_announced_its_address() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let (network, mut child, mut other) = setup().await;
        let coordinator = &network.nodes[0];

        let before = reaches_child(coordinator, &mut child, SHARED_NWK).await;
        assert!(before, "the child gets nothing to begin with");

        other.announce(SHARED_NWK, false).await;

        let after = reaches_child(coordinator, &mut child, SHARED_NWK).await;
        assert!(after, "the child was sent nothing for its poll");

        // The other device moves, and the child keeps the address
        other.configure(FREE_NWK).await;
        other.announce(FREE_NWK, false).await;

        let moved = reaches_child(coordinator, &mut child, SHARED_NWK).await;
        assert!(moved, "the child was sent nothing for its poll");
    });
}

/// Spec 3.6.1.10.5: the parent gives a child in an address conflict a new address.
#[test]
fn test_child_in_a_conflict_gets_a_new_address() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let (network, mut child, mut other) = setup().await;
        let coordinator = &network.nodes[0];

        other.announce(SHARED_NWK, true).await;
        SimRuntime::sleep(SETTLE).await;

        let frame = child
            .poll(SHARED_NWK)
            .await
            .expect("the child was sent nothing for its poll");
        assert_eq!(frame.nwk_header.destination_ieee, Some(CHILD_EUI64));
        let NwkPayload::Command(NwkCommand::RejoinResponse(response)) = frame.payload else {
            panic!("the child was not given a new address: {frame:?}");
        };
        let nwk = response.network_address;
        assert_ne!(nwk, SHARED_NWK);

        child.configure(nwk).await;
        child.announce(nwk, true).await;

        let reached = reaches_child(coordinator, &mut child, nwk).await;
        assert!(reached, "the child is lost at its new address");
    });
}

/// A router with the address is in the neighbor table, too. The child's polls count for
/// the child.
#[test]
fn test_child_polls_count_as_its_own_keepalive() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let coordinator = network.add_coordinator("coordinator");
        let router = network.add_router("router", SHARED_NWK);
        let mut child = Device::new(&network, "child", CHILD_EUI64);
        network.medium.change_topology(|topology| {
            topology.link(coordinator, router, RSSI);
            topology.link(coordinator, child.radio.id(), RSSI);
        });
        store_child(
            &network[coordinator],
            CHILD_EUI64,
            SHARED_NWK,
            NwkDeviceType::EndDevice,
            true,
        )
        .await;
        network.start().await;
        child.configure(SHARED_NWK).await;
        SimRuntime::sleep(WARMUP).await;

        // The router announces its address when it starts
        network[router].kill().await;
        network[router].power_on().await;

        for _ in 0..6 {
            SimRuntime::sleep(POLL_INTERVAL).await;
            child.poll(SHARED_NWK).await;
        }

        let coordinator = &network[coordinator];
        assert!(has_neighbor(coordinator, network[router].eui64));
        assert!(
            has_neighbor(coordinator, CHILD_EUI64),
            "the child timed out although it polled"
        );
    });
}

/// Another device took the child's address and rejoins through us with it. What it needs
/// to rejoin is held for it, not for the child, so its poll releases it.
#[test]
fn test_device_that_took_the_address_can_rejoin_through_us() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let (network, _child, mut other) = setup().await;
        let coordinator = &network.nodes[0];
        coordinator
            .stack()
            .set_tunable("allow_unsecured_rejoins", 1)
            .unwrap();

        other.announce(SHARED_NWK, false).await;
        SimRuntime::sleep(SETTLE).await;
        other.request_unsecured_rejoin(SHARED_NWK).await;
        SimRuntime::sleep(SETTLE).await;

        let response = other
            .poll_payload(SHARED_NWK)
            .await
            .expect("the device was sent no rejoin response");
        let response = EncryptedNwkFrame::from_bytes(&response).unwrap();
        assert_eq!(response.nwk_header.destination_ieee, Some(OTHER_EUI64));

        // The key goes to a device without it, so its frame has no NWK security
        let key = other
            .poll_payload(SHARED_NWK)
            .await
            .expect("the device was not sent the network key");
        let frame_control = EncryptedNwkFrame::from_bytes(&key)
            .unwrap()
            .nwk_header
            .frame_control;
        assert_eq!(frame_control.frame_type, NwkFrameType::Data);
        assert!(!frame_control.security);
    });
}

/// A router that joined through us stays our child, but it never polls: the polls are the
/// end device's.
#[test]
fn test_child_keeps_its_polls_when_a_router_child_has_its_address() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let coordinator = network.add_coordinator("coordinator");
        let mut child = Device::new(&network, "child", CHILD_EUI64);
        let mut router = Device::new(&network, "router", OTHER_EUI64);
        network.medium.change_topology(|topology| {
            topology.link(coordinator, child.radio.id(), RSSI);
            topology.link(coordinator, router.radio.id(), RSSI);
        });
        let coordinator = &network[coordinator];
        store_child(
            coordinator,
            CHILD_EUI64,
            SHARED_NWK,
            NwkDeviceType::EndDevice,
            false,
        )
        .await;
        store_child(
            coordinator,
            OTHER_EUI64,
            FREE_NWK,
            NwkDeviceType::Router,
            true,
        )
        .await;
        network.start().await;
        child.configure(SHARED_NWK).await;
        SimRuntime::sleep(WARMUP).await;

        router.configure(SHARED_NWK).await;
        router.announce(SHARED_NWK, false).await;
        SimRuntime::sleep(SETTLE).await;

        let reached = reaches_child(coordinator, &mut child, SHARED_NWK).await;
        assert!(reached, "the child was sent nothing for its poll");

        for _ in 0..6 {
            SimRuntime::sleep(POLL_INTERVAL).await;
            child.poll(SHARED_NWK).await;
        }

        assert!(
            has_neighbor(coordinator, CHILD_EUI64),
            "the child timed out although it polled"
        );
    });
}

/// A child that is gone still has its neighbor entry when another child, stored with
/// `device_type`, takes its address. The other child gets its frames, and its polls count
/// for it.
fn polls_count_for_the_child_that_took_the_address(device_type: NwkDeviceType) {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let coordinator = network.add_coordinator("coordinator");
        let mut other = Device::new(&network, "other", OTHER_EUI64);
        network.medium.change_topology(|topology| {
            topology.link(coordinator, other.radio.id(), RSSI);
        });
        let coordinator = &network[coordinator];
        store_child(
            coordinator,
            CHILD_EUI64,
            SHARED_NWK,
            NwkDeviceType::EndDevice,
            false,
        )
        .await;
        store_child(coordinator, OTHER_EUI64, FREE_NWK, device_type, false).await;
        network.start().await;
        SimRuntime::sleep(WARMUP).await;

        other.configure(SHARED_NWK).await;
        other.announce(SHARED_NWK, false).await;
        SimRuntime::sleep(SETTLE).await;

        let reached = reaches_child(coordinator, &mut other, SHARED_NWK).await;
        assert!(reached, "the child was sent nothing for its poll");

        for _ in 0..6 {
            SimRuntime::sleep(POLL_INTERVAL).await;
            other.poll(SHARED_NWK).await;
        }

        assert!(
            has_neighbor(coordinator, OTHER_EUI64),
            "the child timed out although it polled"
        );
        assert!(
            !has_neighbor(coordinator, CHILD_EUI64),
            "the child that is gone never timed out"
        );
    });
}

#[test]
fn test_polls_count_for_the_end_device_that_took_the_address() {
    polls_count_for_the_child_that_took_the_address(NwkDeviceType::EndDevice);
}

/// A device can join as a router whose receiver is off when idle.
#[test]
fn test_polls_count_for_the_sleepy_router_that_took_the_address() {
    polls_count_for_the_child_that_took_the_address(NwkDeviceType::Router);
}
