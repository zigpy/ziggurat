//! A device the coordinator has in its neighbor table joins again with other capabilities.

use std::sync::Arc;
use std::time::Duration;

use futures::future::join;
use ziggurat_driver::zigbee_stack::{
    ApsAck, NwkDeviceType, Persisted, RouteDirective, TxPriority, ZigbeeNotification,
};
use ziggurat_driver::ziggurat_ieee_802154::types::{Eui64, Nwk};
use ziggurat_driver::ziggurat_zigbee::nwk::commands::{
    NwkCommand, NwkRejoinCapabilityInformation, NwkRejoinCapabilityInformationDeviceType,
    NwkRejoinCapabilityInformationPowerSource, NwkRejoinRequestCommand,
};
use ziggurat_driver::ziggurat_zigbee::nwk::frame::{
    BROADCAST_RX_ON_WHEN_IDLE, Nsdu, NwkAuxHeader, NwkFrame, NwkFrameControl, NwkFrameType,
    NwkHeader, NwkPayload, NwkRouteDiscovery, NwkSecurityHeaderControlField,
    NwkSecurityHeaderKeyId, NwkSecurityLevel,
};
use ziggurat_ieee_802154::commands::{
    AssociationRequestDeviceType, AssociationRequestPowerSource,
    Ieee802154AssociationRequestCommand, Ieee802154DataRequestCommand,
};
use ziggurat_ieee_802154::{
    FramePayload, Ieee802154Address, Ieee802154AddressingMode, Ieee802154AssociationStatus,
    Ieee802154CommandFrame, Ieee802154CommandPayload, Ieee802154DataFrame, Ieee802154Frame,
    Ieee802154FrameControl, Ieee802154FrameHeader, Ieee802154FrameType, Ieee802154FrameVersion,
};
use ziggurat_phy::{RadioConfig, RadioPhy, Receiver, TxFrame, TxResult};
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::network::{CHANNEL, CREDENTIALS};
use ziggurat_sim::radio::SimRx;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimNode, SimRadio, SimRuntime, init_logging};

const SEED: u64 = 1;
const RSSI: f64 = -60.0;
const COORDINATOR: Nwk = Nwk(0x0000);
const DEVICE_NWK: Nwk = Nwk(0x6666);
/// An address the device may move to
const OTHER_NWK: Nwk = Nwk(0x5555);
const DEVICE_EUI64: Eui64 = Eui64([0x5A, 0x16, 0, 0, 0, 0, 0xEE, 0xEE]);

/// A node the coordinator reaches through the device
const BEYOND_NWK: Nwk = Nwk(0x7777);

const JOIN_WINDOW: u64 = 60;
/// macResponseWaitTime
const RESPONSE_WAIT_TIME: Duration = Duration::from_millis(500);
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(1);
/// Longer than an indirect frame waits for a poll
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// Shorter than apsSecurityTimeOutPeriod
const SETTLE: Duration = Duration::from_secs(1);
/// Time for link statuses to build the neighbor tables
const WARMUP: Duration = Duration::from_secs(60);
/// What the child negotiated before, unlike the default
const TIMEOUT: Duration = Duration::from_secs(120);

/// A device without a stack, with `device_type` and `rx_on` as its capabilities.
struct Device {
    parent: Nwk,
    device_type: NwkDeviceType,
    radio: Arc<SimRadio>,
    rx: SimRx,
    rx_on: bool,
    counter: u8,
}

impl Device {
    const fn header(
        &mut self,
        frame_type: Ieee802154FrameType,
        source: Ieee802154Address,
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
                src_addr_mode: match source {
                    Ieee802154Address::Nwk(_) => Ieee802154AddressingMode::Short,
                    Ieee802154Address::Eui64(_) => Ieee802154AddressingMode::Long,
                },
            },
            sequence_number: Some(self.counter),
            dest_pan_id: Some(CREDENTIALS.pan_id),
            dest_address: Some(Ieee802154Address::Nwk(self.parent)),
            src_pan_id: None,
            src_address: Some(source),
        }
    }

    async fn configure(&self, short_address: Nwk) {
        self.radio
            .reconfigure(&RadioConfig {
                channel: CHANNEL,
                short_address,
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

    async fn transmit<Payload: FramePayload>(&self, frame: Ieee802154Frame<Payload>) {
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
    }

    async fn command(&mut self, source: Ieee802154Address, payload: Ieee802154CommandPayload) {
        let header = self.header(Ieee802154FrameType::Command, source);
        let frame: Ieee802154Frame = Ieee802154Frame::Command(Ieee802154CommandFrame {
            header,
            command_payload: payload,
            fcs: 0x0000,
        });
        self.transmit(frame).await;
    }

    async fn poll(&mut self, source: Ieee802154Address) {
        let request = Ieee802154CommandPayload::DataRequest(Ieee802154DataRequestCommand);
        self.command(source, request).await;
    }

    /// Wait for the first frame `pick` picks something from.
    async fn receive<T: Send>(
        &mut self,
        pick: impl Fn(Ieee802154Frame<&[u8]>) -> Option<T> + Send + Sync,
    ) -> T {
        let receive = async {
            loop {
                let received = self.rx.recv().await.unwrap();
                let frame = Ieee802154Frame::from_bytes_without_fcs(&received.psdu).unwrap();
                if let Some(picked) = pick(frame) {
                    return picked;
                }
            }
        };
        SimRuntime::timeout(RECEIVE_TIMEOUT, receive)
            .await
            .expect("the parent did not answer")
    }

    /// Associate, and wait for the network key.
    async fn associate(&mut self) -> Result<Nwk, Ieee802154AssociationStatus> {
        self.configure(Nwk(0xFFFF)).await;

        let request =
            Ieee802154CommandPayload::AssociationRequest(Ieee802154AssociationRequestCommand {
                alternate_pan_coordinator: false,
                device_type: match self.device_type {
                    NwkDeviceType::EndDevice => AssociationRequestDeviceType::ReducedFunctionDevice,
                    _ => AssociationRequestDeviceType::FullFunctionDevice,
                },
                power_source: AssociationRequestPowerSource::MainsPower,
                receive_on_when_idle: self.rx_on,
                reserved1: 0,
                security_capable: false,
                allocate_address: true,
            });
        self.command(Ieee802154Address::Eui64(DEVICE_EUI64), request)
            .await;
        SimRuntime::sleep(RESPONSE_WAIT_TIME).await;
        self.poll(Ieee802154Address::Eui64(DEVICE_EUI64)).await;

        let response = self
            .receive(|frame| match frame {
                Ieee802154Frame::Command(command) => match command.command_payload {
                    Ieee802154CommandPayload::AssociationResponse(response) => Some(response),
                    _ => None,
                },
                _ => None,
            })
            .await;
        if response.association_status != Ieee802154AssociationStatus::AssociationSuccessful {
            return Err(response.association_status);
        }

        let nwk = response.short_address;
        self.configure(nwk).await;
        if !self.rx_on {
            // The key waits for the poll of a sleepy device
            SimRuntime::sleep(RESPONSE_WAIT_TIME).await;
            let early = SimRuntime::timeout(Duration::ZERO, self.rx.recv()).await;
            assert!(early.is_err(), "a sleepy device was sent a frame unasked");
            self.poll(Ieee802154Address::Nwk(nwk)).await;
        }
        // The only data frame a device without the network key is sent carries the key
        self.receive(|frame| matches!(frame, Ieee802154Frame::Data(_)).then_some(()))
            .await;

        Ok(nwk)
    }

    /// Send a secured Device_annce with our own capability.
    async fn announce(&mut self, nwk: Nwk) {
        let counter = self.counter + 1;

        // An APS broadcast to the ZDO endpoint: Device_annce
        let mut nsdu = vec![0x08, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, counter, counter];
        nsdu.extend(nwk.as_u16().to_le_bytes());
        nsdu.extend(DEVICE_EUI64.0);
        // Allocate address, mains power, the receiver and the device type
        let router = self.device_type == NwkDeviceType::Router;
        nsdu.push(0x84 | (u8::from(self.rx_on) << 3) | (u8::from(router) << 1));

        let payload = NwkPayload::Opaque(Nsdu::from_slice(&nsdu).unwrap());
        self.send_secured(nwk, BROADCAST_RX_ON_WHEN_IDLE, payload)
            .await;
    }

    /// Send a secured rejoin request with our own capability.
    async fn rejoin(&mut self, nwk: Nwk) {
        self.configure(nwk).await;

        let request = NwkRejoinRequestCommand {
            capability_information: NwkRejoinCapabilityInformation {
                alternate_pan_coordinator: false,
                device_type: match self.device_type {
                    NwkDeviceType::EndDevice => NwkRejoinCapabilityInformationDeviceType::EndDevice,
                    _ => NwkRejoinCapabilityInformationDeviceType::Router,
                },
                power_source: NwkRejoinCapabilityInformationPowerSource::MainsPowered,
                receiver_on_when_idle: self.rx_on,
                reserved1: Default::default(),
                reserved2: Default::default(),
                security_capability: false,
                allocate_address: true,
            },
        };
        let payload = NwkPayload::Command(NwkCommand::RejoinRequest(request));
        self.send_secured(nwk, self.parent, payload).await;
    }

    /// Send a NWK frame secured with the network key to our parent.
    async fn send_secured(&mut self, nwk: Nwk, destination: Nwk, payload: NwkPayload) {
        let header = self.header(Ieee802154FrameType::Data, Ieee802154Address::Nwk(nwk));
        let counter = self.counter;
        let router = self.device_type == NwkDeviceType::Router;
        let is_command = matches!(payload, NwkPayload::Command(_));

        let nwk_frame = NwkFrame {
            nwk_header: NwkHeader {
                frame_control: NwkFrameControl {
                    frame_type: if is_command {
                        NwkFrameType::Command
                    } else {
                        NwkFrameType::Data
                    },
                    protocol_version: 2,
                    discover_route: NwkRouteDiscovery::Suppress,
                    multicast: false,
                    security: true,
                    source_route: false,
                    destination: false,
                    extended_source: is_command,
                    end_device_initiator: !router,
                    reserved1: 0,
                },
                destination,
                source: nwk,
                radius: 30,
                sequence_number: counter,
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
                frame_counter: u32::from(counter),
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
        self.transmit(frame).await;
    }
}

type Capabilities = (NwkDeviceType, bool);

/// The capabilities `node` has for `eui64` in its neighbor table.
fn capabilities(node: &SimNode, eui64: Eui64) -> Capabilities {
    let stack = node.stack();
    let core = stack.state.core.lock();
    core.nib.neighbors.device_capability(eui64).unwrap()
}

fn timeout(coordinator: &SimNode) -> Option<Duration> {
    let stack = coordinator.stack();
    let core = stack.state.core.lock();
    core.nib
        .neighbors
        .entry(DEVICE_EUI64)
        .unwrap()
        .device_timeout
}

/// The next hop of the coordinator's route to [`BEYOND_NWK`].
fn route_beyond(coordinator: &SimNode) -> Option<Nwk> {
    let stack = coordinator.stack();
    let core = stack.state.core.lock();
    core.nib.routing.next_hop(BEYOND_NWK)
}

fn address(coordinator: &SimNode) -> Nwk {
    let stack = coordinator.stack();
    let core = stack.state.core.lock();
    core.nib
        .neighbors
        .entry(DEVICE_EUI64)
        .unwrap()
        .network_address
}

/// Remove the device's neighbor table entry, as when it leaves. Routes through it stay.
fn forget_neighbor(coordinator: &SimNode) {
    let stack = coordinator.stack();
    let mut core = stack.state.core.lock();
    core.nib.neighbors.remove(DEVICE_EUI64);
}

fn is_attaching(coordinator: &SimNode) -> bool {
    let stack = coordinator.stack();
    let core = stack.state.core.lock();
    core.nib.unauthenticated_children.contains(DEVICE_EUI64)
}

/// Wait until the coordinator reports that the device joined, and with what.
async fn joined(coordinator: &SimNode) -> Capabilities {
    let joined = coordinator.notification(|notification| {
        matches!(
            notification,
            ZigbeeNotification::DeviceJoined { ieee, .. } if *ieee == DEVICE_EUI64
        )
    });
    let reported = SimRuntime::timeout(RECEIVE_TIMEOUT, joined)
        .await
        .expect("the coordinator never learned of the device");

    let ZigbeeNotification::DeviceJoined {
        device_type,
        rx_on_when_idle,
        ..
    } = reported
    else {
        unreachable!();
    };
    (device_type.unwrap(), rx_on_when_idle)
}

/// Store the device as a child of `parent`, before the network starts.
async fn store_child(parent: &SimNode, (device_type, rx_on_when_idle): Capabilities) {
    parent
        .ziggurat
        .write(Persisted::Child {
            ieee: DEVICE_EUI64,
            nwk: DEVICE_NWK,
            device_type,
            rx_on_when_idle,
            timeout: Some(TIMEOUT),
        })
        .await
        .expect("no network runs yet");
}

/// A coordinator that has the device as a child with the `known` capabilities, in reach
/// of the device, which has the `actual` ones.
async fn setup(known: Capabilities, actual: Capabilities) -> (Network, Device) {
    let mut network = Network::new(Params::default());
    let coordinator = network.add_coordinator("coordinator");
    let radio = SimRadio::new(&network.medium, "device", DEVICE_EUI64);
    network.medium.change_topology(|topology| {
        topology.link(coordinator, radio.id(), RSSI);
    });

    store_child(&network[coordinator], known).await;
    if known.0 == NwkDeviceType::Router {
        network[coordinator]
            .ziggurat
            .write(Persisted::Route {
                destination: BEYOND_NWK,
                next_hop: DEVICE_NWK,
                path_cost: 2,
            })
            .await
            .expect("no network runs yet");
    }
    network.start().await;
    network[coordinator].stack().permit_joins(JOIN_WINDOW, true);

    let rx = radio.subscribe_rx();
    let device = Device {
        parent: COORDINATOR,
        device_type: actual.0,
        radio,
        rx,
        rx_on: actual.1,
        counter: 0,
    };
    (network, device)
}

/// The device joins, the coordinator takes over its capabilities, and reaches it.
fn joins_with_other_capabilities(known: Capabilities, actual: Capabilities) {
    init_logging();

    Sim::new(SEED).block_on(async {
        let (network, mut device) = setup(known, actual).await;
        let coordinator = &network.nodes[0];

        let nwk = device.associate().await.expect("the join is refused");
        assert_eq!(nwk, DEVICE_NWK);
        // Nothing secured confirmed the new capabilities yet
        assert_eq!(capabilities(coordinator, DEVICE_EUI64), known);
        let was_router = known.0 == NwkDeviceType::Router;
        assert_eq!(route_beyond(coordinator), was_router.then_some(DEVICE_NWK));

        device.announce(nwk).await;
        assert_eq!(joined(coordinator).await, actual);
        assert_eq!(capabilities(coordinator, DEVICE_EUI64), actual);
        // An end device forwards nothing
        if actual.0 == NwkDeviceType::EndDevice {
            assert_eq!(route_beyond(coordinator), None);
        }

        // Only a device that was an end device already negotiated a timeout
        let expected = match (known.0, actual.0) {
            (_, NwkDeviceType::Router) => None,
            (NwkDeviceType::EndDevice, _) => Some(TIMEOUT),
            _ => {
                let tunables = &coordinator.stack().tunables;
                Some(tunables.end_device_timeout_default().duration())
            }
        };
        assert_eq!(timeout(coordinator), expected);

        let (handle, _) = coordinator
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
                vec![0x01, 0x00, 0x02],
                None,
                false,
                TxPriority::UserNormal,
                RouteDirective::StackDecides,
            )
            .unwrap();
        let polls = async {
            if !device.rx_on {
                SimRuntime::sleep(RESPONSE_WAIT_TIME).await;
                device.poll(Ieee802154Address::Nwk(nwk)).await;
            }
        };
        let (delivered, ()) =
            join(SimRuntime::timeout(SEND_TIMEOUT, handle.delivered()), polls).await;
        delivered.expect("the send never settled").unwrap();
    });
}

/// A host that lost the capabilities of a child restores it as a sleepy end device.
#[test]
fn test_receiver_on_end_device_known_as_sleepy_joins_again() {
    joins_with_other_capabilities(
        (NwkDeviceType::EndDevice, false),
        (NwkDeviceType::EndDevice, true),
    );
}

#[test]
fn test_router_joins_again_as_a_sleepy_end_device() {
    joins_with_other_capabilities(
        (NwkDeviceType::Router, true),
        (NwkDeviceType::EndDevice, false),
    );
}

#[test]
fn test_sleepy_end_device_joins_again_as_a_router() {
    joins_with_other_capabilities(
        (NwkDeviceType::EndDevice, false),
        (NwkDeviceType::Router, true),
    );
}

#[test]
fn test_router_known_as_sleepy_joins_again() {
    joins_with_other_capabilities(
        (NwkDeviceType::Router, false),
        (NwkDeviceType::Router, true),
    );
}

/// A secured rejoin updates the entry itself, before the Device_annce.
fn rejoins_as_a_sleepy_end_device(nwk: Nwk, has_entry: bool) {
    init_logging();

    Sim::new(SEED).block_on(async {
        let actual = (NwkDeviceType::EndDevice, false);
        let (network, mut device) = setup((NwkDeviceType::Router, true), actual).await;
        let coordinator = &network.nodes[0];
        if !has_entry {
            forget_neighbor(coordinator);
        }
        assert_eq!(route_beyond(coordinator), Some(DEVICE_NWK));

        device.rejoin(nwk).await;
        assert_eq!(joined(coordinator).await, actual);
        assert_eq!(capabilities(coordinator, DEVICE_EUI64), actual);
        assert_eq!(address(coordinator), nwk);
        // An end device forwards nothing
        assert_eq!(route_beyond(coordinator), None);
    });
}

#[test]
fn test_router_rejoins_as_a_sleepy_end_device() {
    rejoins_as_a_sleepy_end_device(DEVICE_NWK, true);
}

#[test]
fn test_router_rejoins_as_a_sleepy_end_device_at_another_address() {
    rejoins_as_a_sleepy_end_device(OTHER_NWK, true);
}

#[test]
fn test_router_without_an_entry_rejoins_as_a_sleepy_end_device() {
    rejoins_as_a_sleepy_end_device(DEVICE_NWK, false);
}

#[test]
fn test_router_without_an_entry_joins_as_a_sleepy_end_device() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let actual = (NwkDeviceType::EndDevice, false);
        let (network, mut device) = setup((NwkDeviceType::Router, true), actual).await;
        let coordinator = &network.nodes[0];
        forget_neighbor(coordinator);
        assert_eq!(route_beyond(coordinator), Some(DEVICE_NWK));

        let nwk = device.associate().await.expect("the join is refused");
        assert_eq!(nwk, DEVICE_NWK);
        device.announce(nwk).await;
        assert_eq!(joined(coordinator).await, actual);
        assert_eq!(route_beyond(coordinator), None);
    });
}

/// A router entry must not hold frames for a poll that never comes.
#[test]
fn test_router_that_announces_as_sleepy_is_stored_as_receiving() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let known = (NwkDeviceType::EndDevice, false);
        let (network, mut device) = setup(known, (NwkDeviceType::Router, false)).await;
        let coordinator = &network.nodes[0];

        let nwk = device.associate().await.expect("the join is refused");
        device.announce(nwk).await;

        let expected = (NwkDeviceType::Router, true);
        assert_eq!(joined(coordinator).await, expected);
        assert_eq!(capabilities(coordinator, DEVICE_EUI64), expected);
    });
}

/// Anyone can send an association request with the device's address. A secured frame of
/// the device itself then must not take over what the request claims.
#[test]
fn test_forged_association_changes_no_capabilities() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let known = (NwkDeviceType::EndDevice, false);
        let (network, mut device) = setup(known, (NwkDeviceType::EndDevice, true)).await;
        let coordinator = &network.nodes[0];

        device.associate().await.expect("the join is refused");
        assert!(is_attaching(coordinator));

        // The device is still the sleepy one
        device.rx_on = false;
        device.announce(DEVICE_NWK).await;

        SimRuntime::sleep(SETTLE).await;
        assert!(!is_attaching(coordinator));
        assert_eq!(capabilities(coordinator, DEVICE_EUI64), known);
    });
}

/// A router relays the announcement of its child. It says nothing about the router.
#[test]
fn test_relayed_announcement_changes_no_capabilities() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let actual = (NwkDeviceType::EndDevice, false);
        let mut network = Network::new(Params::default());
        let coordinator = network.add_coordinator("coordinator");
        let router = network.add_router("router", Nwk(0x0001));
        let radio = SimRadio::new(&network.medium, "device", DEVICE_EUI64);
        network.medium.change_topology(|topology| {
            topology
                .link(coordinator, router, RSSI)
                .link(router, radio.id(), RSSI);
        });
        store_child(&network[router], actual).await;
        network.start().await;
        SimRuntime::sleep(WARMUP).await;

        let rx = radio.subscribe_rx();
        let mut device = Device {
            parent: network[router].nwk(),
            device_type: actual.0,
            radio,
            rx,
            rx_on: actual.1,
            counter: 0,
        };
        device.configure(DEVICE_NWK).await;
        device.announce(DEVICE_NWK).await;

        let coordinator = &network[coordinator];
        let heard = coordinator.notification(|notification| {
            matches!(
                notification,
                ZigbeeNotification::ReceivedApsCommand { source, cluster_id: 0x0013, .. }
                    if *source == DEVICE_NWK
            )
        });
        SimRuntime::timeout(RECEIVE_TIMEOUT, heard)
            .await
            .expect("the announcement was not relayed");
        assert_eq!(
            capabilities(coordinator, network[router].eui64),
            (NwkDeviceType::Router, true)
        );
    });
}
