//! A sleepy end device rejoins through the coordinator: the rejoin response waits for
//! its poll (spec 3.4.7.1).

use std::sync::Arc;
use std::time::Duration;

use ziggurat_driver::zigbee_stack::{NwkDeviceType, Persisted};
use ziggurat_driver::ziggurat_ieee_802154::types::{Eui64, Key, Nwk};
use ziggurat_driver::ziggurat_zigbee::nwk::commands::{
    Nwk802154AssociationStatus, NwkCommand, NwkRejoinCapabilityInformation,
    NwkRejoinCapabilityInformationDeviceType, NwkRejoinCapabilityInformationPowerSource,
    NwkRejoinRequestCommand, NwkRejoinResponseCommand,
};
use ziggurat_driver::ziggurat_zigbee::nwk::frame::{
    EncryptedNwkFrame, Nsdu, NwkAuxHeader, NwkFrame, NwkFrameControl, NwkFrameType, NwkHeader,
    NwkPayload, NwkRouteDiscovery, NwkSecurityHeaderControlField, NwkSecurityHeaderKeyId,
    NwkSecurityLevel,
};
use ziggurat_ieee_802154::commands::Ieee802154DataRequestCommand;
use ziggurat_ieee_802154::{
    Ieee802154Address, Ieee802154AddressingMode, Ieee802154CommandFrame, Ieee802154CommandPayload,
    Ieee802154DataFrame, Ieee802154Frame, Ieee802154FrameControl, Ieee802154FrameHeader,
    Ieee802154FrameType, Ieee802154FrameVersion, Msdu, Psdu,
};
use ziggurat_phy::{RadioConfig, RadioPhy, Receiver, TxFrame};
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::network::{CHANNEL, CREDENTIALS};
use ziggurat_sim::radio::SimRx;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimRadio, SimRuntime, init_logging};

const SEED: u64 = 1;
const RSSI: f64 = -60.0;
const COORDINATOR: Nwk = Nwk(0x0000);

const DEVICE_EUI64: Eui64 = Eui64([0x5A, 0x16, 0, 0, 0, 0, 0xEE, 0x01]);
const OTHER_EUI64: Eui64 = Eui64([0x5A, 0x16, 0, 0, 0, 0, 0xEE, 0x02]);
const DEVICE_NWK: Nwk = Nwk(0x6666);
const LINK_KEY: Key = Key([0x42; 16]);

/// A stack ignores broadcasts for nwkcBroadcastDeliveryTime after it starts
const WARMUP: Duration = Duration::from_secs(10);
/// How long the device sleeps before it polls
const SLEEP: Duration = Duration::from_millis(500);
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(1);

/// An end device without a stack.
struct Device {
    radio: Arc<SimRadio>,
    rx: SimRx,
    counter: u8,
}

impl Device {
    /// A network with a coordinator that knows `entries`, and a device in its reach.
    async fn with_coordinator(entries: Vec<Persisted>) -> (Network, Self) {
        let mut network = Network::new(Params::default());
        let coordinator = network.add_coordinator("coordinator");
        let radio = SimRadio::new(&network.medium, "device", DEVICE_EUI64);
        let rx = radio.subscribe_rx();
        network.medium.change_topology(|topology| {
            topology.link(coordinator, radio.id(), RSSI);
        });

        for entry in entries {
            network[coordinator]
                .ziggurat
                .write(entry)
                .await
                .expect("no network runs yet");
        }
        network.start().await;
        radio
            .reconfigure(&RadioConfig {
                channel: CHANNEL,
                short_address: DEVICE_NWK,
                extended_address: DEVICE_EUI64,
                pan_id: CREDENTIALS.pan_id,
                promiscuous: false,
                rx_on_when_idle: true,
                frame_pending_short: Vec::new(),
                frame_pending_extended: Vec::new(),
            })
            .await
            .unwrap();
        SimRuntime::sleep(WARMUP).await;

        let device = Self {
            radio,
            rx,
            counter: 0,
        };
        (network, device)
    }

    const fn header(&mut self, frame_type: Ieee802154FrameType) -> Ieee802154FrameHeader {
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
            dest_address: Some(Ieee802154Address::Nwk(COORDINATOR)),
            src_pan_id: None,
            src_address: Some(Ieee802154Address::Nwk(DEVICE_NWK)),
        }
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

    async fn request_rejoin(&mut self, secured: bool, receiver_on_when_idle: bool) {
        let header = self.header(Ieee802154FrameType::Data);
        let nwk_frame = NwkFrame {
            nwk_header: NwkHeader {
                frame_control: NwkFrameControl {
                    frame_type: NwkFrameType::Command,
                    protocol_version: 2,
                    discover_route: NwkRouteDiscovery::Suppress,
                    multicast: false,
                    security: secured,
                    source_route: false,
                    destination: false,
                    extended_source: true,
                    end_device_initiator: false,
                    reserved1: 0,
                },
                destination: COORDINATOR,
                source: DEVICE_NWK,
                radius: 1,
                sequence_number: self.counter,
                destination_ieee: None,
                source_ieee: Some(DEVICE_EUI64),
                multicast_control: None,
                source_route: None,
            },
            aux_header: secured.then(|| NwkAuxHeader {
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
            payload: NwkPayload::Command(NwkCommand::RejoinRequest(NwkRejoinRequestCommand {
                capability_information: NwkRejoinCapabilityInformation {
                    alternate_pan_coordinator: false,
                    device_type: NwkRejoinCapabilityInformationDeviceType::EndDevice,
                    power_source: NwkRejoinCapabilityInformationPowerSource::OtherPowerSource,
                    receiver_on_when_idle,
                    reserved1: Default::default(),
                    reserved2: Default::default(),
                    security_capability: false,
                    allocate_address: true,
                },
            })),
        };
        let payload = if secured {
            nwk_frame.encrypt(&CREDENTIALS.network_key)
        } else {
            let mut bytes = nwk_frame.nwk_header.to_bytes().to_vec();
            bytes.extend_from_slice(&nwk_frame.payload.to_bytes());
            Msdu::from_slice(&bytes).unwrap()
        };

        let frame = Ieee802154Frame::Data(Ieee802154DataFrame {
            header,
            payload,
            fcs: 0x0000,
        });
        self.transmit(frame.to_bytes_without_fcs()).await;
    }

    /// The next NWK command sent to the device.
    async fn receive(&mut self) -> Option<NwkCommand> {
        let receive = async {
            loop {
                let received = self.rx.recv().await.unwrap();
                let frame = Ieee802154Frame::from_bytes_without_fcs(&received.psdu).unwrap();
                let Ieee802154Frame::Data(data) = frame else {
                    continue;
                };
                if data.header.dest_address != Some(Ieee802154Address::Nwk(DEVICE_NWK)) {
                    continue;
                }
                let nwk_frame = EncryptedNwkFrame::from_bytes(data.payload).unwrap();
                let header = &nwk_frame.nwk_header;
                if header
                    .destination_ieee
                    .is_some_and(|ieee| ieee != DEVICE_EUI64)
                {
                    continue;
                }
                let payload = if header.frame_control.security {
                    let decrypted = nwk_frame.decrypt(&CREDENTIALS.network_key).unwrap().0;
                    decrypted.payload
                } else {
                    let nsdu = Nsdu::from_slice(nwk_frame.ciphertext).unwrap();
                    NwkPayload::from_bytes(header.frame_control.frame_type, nsdu)
                };
                if let NwkPayload::Command(command) = payload {
                    return command;
                }
            }
        };
        SimRuntime::timeout(RECEIVE_TIMEOUT, receive).await.ok()
    }

    /// Sleep, then poll the coordinator, and take the first NWK command it sends for that.
    async fn sleep_and_poll(&mut self) -> Option<NwkCommand> {
        SimRuntime::sleep(SLEEP).await;
        // What was sent before the poll never reached a sleeping device
        while SimRuntime::timeout(Duration::ZERO, self.rx.recv())
            .await
            .is_ok()
        {}

        let header = self.header(Ieee802154FrameType::Command);
        let frame: Ieee802154Frame = Ieee802154Frame::Command(Ieee802154CommandFrame {
            header,
            command_payload: Ieee802154CommandPayload::DataRequest(Ieee802154DataRequestCommand),
            fcs: 0x0000,
        });
        self.transmit(frame.to_bytes_without_fcs()).await;
        self.receive().await
    }
}

fn response(command: Option<NwkCommand>) -> NwkRejoinResponseCommand {
    match command {
        Some(NwkCommand::RejoinResponse(response)) => response,
        other => panic!("the device got no rejoin response: {other:?}"),
    }
}

/// Without a link key of its own, the device may not rejoin unsecured.
const fn link_key() -> Persisted {
    Persisted::LinkKey {
        ieee: DEVICE_EUI64,
        key: LINK_KEY,
        rx_counter: 0,
    }
}

/// The coordinator knows another device by the address of ours.
#[test]
fn test_sleepy_device_polls_for_its_new_address() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let other = Persisted::Address {
            ieee: OTHER_EUI64,
            nwk: DEVICE_NWK,
        };
        let (_network, mut device) = Device::with_coordinator(vec![other, link_key()]).await;

        device.request_rejoin(false, false).await;

        let response = response(device.sleep_and_poll().await);
        assert_eq!(
            response.rejoin_status,
            Nwk802154AssociationStatus::AssociationSuccessful
        );
        assert_ne!(response.network_address, DEVICE_NWK);
    });
}

/// A device that listens gets its response without a poll, also when its address belongs
/// to a sleepy child by now.
#[test]
fn test_listening_device_gets_its_new_address_at_once() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let child = Persisted::Child {
            ieee: OTHER_EUI64,
            nwk: DEVICE_NWK,
            device_type: NwkDeviceType::EndDevice,
            rx_on_when_idle: false,
            timeout: None,
        };
        let (_network, mut device) = Device::with_coordinator(vec![child, link_key()]).await;

        device.request_rejoin(false, true).await;

        let response = response(device.receive().await);
        assert_eq!(
            response.rejoin_status,
            Nwk802154AssociationStatus::AssociationSuccessful
        );
        assert_ne!(response.network_address, DEVICE_NWK);
    });
}

#[test]
fn test_sleepy_device_polls_for_its_unchanged_address() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let (_network, mut device) = Device::with_coordinator(Vec::new()).await;

        device.request_rejoin(true, false).await;

        let response = response(device.sleep_and_poll().await);
        assert_eq!(response.network_address, DEVICE_NWK);
    });
}

/// A leave is queued for the poll of an unknown device. The refusal comes instead of it.
#[test]
fn test_sleepy_device_polls_for_its_refusal() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let (network, mut device) = Device::with_coordinator(Vec::new()).await;
        let stack = network.nodes[0].stack();
        stack.set_tunable("max_children", 0).unwrap();

        assert_eq!(device.sleep_and_poll().await, None);
        device.request_rejoin(true, false).await;

        let response = response(device.sleep_and_poll().await);
        assert_eq!(
            response.rejoin_status,
            Nwk802154AssociationStatus::PanAtCapacity
        );
    });
}

#[test]
fn test_accepted_device_gets_no_earlier_refusal() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let (network, mut device) = Device::with_coordinator(Vec::new()).await;
        let stack = network.nodes[0].stack();

        stack.set_tunable("max_children", 0).unwrap();
        device.request_rejoin(true, false).await;
        SimRuntime::sleep(SLEEP).await;

        stack.set_tunable("max_children", 1).unwrap();
        device.request_rejoin(true, false).await;

        let response = response(device.sleep_and_poll().await);
        assert_eq!(
            response.rejoin_status,
            Nwk802154AssociationStatus::AssociationSuccessful
        );
    });
}
