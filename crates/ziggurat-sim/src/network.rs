//! A network of Ziggurat nodes on one [`MediumDriver`].

use std::future::poll_fn;
use std::ops::Index;
use std::sync::Arc;
use std::task::{Poll, Waker};
use std::time::Duration;

use tracing::Instrument;
use ziggurat_driver::zigbee_stack::{
    ApsAck, DeliveryError, NwkDeviceType, Persisted, RouteDirective, TxPriority,
    WELL_KNOWN_LINK_KEY, ZigbeeNotification, ZigbeeStack,
};
use ziggurat_driver::ziggurat::{SteerError, Ziggurat};
use ziggurat_driver::ziggurat_ieee_802154::types::{Eui64, Key, Nwk, PanId};
use ziggurat_driver::ziggurat_nwk_join::{ChannelMask, SteeringConfig};
use ziggurat_driver::ziggurat_zigbee::zcl::application::{Application, Endpoint};
use ziggurat_runtime::sync::Mutex;

use crate::executor::{self, SimRuntime, SimSpawner};
use crate::medium_driver::MediumDriver;
use crate::nvram::MemoryNvram;
use crate::radio::SimRadio;
use crate::topology::{NodeId, Params};

pub type Stack = ZigbeeStack<SimRadio, SimRuntime>;
pub type SimZiggurat = Ziggurat<SimRadio, SimRuntime, MemoryNvram>;

pub const CHANNEL: u8 = 15;
pub const TX_POWER: i8 = 0;
/// bdbcfScanDuration
pub const SCAN_DURATION: u8 = 4;

/// What sets one network apart from another.
#[derive(Debug, Clone)]
pub struct Credentials {
    pub pan_id: PanId,
    pub extended_pan_id: Eui64,
    pub network_key: Key,
}

pub const CREDENTIALS: Credentials = Credentials {
    pan_id: PanId(0x1A2B),
    extended_pan_id: Eui64([0x5A, 0x16, 0x6E, 0x12, 0x00, 0x00, 0x00, 0xDD]),
    network_key: Key([
        0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C,
        0x0D,
    ]),
};

/// The network a pre-provisioned node starts with.
#[derive(Debug, Clone)]
pub struct Provisioning {
    pub device_type: NwkDeviceType,
    pub nwk: Nwk,
    pub depth: u8,
    /// `None` makes the node its own trust center
    pub trust_center: Option<NodeId>,
    pub credentials: Credentials,
}

impl Provisioning {
    fn entries(&self, eui64: Eui64) -> Vec<Persisted> {
        let trust_center = self.trust_center.map_or(eui64, Network::eui64);

        vec![
            Persisted::DeviceType(self.device_type),
            Persisted::Depth(self.depth),
            Persisted::PanId(self.credentials.pan_id),
            Persisted::ExtendedPanId(self.credentials.extended_pan_id),
            Persisted::NwkAddress(self.nwk),
            Persisted::IeeeAddress(eui64),
            Persisted::NetworkKey {
                key: self.credentials.network_key.clone(),
                seq: 0,
            },
            Persisted::TcLinkKey(WELL_KNOWN_LINK_KEY),
            Persisted::TrustCenterAddress(trust_center),
            Persisted::Channel(CHANNEL),
            Persisted::UpdateId(0),
            Persisted::TxPower(TX_POWER),
            Persisted::Concentrator(self.device_type == NwkDeviceType::Coordinator),
            Persisted::NwkFrameCounter(0),
            Persisted::ApsFrameCounter(0),
        ]
    }
}

/// The endpoint every node serves: a stack serving none leaves ZDP to its client.
fn application() -> Application {
    Application::new(vec![Endpoint {
        endpoint: 1,
        profile_id: 0x0104,
        // Range Extender
        device_id: 0x0008,
        device_version: 0,
        servers: Vec::new(),
        client_clusters: Vec::new(),
    }])
}

#[derive(Default)]
struct Notifications {
    pending: Vec<ZigbeeNotification>,
    waiters: Vec<Waker>,
}

/// A radio on the medium and a Ziggurat on the radio.
pub struct SimNode {
    pub id: NodeId,
    /// For logs
    pub name: String,
    pub eui64: Eui64,
    pub radio: Arc<SimRadio>,
    pub ziggurat: Arc<SimZiggurat>,
    pub span: tracing::Span,
    provisioning: Option<Provisioning>,
    notifications: Arc<Mutex<Notifications>>,
}

impl SimNode {
    /// Run `future` with this node's name on its logs.
    pub async fn act<F: Future>(&self, future: F) -> F::Output {
        future.instrument(self.span.clone()).await
    }

    /// The running stack. Panics when no network runs.
    pub fn stack(&self) -> Arc<Stack> {
        self.ziggurat
            .stack()
            .unwrap_or_else(|| panic!("{} runs no network", self.name))
    }

    pub fn nwk(&self) -> Nwk {
        self.stack().state.core.lock().nib.network_address
    }

    /// Take the first notification `matches` accepts, waiting for one.
    pub async fn notification(
        &self,
        matches: impl Fn(&ZigbeeNotification) -> bool + Send + Sync,
    ) -> ZigbeeNotification {
        poll_fn(|cx| {
            let mut notifications = self.notifications.lock();

            match notifications.pending.iter().position(&matches) {
                Some(index) => Poll::Ready(notifications.pending.remove(index)),
                None => {
                    notifications.waiters.push(cx.waker().clone());
                    Poll::Pending
                }
            }
        })
        .await
    }

    /// Wait for this trust center to report that `joiner` joined, and return its address.
    pub async fn joined(&self, joiner: &Self) -> Nwk {
        let reported = self
            .notification(|notification| {
                matches!(
                    notification,
                    ZigbeeNotification::DeviceJoined { ieee, .. } if *ieee == joiner.eui64
                )
            })
            .await;

        let ZigbeeNotification::DeviceJoined { nwk, .. } = reported else {
            unreachable!();
        };
        nwk
    }

    /// Join any open network on [`CHANNEL`] by steering.
    pub async fn steer(&self) -> Result<Arc<Stack>, SteerError> {
        let config = SteeringConfig {
            ieee_address: self.eui64,
            tc_link_key: WELL_KNOWN_LINK_KEY,
            extended_pan_id: None,
            primary_channels: ChannelMask(1 << CHANNEL),
            secondary_channels: ChannelMask(0),
            scan_duration: SCAN_DURATION,
        };

        self.act(async {
            self.ziggurat
                .set_tx_power(TX_POWER)
                .await
                .expect("a simulated radio does not fail");
            // A network cannot start without a frame counter
            self.ziggurat
                .write(Persisted::NwkFrameCounter(0))
                .await
                .expect("no network runs while steering");
            self.ziggurat.steer(config).await
        })
        .await
    }

    /// Send `destination` an On/Off toggle with an APS ack, and wait for the ack.
    pub async fn send(&self, destination: Nwk) -> Result<(), DeliveryError> {
        let (handle, _) = self
            .stack()
            .send_aps_unicast(
                destination,
                0x0104,
                0x0006,
                1,
                1,
                ApsAck::Request,
                None,
                30,
                vec![0x01, 0x00, 0x02],
                None,
                false,
                TxPriority::UserNormal,
                RouteDirective::StackDecides,
            )
            .expect("the send table has room");

        self.act(handle.delivered()).await
    }

    /// Stop the network and power the radio off.
    pub async fn kill(&self) {
        self.act(self.ziggurat.shutdown())
            .await
            .expect("a simulated radio does not fail");
        self.radio.power_off();
    }

    /// Start the network the NVRAM kept.
    pub async fn power_on(&self) -> Arc<Stack> {
        self.act(self.ziggurat.start())
            .await
            .expect("the NVRAM keeps the network")
    }
}

pub struct Network {
    pub medium: Arc<MediumDriver>,
    pub nodes: Vec<SimNode>,
}

impl Network {
    pub fn new(params: Params) -> Self {
        let medium = MediumDriver::new(params);

        let run = medium.clone();
        executor::spawn(async move { run.run().await });

        Self {
            medium,
            nodes: Vec::new(),
        }
    }

    pub fn add_coordinator(&mut self, name: &str) -> NodeId {
        assert!(self.nodes.is_empty(), "the coordinator comes first");

        self.add_provisioned(
            name,
            Provisioning {
                device_type: NwkDeviceType::Coordinator,
                nwk: Nwk(0x0000),
                depth: 0,
                trust_center: None,
                credentials: CREDENTIALS,
            },
        )
    }

    /// A router at depth 1 on the coordinator's network.
    pub fn add_router(&mut self, name: &str, nwk: Nwk) -> NodeId {
        self.add_provisioned(
            name,
            Provisioning {
                device_type: NwkDeviceType::Router,
                nwk,
                depth: 1,
                trust_center: Some(NodeId(0)),
                credentials: CREDENTIALS,
            },
        )
    }

    /// A node with an empty NVRAM, to join by steering.
    pub fn add_unjoined(&mut self, name: &str) -> NodeId {
        self.add(name, None)
    }

    pub fn add_provisioned(&mut self, name: &str, provisioning: Provisioning) -> NodeId {
        self.add(name, Some(provisioning))
    }

    fn eui64(id: NodeId) -> Eui64 {
        let [high, low] = u16::try_from(id.0).unwrap().to_be_bytes();
        Eui64([0x5A, 0x16, 0x00, 0x00, 0x00, 0x00, high, low])
    }

    fn add(&mut self, name: &str, provisioning: Option<Provisioning>) -> NodeId {
        let eui64 = Self::eui64(NodeId(self.nodes.len()));

        // At the lowest level, so no filter drops it and every event names its node
        let span = tracing::error_span!("node", name);
        let radio = SimRadio::new(&self.medium, name, eui64);
        let id = radio.id();
        assert_eq!(id, NodeId(self.nodes.len()));

        let ziggurat = Arc::new(Ziggurat::new(
            radio.clone(),
            SimSpawner::new(span.clone()),
            application,
            |_| MemoryNvram::default(),
        ));

        let run = ziggurat.clone();
        executor::spawn(async move { run.run().await }.instrument(span.clone()));

        // Subscribed before anything runs, so no event is missed
        let mut subscription = ziggurat.notifications();
        let notifications: Arc<Mutex<Notifications>> = Arc::default();
        let pending = notifications.clone();
        executor::spawn(async move {
            loop {
                let notification = subscription.recv().await;

                let waiters = {
                    let mut pending = pending.lock();
                    pending.pending.push(notification);
                    std::mem::take(&mut pending.waiters)
                };

                for waiter in waiters {
                    waiter.wake();
                }
            }
        });

        self.nodes.push(SimNode {
            id,
            name: name.to_string(),
            eui64,
            radio,
            ziggurat,
            span,
            provisioning,
            notifications,
        });

        id
    }

    /// Start every pre-provisioned node, in the order they were added.
    pub async fn start(&self) {
        for node in &self.nodes {
            let Some(provisioning) = &node.provisioning else {
                continue;
            };

            for persisted in provisioning.entries(node.eui64) {
                node.ziggurat
                    .write(persisted)
                    .await
                    .expect("no network runs yet");
            }

            node.act(node.ziggurat.start())
                .await
                .expect("a simulated radio does not fail");
        }
    }
}

impl Index<NodeId> for Network {
    type Output = SimNode;

    fn index(&self, id: NodeId) -> &SimNode {
        &self.nodes[id.0]
    }
}

/// Log to the test output, stamped with simulated time. `RUST_LOG` filters.
pub fn init_logging() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_timer(SimTimer)
        .with_test_writer()
        .try_init();
}

struct SimTimer;

impl tracing_subscriber::fmt::time::FormatTime for SimTimer {
    fn format_time(&self, w: &mut tracing_subscriber::fmt::format::Writer<'_>) -> std::fmt::Result {
        let time = Duration::from_micros(executor::now().as_micros());
        write!(w, "{:>5}.{:06}", time.as_secs(), time.subsec_micros())
    }
}
