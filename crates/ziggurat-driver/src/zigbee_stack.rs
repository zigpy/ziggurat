use crate::ziggurat_ieee_802154::{Ieee802154Address, Ieee802154Frame, ParseError};

use crate::runtime::{Elapsed, RtInstant, Runtime, Spawn};
use futures::FutureExt;
use futures::future::Either;
use ziggurat_ieee_802154::types::{Eui64, Key, Nwk, PanId};
use ziggurat_phy::{
    ExclusiveRadio, PhyStatus, RadioConfig, RadioError, RadioPhy, Receiver, RxFrame, SecondaryPhy,
    TxFrame, TxResult,
};
use ziggurat_zigbee::Instant as CoreInstant;
use ziggurat_zigbee::aps::frame::{ApsFrame, parse_aps_frame};
use ziggurat_zigbee::aps::key_exchange::TrustCenterKeyExchange;
use ziggurat_zigbee::aps::security::AppliedKey;
use ziggurat_zigbee::zcl::application::Application;
use ziggurat_zigbee::zdp::descriptors::Descriptors;

use thiserror::Error;

use crate::sync::{AsyncMutex, Mutex, MutexGuard, Notify};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::future::Future;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering as AtomicOrdering};
use core::time::Duration;
use ziggurat_nwk_join::RadioSetup;
use ziggurat_zigbee::debouncer::Debouncer;
use ziggurat_zigbee::flat_map::FlatMap;
use ziggurat_zigbee::nwk::activity::ActivityParams;
use ziggurat_zigbee::nwk::frame::{NwkFrame, NwkSecurityHeaderKeyId};
use ziggurat_zigbee::nwk::unauthenticated_children::UnauthenticatedChildren;

mod address_conflicts;
mod aps;
mod authorization;
mod indirect;
mod key_exchange;
mod mac;
mod neighbor;
mod nvram;
mod nwk;
mod parent;
mod persist;
mod rejoin;
mod route;
mod send_handle;
mod sends;
mod tasklets;
mod trust_center;
mod unauthenticated;

use unauthenticated::Unauthenticated;
mod zcl;
mod zdp;

pub use key_exchange::KeyExchangeError;
use nvram::Outbox;
pub use nvram::{Nvram, PersistHandle, PersistedKey, ShutDown};
pub use persist::Persisted;
pub use rejoin::ActiveRejoin;
use send_handle::SendWatches;
pub use send_handle::{SendHandle, SendProgress};

pub use ziggurat_trust_center::{JoinKind, TclkFlavor, TclkSeed, TrustCenter};
pub use ziggurat_zigbee::aps::security as aps_security;
pub use ziggurat_zigbee::aps::security::ApsSecurity;
pub use ziggurat_zigbee::constants::{
    MAX_DEPTH, PROTOCOL_VERSION, STACK_PROFILE, TunableError, Tunables, WELL_KNOWN_LINK_KEY,
};
pub use ziggurat_zigbee::gp::{GpdId, GpdfTarget};
pub use ziggurat_zigbee::nwk::NwkDeviceType;
pub use ziggurat_zigbee::nwk::address_conflicts::{AddrConflictSource, AddressConflicts};
pub use ziggurat_zigbee::nwk::addresses::AddressMap;
pub use ziggurat_zigbee::nwk::broadcast_budget::{
    BroadcastAdmission, BroadcastBudget, TrafficClass,
};
pub use ziggurat_zigbee::nwk::broadcasts::Broadcasts;
pub use ziggurat_zigbee::nwk::neighbors::Neighbors;
pub use ziggurat_zigbee::nwk::next_hop::{HostRoute, RouteDirective, SendMode};
pub use ziggurat_zigbee::nwk::routing::Routing;
pub use ziggurat_zigbee::nwk::security::{Exhausted, NwkSecurity};
pub use ziggurat_zigbee::nwk::{neighbors, routing};
pub use ziggurat_zigbee::phy::{PhyIndex, PhySet, RxHopInfo};
pub use ziggurat_zigbee::sends::{
    ApsAckData, Confirm, GpdfTrigger, Schedule, SendFailure, SendFrame, SendId, Sends,
    SrcMatchTable, Transmit, TxPriority,
};

/// How long the RCP gets to announce itself after a `CMD_RESET` before we resend.
const RESET_NOTIFICATION_TIMEOUT: Duration = Duration::from_secs(2);
const RESET_ATTEMPTS: u32 = 5;
const RADIO_RECOVERY_RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// Upper bound on the unsent notification queue. The drainer stalls whenever the client
/// stops reading the serial/WS link (e.g. a disconnected client), but the stack keeps
/// producing events from live mesh traffic; without a ceiling the queue grows until it
/// exhausts the heap (fatal on the MCU). When full we drop the oldest event: a client
/// that wasn't reading has already missed it and re-syncs on reconnect.
const NOTIFICATION_QUEUE_CAP: usize = 64;

/// Channels 11 to 26 of channel page 0, the default `apsChannelMaskList`.
const ALL_2400_MHZ_CHANNELS: u32 = 0x07FF_F800;

/// A synchronous admission failure, returned by the `send_*` entry points.
///
/// An `Err` means nothing was enqueued and no later confirmation follows; `retry_in`
/// lives here structurally, so a rate-limited caller learns the backoff from the
/// rejection itself. Maps to the wire `Error`/`Status` channel.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum EnqueueError {
    #[error("rejected due to rate limiting, retry in {retry_in:?}")]
    RateLimited { retry_in: Duration },
    #[error("payload does not fit in a single frame")]
    PayloadTooLong,
    #[error("aps security material unavailable or unusable")]
    SecurityUnavailable,
    #[error("no route to destination and route discovery is suppressed")]
    RouteDiscoverySuppressed,
    #[error("network not started")]
    NotStarted,
}

/// A radio failure, or the stack shutting down before the work was done.
#[derive(Error, Debug, Clone)]
pub enum StackError {
    #[error(transparent)]
    Radio(#[from] RadioError),
    #[error(transparent)]
    ShutDown(#[from] ShutDown),
}

/// Why our leave was not announced.
#[derive(Error, Debug, Clone)]
pub enum LeaveAnnouncementError {
    #[error(transparent)]
    Enqueue(#[from] EnqueueError),
    #[error(transparent)]
    Delivery(#[from] DeliveryError),
}

/// A send's terminal verdict, resolved into its watch once the mesh has spoken. `Clone`
/// because a watch hands copies to its awaiter(s) and the wire tracker. Maps to the wire
/// `SendStatus` channel only.
#[derive(Error, Debug, Clone)]
pub enum DeliveryError {
    #[error("route discovery timed out")]
    RouteDiscoveryTimeout,
    #[error("next hop {next_hop:?} did not ACK")]
    NwkNoAck { next_hop: Ieee802154Address },
    #[error("transmit rejected due to CCA failure")]
    CcaFailure,
    #[error("unexpected transmit failure: {0:?}")]
    TransmitFailed(TxResult),
    #[error("frame does not fit in an 802.15.4 frame")]
    FrameTooLong,
    #[error("aps ack timeout")]
    ApsAckTimeout,
    /// The send never reached the mesh within `handoff_timeout`: a stalled sender or
    /// radio.
    #[error("handoff timeout")]
    HandoffTimeout,
    #[error("indirect transaction expired before {destination:?} polled")]
    IndirectExpired { destination: Ieee802154Address },
    #[error("send cancelled")]
    Cancelled,
    #[error("radio error: {0}")]
    Radio(#[from] RadioError),
    #[error("GPD never listened before the GPDF expired")]
    GpdfExpired,
    #[error("GPDF replaced by a newer one for the same GPD")]
    GpdfReplaced,
    /// The GPD's receive window closed before the GPDF reached the radio.
    #[error("GPDF missed the GPD's receive window")]
    GpdfWindowMissed,
}

impl From<SendFailure> for DeliveryError {
    fn from(failure: SendFailure) -> Self {
        match failure {
            SendFailure::HandoffTimeout => Self::HandoffTimeout,
            SendFailure::ApsAckTimeout => Self::ApsAckTimeout,
            SendFailure::IndirectExpired { destination } => Self::IndirectExpired { destination },
            SendFailure::RouteDiscoveryTimeout => Self::RouteDiscoveryTimeout,
            SendFailure::Cancelled => Self::Cancelled,
            SendFailure::GpdfExpired => Self::GpdfExpired,
            SendFailure::GpdfReplaced => Self::GpdfReplaced,
        }
    }
}

/// How a transmit is treated under contention.
///
/// The axes are independent: `priority` orders the send queue (who transmits first),
/// `class` picks the broadcast-budget tier (whose broadcasts are refused under a flood).
/// A link status frame is background priority but critical class; a host send may be
/// high priority but is always host class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxPolicy {
    pub priority: TxPriority,
    pub class: TrafficClass,
}

impl TxPolicy {
    /// Stack machinery answering protocol events (key transports, rejoin responses,
    /// APS acks, network status reports): critical for both transmit scheduling and
    /// the broadcast budget.
    pub const STACK_CRITICAL: Self = Self {
        priority: TxPriority::StackCritical,
        class: TrafficClass::Critical,
    };
}

/// How an outgoing NWK frame is secured. Frames carrying the network key to a joining
/// device are sent without NWK security; the APS payload is encrypted instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NwkSecurityMode {
    NetworkKey,
    Unsecured,
}

/// Whether a unicast APS data frame requests an end-to-end acknowledgement. When it
/// does, the [`SendHandle`]'s `delivered` stage resolves on that ack rather than on
/// next-hop acceptance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApsAck {
    Request,
    None,
}

/// The APS counter of a frame we originate.
pub type ApsCounter = u8;

#[derive(Debug)]
pub enum NwkCapabilityInformationDeviceType {
    EndDevice = 0,
    Router = 1,
}

#[derive(Debug)]
pub enum NwkCapabilityInformationPowerSource {
    MainsPower = 0,
    Battery = 1,
}

#[derive(Debug)]
pub enum NwkSecurityCapability {
    NotCapable = 0,
    Capable = 1,
}

/// `nwkParentInformation` (spec Table 3-62): the keepalive methods and features we
/// advertise to end device children. The spec allows advertising only a single
/// keepalive method (3.6.10.2).
#[derive(Debug, Clone, Copy)]
pub struct ParentInformation {
    pub mac_data_poll_keepalive: bool,
    pub end_device_timeout_request_keepalive: bool,
    pub power_negotiation: bool,
}

#[derive(Debug)]
pub struct NwkCapabilityInformation {
    pub alternate_pan_coordinator: bool,
    pub device_type: NwkCapabilityInformationDeviceType,
    pub power_source: NwkCapabilityInformationPowerSource,
    pub receiver_on_when_idle: bool,
    pub reserved1: bool,
    pub reserved2: bool,
    pub security_capability: NwkSecurityCapability,
    pub allocate_address: bool, // = 1
}

/// The network's identity and keys, in contrast to the spec-defaulted [`Tunables`].
///
/// The stack is built from them. Each is stored as its own [`Persisted`] entry, as are
/// the channel, the network manager and the outgoing frame counters.
#[derive(Debug)]
pub struct NetworkParams {
    pub device_type: NwkDeviceType,
    pub pan_id: PanId,
    pub extended_pan_id: Eui64,
    pub network_address: Nwk,
    pub ieee_address: Eui64,
    /// `apsTrustCenterAddress`: ours when we are the trust center
    pub trust_center_address: Eui64,
    pub network_key: Key,
    pub network_key_seq_number: u8,
    /// The trust center link key: [`WELL_KNOWN_LINK_KEY`] unless the network uses a
    /// custom one
    pub tc_link_key: Key,
    /// The TCLK seed of the stack the network was taken over from, if any: unique
    /// link keys are derived from it instead of generated randomly
    pub tclk_seed: Option<TclkSeed>,
    /// A router's tree depth: one more than its parent's when it joined. The
    /// coordinator's is always 0, whatever this says.
    pub depth: u8,
}

/// The frame a send holds, as enqueued.
///
/// A NWK frame is kept as plaintext and secured at transmit time, so its frame counter
/// is assigned just before it reaches the air: a frame can wait in the table for
/// seconds, and assigning the counter at admission would let later sends reach the air
/// with higher counters first, which the destination's replay window rejects.
#[derive(Debug, Clone)]
pub enum Frame {
    Nwk {
        nwk_frame: NwkFrame,
        security: NwkSecurityMode,
    },
    /// An already-finished 802.15.4 frame (a beacon, an association response),
    /// transmitted as-is but for its MAC sequence number.
    Raw(Ieee802154Frame),
    /// A GPDF to a GPD, transmitted like `Raw` but timed from its trigger. Channel
    /// Configuration is sent on the GPD's next channel, not the operational one.
    Gpdf { frame: Ieee802154Frame, channel: u8 },
}

/// What failure handling reads from a NWK frame whose unicast failed at its next hop.
#[derive(Debug, Clone, Copy)]
pub struct FailedNwkUnicast {
    pub source: Nwk,
    pub destination: Nwk,
    pub source_routed: bool,
}

impl SendFrame for Frame {
    /// `None` for a raw 802.15.4 frame or a GPDF: it has no NWK routes to repair
    type Failure = Option<FailedNwkUnicast>;

    fn failure(&self) -> Self::Failure {
        match self {
            Self::Nwk { nwk_frame, .. } => Some(FailedNwkUnicast {
                source: nwk_frame.nwk_header.source,
                destination: nwk_frame.nwk_header.destination,
                source_routed: nwk_frame.nwk_header.source_route.is_some(),
            }),
            Self::Raw(_) | Self::Gpdf { .. } => None,
        }
    }
}

/// The send table, specialised to the driver's types. See [`Sends`].
pub type SendTable = Sends<Frame, DeliveryError>;

/// A unicast handed to [`ZigbeeStack::send_unicast`].
#[derive(Debug)]
pub struct Unicast {
    pub frame: NwkFrame,
    pub security: NwkSecurityMode,
    pub mode: SendMode,
    pub policy: TxPolicy,
    pub confirm: Confirm,
}

/// A broadcast handed to [`ZigbeeStack::send_broadcast`] or
/// [`ZigbeeStack::send_oneshot_broadcast`].
#[derive(Debug)]
pub struct Broadcast {
    pub frame: NwkFrame,
    pub security: NwkSecurityMode,
    pub policy: TxPolicy,
}

/// The NWK Information Base (spec Table 3-66): the network layer's mutable attributes
/// and decision tables.
#[derive(Debug)]
pub struct Nib {
    pub sequence_number: u8,
    /// `nwkLogicalChannel`
    pub channel: u8,
    /// `nwkUpdateId`: identifies the current network settings, so it changes with the
    /// channel and with the PAN ID
    pub update_id: u8,
    /// `nwkPanId`
    pub pan_id: PanId,

    /// `nwkNetworkAddress`
    pub network_address: Nwk,
    /// `nwkExtendedPANID`
    pub extended_pan_id: Eui64,
    /// Our tree depth, advertised in beacons. The coordinator is the root, at 0.
    pub depth: u8,
    /// Our logical device type
    pub device_type: NwkDeviceType,

    /// A count of Unicast transmissions made by the NWK layer on this device.
    /// Each time the NWK layer transmits a Unicast frame, by invoking the
    /// MCPS-state.request primitive of the MAC sub-layer, it SHALL increment
    /// this counter. When either the NHL performs an NLME-SET.request on this
    /// attribute or if the value of `tx_total` rolls over past 0xffff the
    /// NWK layer SHALL reset to 0x00 each Transmit Failure field contained in
    /// the neighbor table.
    pub tx_total: u16,

    /// The neighbor table: link quality accounting, link status digestion, aging
    pub neighbors: Neighbors,
    /// The devices attaching to us without the network key, kept apart from the
    /// neighbor table and the address map until their first secured frame
    pub unauthenticated_children: UnauthenticatedChildren,
    /// When the next link status broadcast is due
    pub link_status_debouncer: Debouncer,
    /// How many more link status periods last `fast_link_status_period`
    pub fast_link_statuses: u8,
    /// When the requested gratuitous link status is due. It is sent on top of the
    /// periodic ones and does not move them.
    pub gratuitous_link_status_at: Option<CoreInstant>,
    /// When the next many-to-one route request is due
    pub mtorr_debouncer: Debouncer,
    /// NWK routing state and decision logic (route/discovery/record tables)
    pub routing: Routing,
    /// Broadcast deduplication and passive acknowledgment accounting
    pub broadcasts: Broadcasts,
    /// The network key, its outgoing frame counter, and per-relayer replay protection
    pub nwk_security: NwkSecurity,
    /// The EUI64-to-network-address map, one owner per network address
    pub address_map: AddressMap,
    /// `nwkManagerAddr`: the device that manages the network's channel
    pub manager_address: Nwk,
    /// A channel change the network manager asked for has not happened yet
    pub channel_change_pending: bool,
    /// `nwkNextChannelChange`: the channel a channel change must name, as a channel page
    /// structure (spec Table 3-7). 0 allows any channel. Nothing in the stack sets it yet.
    pub next_channel_change: u32,
    /// `nwkIsConcentrator`: we advertise many-to-one routes to ourselves and
    /// source-route through the route records they bring back. Whoever controls the
    /// node decides, at any time.
    pub is_concentrator: bool,
}

impl Nib {
    pub const fn next_sequence_number(&mut self) -> u8 {
        self.sequence_number = self.sequence_number.wrapping_add(1);
        self.sequence_number
    }

    /// The short address a device polls with. A device attaching to us polls with the
    /// one we gave it, which the address map does not know yet.
    pub fn poll_short_address(&self, eui64: Eui64) -> Option<Nwk> {
        self.unauthenticated_children
            .address(eui64, &self.neighbors)
            .or_else(|| self.address_map.nwk_for(eui64))
    }

    /// The device that polls with `nwk`.
    pub fn poll_source_eui64(&self, nwk: Nwk) -> Option<Eui64> {
        self.unauthenticated_children
            .eui64_for(nwk)
            .or_else(|| self.address_map.eui64_for(nwk))
    }
}

/// The APS sub-layer Information Base (spec Table 4-35 and §4.4): the trust-center
/// link-key store and APS-layer counter.
#[derive(Debug)]
pub struct Aib {
    /// The APS counter stamped on every outgoing APS frame, stack-owned so that one
    /// counter space covers both stack-originated frames (ZDP, APS commands) and host
    /// sends. Randomly seeded, since a restart must not reuse the counters a peer still
    /// holds in its duplicate-rejection table.
    pub aps_counter: u8,
    /// APS-layer security material and operations (`apsDeviceKeyPairSet`, frame
    /// counters, command encryption)
    pub aps_security: ApsSecurity,
    /// `apsTrustCenterAddress`: our own EUI64 when we are the trust center
    pub trust_center_address: Eui64,
    /// `apsChannelMaskList`: the channels the network may use, for a router that has
    /// to find it again after missing a channel change
    pub channel_mask: u32,
    /// The trust center link key exchange of a node that just joined, while it runs
    pub key_exchange: Option<TrustCenterKeyExchange>,
}

/// The driver's unified mutable protocol state, behind a single lock.
#[derive(Debug)]
pub struct ZigbeeCore {
    pub nib: Nib,
    pub aib: Aib,

    /// Every outgoing frame the stack holds, from admission to its verdict. It lives
    /// under the core lock because its decisions read the core's tables: a send is
    /// placed by the routing and neighbor tables, and a tick asks them whether a route
    /// became active or a broadcast's quorum was heard.
    pub sends: SendTable,

    /// Address conflicts being handled, and the reports we owe for them. Under the core
    /// lock because resolving one reads the address map and the routing table.
    pub address_conflicts: AddressConflicts,

    /// The local endpoints and manufacturer codes, read by ZDP discovery requests.
    pub descriptors: Descriptors,

    /// The application endpoints the stack serves itself, on a router. None on the
    /// coordinator, where the client answers ZCL.
    pub application: Application,

    /// Deadline until which the coordinator advertises `association_permit` in its
    /// beacon and accepts direct MAC associations. A deadline rather than a flag lets
    /// renewals extend the window. `None` or past means direct joins are denied.
    pub permitting_joins_until: Option<CoreInstant>,

    /// While set and in the future, the beacon-spam reactor sends a beacon every 5 ms
    /// (the `hack_beacon_spam_duration` hack). Each beacon request extends it.
    pub beacon_spam_until: Option<CoreInstant>,

    /// The trust center's key state and policy, present when `apsTrustCenterAddress`
    /// is our own EUI64.
    pub trust_center: Option<TrustCenter>,

    /// Our rejoin of the network, while it runs.
    pub rejoin: Option<ActiveRejoin>,
}

impl ZigbeeCore {
    /// The `unkeyed` argument of [`ApsSecurity`]'s methods: the link key a peer with no
    /// stored key shares with us, with the key-pair entry it counts as. The trust center
    /// decides it when we hold one; otherwise it is the well-known key. It borrows only
    /// the trust center, so it can be passed while the key table is borrowed.
    #[allow(clippy::option_if_let_else)]
    pub fn unkeyed_link_key(
        trust_center: Option<&TrustCenter>,
        eui64: Eui64,
    ) -> impl FnOnce(&ApsSecurity) -> (Key, AppliedKey) + '_ {
        move |aps_security| match trust_center {
            Some(trust_center) => trust_center.unkeyed_link_key(aps_security, eui64),
            None => (aps_security.global_link_key().clone(), AppliedKey::Global),
        }
    }

    /// Whether a device shares a key with us other than the well-known one.
    #[allow(clippy::option_if_let_else)]
    pub fn has_unique_link_key(&self, eui64: Eui64) -> bool {
        let aps_security = &self.aib.aps_security;
        match &self.trust_center {
            Some(trust_center) => trust_center.has_unique_link_key(aps_security, eui64),
            None => aps_security.device_key(eui64).is_some(),
        }
    }
}

/// Guard over the protocol [`ZigbeeCore`], obtained from [`ZigbeeStack::core`]. It encodes
/// the single-lock discipline: it is `!Send`, so holding it across an `.await` is a
/// compile-time error.
///
/// Releasing it marks the children that joined, changed or left under it dirty, so the
/// NVRAM stores or erases them whichever path changed them.
pub struct CoreGuard<'a> {
    core: MutexGuard<'a, ZigbeeCore>,
    outbox: &'a Outbox,
}

impl Deref for CoreGuard<'_> {
    type Target = ZigbeeCore;

    fn deref(&self) -> &ZigbeeCore {
        &self.core
    }
}

impl DerefMut for CoreGuard<'_> {
    fn deref_mut(&mut self) -> &mut ZigbeeCore {
        &mut self.core
    }
}

impl Drop for CoreGuard<'_> {
    fn drop(&mut self) {
        for eui64 in self.core.nib.neighbors.take_changed_children() {
            self.outbox.mark_dirty(PersistedKey::Child(eui64));
        }
    }
}

#[derive(Debug)]
pub struct State {
    /// All mutable protocol state, behind one lock
    pub core: Mutex<ZigbeeCore>,

    /// Spec 2.2.8.4.2: APS duplicate rejection. Keyed by (originator, APS counter) with
    /// the receipt time; an inbound data frame matching a live entry is a retransmission
    /// to be acknowledged but not delivered to the application a second time.
    pub aps_duplicates: Mutex<FlatMap<(Nwk, u8), CoreInstant>>,

    // We intentionally violate the spec with these options
    //
    /// The spec mandates that broadcasts be deduplicated only after the stack has been
    /// running for at least 10s, to avoid having our own broadcasts be received. This
    /// slows down development so we will allow it to be disabled.
    pub hack_ignore_broadcast_startup_wait_period: bool,
    /// To allow testing deserialization logic with real networks, allow running the
    /// stack without TX abilities. Note that this will still permit the firmware to
    /// auto-ACK, but this is generally innocuous and won't collide with a second
    /// coordinator running at the same time.
    pub hack_disable_tx: bool,
    /// Instead of caching route information, always perform route discovery. This is
    /// much slower but ensures that routing logic is always followed.
    pub hack_force_route_discovery: bool,

    pub capability_information: NwkCapabilityInformation,
    pub ieee_address: Eui64,

    pub security_level: u8,

    /// A flag that determines if a timestamp indication is provided on incoming and
    /// outgoing packets.
    pub time_stamp: bool,

    /// This policy determines whether or not a remote NWK leave request command frame
    /// received by the local device is accepted.
    pub leave_request_allowed: bool,

    pub parent_information: ParentInformation,

    /// This policy determines whether a NWK leave request is accepted when the Rejoin
    /// bit in the message is set to FALSE
    pub leave_request_without_rejoin_allowed: bool,

    /// This indicates whether the router has Hub Connectivity as defined by a higher
    /// level application. The higher level application sets this value and the stack
    /// advertises it.
    pub hub_connectivity: bool,
}

impl State {
    pub fn new(config: &NetworkParams, application: Application, aps_counter: u8) -> Self {
        let mut descriptors = Descriptors::new(config.ieee_address);
        for descriptor in application.simple_descriptors() {
            descriptors.add_endpoint(descriptor);
        }

        assert!(
            config.depth <= MAX_DEPTH,
            "depth {} is deeper than nwkcMaxDepth",
            config.depth
        );

        Self {
            core: Mutex::new(ZigbeeCore {
                nib: Nib {
                    sequence_number: 0,
                    // Restored before the network starts
                    channel: 0,
                    update_id: 0,
                    pan_id: config.pan_id,
                    network_address: config.network_address,
                    extended_pan_id: config.extended_pan_id,
                    depth: match config.device_type {
                        NwkDeviceType::Coordinator => 0,
                        NwkDeviceType::Router | NwkDeviceType::EndDevice => config.depth,
                    },
                    device_type: config.device_type,
                    tx_total: 0,
                    neighbors: Neighbors::default(),
                    unauthenticated_children: UnauthenticatedChildren::default(),
                    link_status_debouncer: Debouncer::default(),
                    fast_link_statuses: 0,
                    gratuitous_link_status_at: None,
                    mtorr_debouncer: Debouncer::default(),
                    routing: Routing::default(),
                    broadcasts: Broadcasts::default(),
                    nwk_security: NwkSecurity::new(
                        config.network_key.clone(),
                        config.network_key_seq_number,
                    ),
                    address_map: AddressMap::new(config.network_address, config.ieee_address),
                    // The coordinator, until a network manager is restored
                    manager_address: Nwk(0x0000),
                    channel_change_pending: false,
                    next_channel_change: 0,
                    is_concentrator: false,
                },
                aib: Aib {
                    aps_counter,
                    aps_security: ApsSecurity::new(config.tc_link_key.clone(), config.ieee_address),
                    trust_center_address: config.trust_center_address,
                    channel_mask: ALL_2400_MHZ_CHANNELS,
                    key_exchange: None,
                },
                sends: SendTable::default(),
                address_conflicts: AddressConflicts::default(),
                descriptors,
                application,
                permitting_joins_until: None,
                beacon_spam_until: None,
                trust_center: (config.trust_center_address == config.ieee_address)
                    .then(|| TrustCenter::new(config.tclk_seed.clone())),
                rejoin: None,
            }),
            aps_duplicates: Mutex::new(FlatMap::new()),

            hack_ignore_broadcast_startup_wait_period: true,
            hack_disable_tx: false,
            hack_force_route_discovery: false,

            capability_information: NwkCapabilityInformation {
                alternate_pan_coordinator: false,
                device_type: match config.device_type {
                    NwkDeviceType::EndDevice => NwkCapabilityInformationDeviceType::EndDevice,
                    NwkDeviceType::Coordinator | NwkDeviceType::Router => {
                        NwkCapabilityInformationDeviceType::Router
                    }
                },
                power_source: NwkCapabilityInformationPowerSource::MainsPower,
                receiver_on_when_idle: true,
                reserved1: false,
                reserved2: false,
                security_capability: NwkSecurityCapability::Capable,
                allocate_address: true,
            },
            security_level: 5,
            time_stamp: false,
            leave_request_allowed: false,
            parent_information: ParentInformation {
                mac_data_poll_keepalive: true,
                end_device_timeout_request_keepalive: false,
                power_negotiation: false,
            },
            leave_request_without_rejoin_allowed: false,
            ieee_address: config.ieee_address,
            hub_connectivity: true,
        }
    }
}

/// How the stack learned that a device left the network.
#[derive(Debug, Clone, Copy)]
pub enum DeviceLeaveReason {
    /// The device itself broadcast a NWK Leave announcement. `rejoin` mirrors the
    /// Leave command's Rejoin sub-field: `true` means it intends to rejoin.
    Announced { rejoin: bool },
    /// A parent router relayed an APS Update-Device "Device Left" for one of its
    /// children (spec 4.6.3.6.2); the device is out of our radio range. `router_ieee`
    /// is the reporting router's EUI64 when we can resolve it from the address map.
    RouterReported {
        router: Nwk,
        router_ieee: Option<Eui64>,
    },
    /// A sleepy child aged out of the neighbor table without sending a keepalive.
    KeepaliveTimeout,
}

#[derive(Debug, Clone)]
pub enum ZigbeeNotification {
    ReceivedApsCommand {
        source: Nwk,
        destination: Nwk,
        group: Option<u16>,
        profile_id: u16,
        cluster_id: u16,
        src_ep: u8,
        dst_ep: u8,
        lqi: u8,
        rssi: i8,
        aps_encrypted: bool,
        data: Vec<u8>,
    },
    /// A Green Power frame received directly from a GPD, without any processing: the
    /// stub NWK header onward, including the MIC (GP A.1.2.1.3). Of the MAC header,
    /// only the fields GP uses are kept.
    ReceivedGpdf {
        mac_sequence_number: u8,
        source_ieee: Option<Eui64>,
        lqi: u8,
        rssi: i8,
        data: Vec<u8>,
    },
    /// A new outgoing NWK security frame counter reservation; the client persists it to
    /// prevent a rollback on restart
    FrameCounterUpdate { frame_counter: u32 },
    /// A unique trust center link key was negotiated with a device; the client should
    /// persist it so the device survives a stack restart
    LinkKeyUpdate { ieee: Eui64, key: Key },
    /// A device's link key was removed; the client stops restoring it
    LinkKeyRemoved { ieee: Eui64 },
    /// A device joined or rejoined the network, directly or through a router. The
    /// capability is known for direct association/rejoin (our children) and `None` for
    /// joins learned second-hand via an APS Update-Device from a router.
    DeviceJoined {
        nwk: Nwk,
        ieee: Eui64,
        parent: Nwk,
        device_type: Option<NwkDeviceType>,
        rx_on_when_idle: bool,
    },
    /// A source route (relay list) to a destination was learned
    RouteRecord { destination: Nwk, relays: Vec<Nwk> },
    /// A source route to a destination was removed; the client stops restoring it
    RouteRecordRemoved { destination: Nwk },
    /// A new outgoing APS security frame counter reservation; the client persists it to
    /// prevent a rollback on restart
    ApsFrameCounterUpdate { frame_counter: u32 },
    /// The channel is about to change; the client persists it before the stack applies
    /// it
    ChannelChanged { channel: u8 },
    /// The update ID is about to change; the client persists it before the stack applies
    /// it
    UpdateIdChanged { update_id: u8 },
    /// The network manager is about to change; the client persists it before the
    /// stack applies it
    NetworkManagerChanged { manager: Nwk },
    /// The channel mask is about to change; the client persists it before the stack
    /// applies it
    ChannelMaskChanged { channel_mask: u32 },
    /// Our NWK address is about to change; the client persists it before the stack
    /// applies it
    NwkAddressChanged { nwk_address: Nwk },
    /// The PAN ID is about to change; the client persists it before the stack applies it
    PanIdChanged { pan_id: PanId },
    /// The network key is about to change; the client persists it before the stack
    /// applies it
    NetworkKeyChanged { key: Key, seq: u8 },
    /// Our tree depth is about to change; the client persists it before the stack
    /// applies it
    DepthChanged { depth: u8 },
    /// An end device child was added or changed; the client persists it to restore the
    /// child as it is
    ChildChanged {
        ieee: Eui64,
        nwk: Nwk,
        device_type: NwkDeviceType,
        rx_on_when_idle: bool,
        timeout: Option<Duration>,
    },
    /// An end device child was removed; the client stops restoring it
    ChildRemoved { ieee: Eui64 },
    /// A device left the network. The EUI64 is unknown when the leaving device never
    /// made it into the address map. `reason` records how we learned of the departure.
    DeviceLeft {
        nwk: Nwk,
        ieee: Option<Eui64>,
        reason: DeviceLeaveReason,
    },
    /// An APS command frame from a device could not be decrypted with any key we hold
    /// (its trust center link key, a configured TCLK seed, or the well-known key).
    /// This almost always means the device's link key is wrong/missing and it silently
    /// breaks joins routed through that device, since the trust center can't read its
    /// Update-Device notification.
    ApsDecryptionFailure {
        source: Nwk,
        source_ieee: Eui64,
        frame_counter: u32,
        key_id: NwkSecurityHeaderKeyId,
    },
}

#[derive(Debug, Clone)]
pub struct NetworkBeacon {
    pub channel: u8,
    pub source: Option<Nwk>,
    pub pan_id: PanId,
    pub extended_pan_id: Eui64,
    pub permit_joining: bool,
    pub stack_profile: u8,
    pub protocol_version: u8,
    pub router_capacity: bool,
    pub end_device_capacity: bool,
    pub device_depth: u8,
    pub update_id: u8,
    // Metadata that isn't part of a beacon
    pub lqi: u8,
    pub rssi: i8,
}

/// The network events waiting for the client. Bounded: when the queue is full (the
/// client isn't draining the link) the oldest event is dropped rather than growing the
/// queue without bound, which would exhaust the heap on the MCU.
#[derive(Debug, Default)]
struct Notifications {
    state: Mutex<NotificationsState>,
    wake: Notify,
    stopped: Notify,
}

#[derive(Debug, Default)]
struct NotificationsState {
    /// Oldest first.
    queue: VecDeque<ZigbeeNotification>,
    /// From `spawn_notifier` until `run_notifier` returns.
    running: bool,
    /// Set by `shutdown`: `run_notifier` returns once nothing is queued.
    closing: bool,
}

enum Delivery {
    Deliver(Vec<ZigbeeNotification>),
    Wait,
    Stop,
}

impl Notifications {
    /// Queue a network event and wake the notifier.
    fn push(&self, notification: ZigbeeNotification) {
        let mut state = self.state.lock();
        while state.queue.len() >= NOTIFICATION_QUEUE_CAP {
            state.queue.pop_front();
        }
        state.queue.push_back(notification);
        drop(state);

        self.wake.notify_one();
    }

    fn take_delivery(&self) -> Delivery {
        let mut state = self.state.lock();
        if !state.queue.is_empty() {
            return Delivery::Deliver(state.queue.drain(..).collect());
        }
        if !state.closing {
            return Delivery::Wait;
        }
        state.running = false;
        Delivery::Stop
    }

    /// Let `run_notifier` deliver everything queued, then wait for it to return.
    async fn close(&self) {
        let running = {
            let mut state = self.state.lock();
            state.closing = true;
            state.running
        };

        if running {
            self.wake.notify_one();
            self.stopped.notified().await;
        }
    }
}

/// Which secondary PHYs carry frames.
#[derive(Debug)]
struct PhyStates {
    /// Always holds the radio
    up: PhySet,
    /// Down for good: one of their streams ended
    retired: PhySet,
}

#[derive(Debug)]
pub struct ZigbeeStack<P: RadioPhy, S: SecondaryPhy, R: Runtime> {
    self_weak: Weak<Self>,

    /// The runtime clock baseline. `now` is converted to the sans-io [`CoreInstant`]
    /// (microseconds since this instant) at the one boundary that reads the clock.
    start_time: R::Instant,

    pub state: State,
    pub tunables: Tunables,
    pub radio: Arc<P>,
    /// PHYs besides the radio, such as a backbone over IP. They carry NWK data frames
    /// only: joins, sleepy children, scans and GP stay on the radio.
    pub secondary_phys: Vec<Arc<S>>,
    notifications: Arc<Notifications>,
    pub raw_frame_rx: AsyncMutex<P::RxStream>,
    /// `None` once the stream ended: its PHY is down for good.
    pub secondary_rx: AsyncMutex<Vec<Option<S::RxStream>>>,
    /// Which secondary PHYs are up. A secondary PHY starts down until it says it is up.
    phy_states: Mutex<PhyStates>,
    pub reset_rx: AsyncMutex<P::ResetStream>,
    /// Held while a radio setting changes on the radio and in the core, and while
    /// recovery programs the radio from the core. Recovery then never programs an old
    /// value over a new one.
    radio_settings: AsyncMutex<()>,
    /// Whether a network scan is collecting. The receive loop only queues beacons while
    /// this is set, so stray beacons outside a scan are dropped.
    scan_active: AtomicBool,
    /// A scan request holds the scan state, until it has taken its last beacons.
    scan_claimed: AtomicBool,
    /// Diagnostic: beacon frames that reached [`Self::handle_beacon`] during a scan.
    pub scan_beacon_frames: AtomicU32,
    pub scan_beacons: Mutex<VecDeque<NetworkBeacon>>,
    scan_beacon_wake: Notify,

    /// Wakes the task that rewrites the RCP source address match table whenever the
    /// set of devices with queued indirect transactions changes
    pub(crate) src_match_sync: Notify,
    /// The source address match table last written to the RCP, so an unchanged table
    /// is not written again
    pub(crate) src_match_written: Mutex<SrcMatchTable>,
    /// When the last parent announcement was received; ours is deferred to avoid a
    /// network-wide broadcast storm (spec 2.4.3.1.12.2)
    pub(crate) parent_annce_received: Mutex<Option<CoreInstant>>,
    /// Wakes the trust center link key exchange when a reply came
    key_exchange_wake: Notify,
    /// Wakes the owner of the stack when a remote device made us leave the network
    leave_wake: Notify,
    /// Wakes our rejoin when a rejoin response or the network key came
    rejoin_wake: Notify,
    /// Set from the start of our rejoin until it succeeds, including the waits between
    /// attempts
    rejoining: AtomicBool,
    /// Set during a trip of our rejoin, while the radio is set up for another channel
    /// or parent. We are not on our network meanwhile.
    away: AtomicBool,
    /// Held by the radio's sender task across each transmit. A trip of our rejoin takes
    /// it once to wait out the radio's transmit in flight.
    transmit_gate: AsyncMutex<()>,
    /// The TSN of the node descriptor request the trust center contact check waits on
    trust_center_contact_tsn: Mutex<Option<u8>>,
    /// Wakes the trust center contact check when its response came
    trust_center_contact_wake: Notify,

    /// Wakes the many-to-one route request task when its next advertisement moved
    /// earlier
    pub(crate) mtorr_wake: Notify,
    /// Wakes the many-to-one advertiser when the client turns concentrator behavior on
    /// or off
    pub(crate) concentrator_changed: Notify,

    /// Signaled whenever a link status command is digested; the MTORR startup wait
    /// uses it to advertise as soon as a neighbor link is established
    pub(crate) link_status_received: Notify,
    /// Wakes the gratuitous link status task when a gratuitous link status is requested
    pub(crate) gratuitous_link_status_wake: Notify,
    pub(crate) address_conflict_wake: Notify,
    /// Wakes the beacon-spam reactor when a beacon request opens its spray window.
    pub(crate) beacon_spam_wake: Notify,
    /// Wakes the child-timeout task when a new or renegotiated child entry could move
    /// the earliest keepalive deadline closer
    pub(crate) maintenance_wake: Notify,

    /// Dynamically-spawned tasklets (multi-step flows like the join), all multiplexed
    /// on one pool task
    pub(crate) tasklets: tasklets::Tasklets,

    /// Admission budget for outgoing broadcasts: a token bucket with per-class reserves
    /// so a host broadcast flood cannot starve stack-critical broadcasts.
    pub(crate) broadcast_budget: Mutex<BroadcastBudget>,

    /// Wakes each PHY's sender task when a frame may have become ready to transmit,
    /// the radio's first.
    pub(crate) send_wakes: Vec<Notify>,
    /// Wakes the send timer task when the send table's next deadline may have moved.
    pub(crate) send_timer_wake: Notify,
    /// The verdicts of the sends someone holds a handle to.
    pub(crate) send_watches: Arc<SendWatches>,
    /// Persisted state waiting for `run_nvram`.
    outbox: Arc<Outbox>,
    /// Wakes the sender waiting for a frame counter reservation to be stored.
    frame_counter_reserved: Notify,
    /// Held by the PHY sender taking a NWK frame counter. `frame_counter_reserved` wakes
    /// one task only, so the senders take turns.
    frame_counter_turn: AsyncMutex<()>,
    /// Held from storing a change of the channel or the network manager until it is
    /// applied.
    network_change: AsyncMutex<()>,
    /// The radio's MAC sequence number, shared with whatever else sends on the radio.
    pub(crate) mac_sequence_number: Arc<AtomicU8>,
    /// The radio's transmit power in dBm, shared with `Ziggurat`.
    tx_power: Arc<Mutex<i8>>,

    /// Spawns and owns the stack's background tasks, so that a replaced stack can be fully
    /// stopped: a leaked background task would keep the replaced stack processing frames
    /// and transmitting alongside its successor.
    spawner: R::Spawner,

    /// Set first by `shutdown`: no task or tasklet starts from then on.
    closed: AtomicBool,
    /// Per-task cancel signals, keyed by task id.
    cancels: Mutex<FlatMap<u32, Arc<Notify>>>,
    /// Hands each spawned task a unique id for the `cancels` map.
    next_task_id: AtomicU32,
    /// Woken whenever a task removes itself from `cancels`, so `shutdown` can await the
    /// set draining to empty.
    tasks_drained: Notify,
}

/// A scan request's hold on the stack's scan state, from
/// [`ZigbeeStack::begin_network_scan`] until it is dropped. Keep it until the last
/// beacons are taken.
pub struct NetworkScan<'a> {
    claimed: &'a AtomicBool,
}

impl Drop for NetworkScan<'_> {
    fn drop(&mut self) {
        self.claimed.store(false, AtomicOrdering::Release);
    }
}

impl<P: RadioPhy, S: SecondaryPhy, R: Runtime> ZigbeeStack<P, S, R> {
    /// Briefly lock the protocol core. See [`CoreGuard`] for the locking discipline the
    /// returned guard encodes.
    fn core(&self) -> CoreGuard<'_> {
        CoreGuard {
            core: self.state.core.lock(),
            outbox: &self.outbox,
        }
    }

    /// The sans-io core's clock reads as microseconds since this stack started. This
    /// converts the runtime clock to it, at the one boundary where the driver reads the
    /// clock; every driver-side deadline is then a [`CoreInstant`] and no reverse
    /// conversion is needed (deadlines are slept as a duration-from-now).
    fn to_core_instant(&self, t: R::Instant) -> CoreInstant {
        let micros = t.saturating_duration_since(self.start_time).as_micros();
        CoreInstant::from_micros(micros as u64)
    }

    /// Whether we are the trust center. Takes the core so that it can be read under a
    /// guard the caller already holds.
    pub(crate) const fn is_trust_center(&self, core: &ZigbeeCore) -> bool {
        core.trust_center.is_some()
    }

    pub fn core_now(&self) -> CoreInstant {
        self.to_core_instant(R::now())
    }

    /// Sleep until a [`CoreInstant`] deadline, computed as the remaining duration from
    /// now. Past deadlines resolve immediately.
    async fn sleep_until_core(&self, deadline: CoreInstant) {
        R::sleep(deadline.saturating_duration_since(self.core_now())).await;
    }

    /// What the tables need to keep their activity counters.
    pub fn activity_params(&self) -> ActivityParams {
        ActivityParams {
            initial_count: self.tunables.router_age_limit(),
            period: self.tunables.link_status_period(),
        }
    }

    /// Sleep until a debouncer fires. `wake` signals that a request moved its next
    /// firing earlier: the sleep then starts again, until the new time.
    async fn wait_for_debouncer(
        &self,
        debouncer: impl Fn(&Nib) -> &Debouncer + Send,
        wake: &Notify,
    ) {
        loop {
            let next = debouncer(&self.core().nib).next();
            let due = core::pin::pin!(self.sleep_until_core(next));
            let moved = core::pin::pin!(wake.notified());

            if let futures::future::Either::Left(((), _)) =
                futures::future::select(due, moved).await
            {
                return;
            }
        }
    }

    /// Run `future`, failing with [`Elapsed`] if a [`CoreInstant`] deadline passes first.
    async fn timeout_at_core<F>(
        &self,
        deadline: CoreInstant,
        future: F,
    ) -> Result<F::Output, Elapsed>
    where
        F: Future + Send,
        F::Output: Send,
    {
        R::timeout(deadline.saturating_duration_since(self.core_now()), future).await
    }

    /// `application` holds the endpoints the stack serves itself, on a router. The
    /// coordinator passes an empty one: the client answers ZCL there.
    #[allow(clippy::too_many_arguments)]
    fn new(
        radio: Arc<P>,
        secondary_phys: Vec<Arc<S>>,
        config: NetworkParams,
        application: Application,
        tunables: Tunables,
        spawner: R::Spawner,
        mac_sequence_number: Arc<AtomicU8>,
        tx_power: Arc<Mutex<i8>>,
    ) -> Arc<Self> {
        assert!(
            secondary_phys.len() <= PhySet::MAX_SECONDARY,
            "at most {} secondary PHYs",
            PhySet::MAX_SECONDARY
        );

        let raw_frame_rx = radio.subscribe_rx();
        let secondary_rx = secondary_phys
            .iter()
            .map(|phy| Some(phy.subscribe_rx()))
            .collect();
        let reset_rx = radio.subscribe_reset();
        let send_wakes = (0..=secondary_phys.len()).map(|_| Notify::new()).collect();

        let initial_broadcast_tokens = tunables.broadcast_budget_tokens();

        Arc::new_cyclic(|weak_self| Self {
            self_weak: weak_self.clone(),
            start_time: R::now(),
            state: State::new(&config, application, crate::rng::random_u8::<R>()),
            tunables,
            radio,
            notifications: Arc::new(Notifications::default()),
            secondary_phys,
            raw_frame_rx: AsyncMutex::new(raw_frame_rx),
            secondary_rx: AsyncMutex::new(secondary_rx),
            phy_states: Mutex::new(PhyStates {
                up: PhySet::only(PhyIndex::Radio),
                retired: PhySet::EMPTY,
            }),
            reset_rx: AsyncMutex::new(reset_rx),
            radio_settings: AsyncMutex::new(()),
            scan_active: AtomicBool::new(false),
            scan_claimed: AtomicBool::new(false),
            scan_beacon_frames: AtomicU32::new(0),
            scan_beacons: Mutex::new(VecDeque::new()),
            scan_beacon_wake: Notify::new(),
            src_match_sync: Notify::new(),
            src_match_written: Mutex::new(SrcMatchTable::default()),
            parent_annce_received: Mutex::new(None),
            key_exchange_wake: Notify::new(),
            leave_wake: Notify::new(),
            rejoin_wake: Notify::new(),
            rejoining: AtomicBool::new(false),
            away: AtomicBool::new(false),
            transmit_gate: AsyncMutex::new(()),
            trust_center_contact_tsn: Mutex::new(None),
            trust_center_contact_wake: Notify::new(),
            mtorr_wake: Notify::new(),
            concentrator_changed: Notify::new(),
            link_status_received: Notify::new(),
            gratuitous_link_status_wake: Notify::new(),
            address_conflict_wake: Notify::new(),
            beacon_spam_wake: Notify::new(),
            maintenance_wake: Notify::new(),
            tasklets: tasklets::Tasklets::default(),
            broadcast_budget: Mutex::new(BroadcastBudget::new(initial_broadcast_tokens)),
            send_wakes,
            send_watches: Arc::new(SendWatches::default()),
            send_timer_wake: Notify::new(),
            outbox: Arc::new(Outbox::default()),
            frame_counter_reserved: Notify::new(),
            frame_counter_turn: AsyncMutex::new(()),
            network_change: AsyncMutex::new(()),
            mac_sequence_number,
            tx_power,
            spawner,
            closed: AtomicBool::new(false),
            cancels: Mutex::new(FlatMap::new()),
            next_task_id: AtomicU32::new(0),
            tasks_drained: Notify::new(),
        })
    }

    /// Set a tunable by its Rust field name from a raw wire value. Takes effect on
    /// the next read: in-flight waits (a sleeping retry, a stamped deadline) finish
    /// under the value they started with.
    pub fn set_tunable(&self, name: &str, raw: u64) -> Result<(), TunableError> {
        self.tunables.set(name, raw)
    }

    pub(crate) fn push_notification(&self, notification: ZigbeeNotification) {
        self.notifications.push(notification);
    }

    /// The `(device_type, rx_on_when_idle)` for a `DeviceJoined` notification, read back
    /// from the neighbor entry. Known for a direct association/rejoin (the device is our
    /// child); `(None, true)` for a join learned second-hand via a router's Update-Device.
    fn device_join_capability(&self, ieee: Eui64) -> (Option<NwkDeviceType>, bool) {
        let device_capability = self.core().nib.neighbors.device_capability(ieee);
        match device_capability {
            Some((device_type, rx_on_when_idle)) => (Some(device_type), rx_on_when_idle),
            None => (None, true),
        }
    }

    /// Reserve more outgoing APS frame counters when the key table asks for it. Called
    /// after each APS encryption.
    fn reserve_aps_frame_counters(&self) {
        let reservation = self
            .core()
            .aib
            .aps_security
            .request_frame_counter_reservation();

        if let Some(reservation) = reservation {
            self.reserve_frame_counters(Persisted::ApsFrameCounter(reservation), move |core| {
                core.aib
                    .aps_security
                    .frame_counter_reservation_stored(reservation);
            });
        }
    }

    /// Store a frame counter reservation, then let `stored` raise the usable limit.
    fn reserve_frame_counters(
        &self,
        reservation: Persisted,
        stored: impl FnOnce(&mut ZigbeeCore) + Send + 'static,
    ) {
        let handle = self.persist(reservation);
        let arc_self = self
            .self_weak
            .upgrade()
            .expect("Unable to upgrade self reference");

        self.push_tasklet(async move {
            if handle.stored().await.is_ok() {
                stored(&mut arc_self.core());
                arc_self.frame_counter_reserved.notify_one();
            }
        });
    }

    /// Spawn the task that hands each network event to `deliver`. `shutdown` stops it
    /// after the NVRAM, once everything queued is delivered.
    pub fn spawn_notifier(&self, deliver: impl FnMut(ZigbeeNotification) + Send + 'static) {
        self.notifications.state.lock().running = true;

        let arc_self = self
            .self_weak
            .upgrade()
            .expect("Unable to upgrade self reference");
        self.spawner.spawn(Box::pin(async move {
            arc_self.run_notifier(deliver).await;
        }));
    }

    async fn run_notifier(&self, mut deliver: impl FnMut(ZigbeeNotification)) {
        loop {
            let delivery = self.notifications.take_delivery();
            match delivery {
                Delivery::Deliver(batch) => {
                    for notification in batch {
                        deliver(notification);
                    }
                }
                Delivery::Wait => self.notifications.wake.notified().await,
                Delivery::Stop => {
                    self.notifications.stopped.notify_one();
                    return;
                }
            }
        }
    }

    // This function intentionally holds locks across await points to maintain
    // exclusive access to shared state during frame processing.
    pub async fn run(&self) {
        loop {
            let (phy, packet) = self.recv_packet().await;

            // A frame from a PHY that is down would bring back the links dropped with it
            if !self.up_phys().contains(phy) {
                tracing::debug!("Ignoring frame from {phy:?}, which is down");
                continue;
            }

            let Some(ieee802154_frame) = parse_802154_frame(&packet.psdu) else {
                continue;
            };

            // A secondary PHY carries NWK data frames only
            if phy != PhyIndex::Radio
                && !matches!(
                    ieee802154_frame,
                    ziggurat_ieee_802154::Ieee802154Frame::Data(_)
                )
            {
                tracing::debug!("Ignoring non-data frame from {phy:?}");
                continue;
            }

            if matches!(
                ieee802154_frame,
                ziggurat_ieee_802154::Ieee802154Frame::Beacon(_)
            ) {
                // Allow through all IEEE 802.15.4 beacon frames
                self.handle_rejoin_beacon(
                    Unauthenticated::new(&ieee802154_frame),
                    packet.channel,
                    packet.lqi,
                );
            } else if ieee802154_frame.header().src_address
                == Some(Ieee802154Address::Nwk(self.core().nib.network_address))
            {
                tracing::debug!("Ignoring our own packet");
                continue;
            }

            match ieee802154_frame {
                ziggurat_ieee_802154::Ieee802154Frame::Data(ieee802154_data_frame) => {
                    let maybe_nwk_frame = self.process_802154_data_frame(
                        phy,
                        &ieee802154_data_frame,
                        packet.lqi,
                        packet.rssi,
                        packet.timestamp_us,
                    );

                    let Some((nwk_frame, authenticated, hop)) = maybe_nwk_frame else {
                        continue;
                    };

                    let Some(aps_payload) = nwk_frame.payload.as_opaque() else {
                        continue;
                    };

                    let (aps_frame, aps_source_eui64, aps_encrypted) =
                        match parse_aps_frame(aps_payload) {
                            Ok(ApsFrame::Data(data)) => (data, None, false),
                            Ok(ApsFrame::EncryptedData(encrypted)) => {
                                match self.decrypt_aps_data_frame(&nwk_frame, &encrypted) {
                                    Some((data, source_eui64)) => (data, Some(source_eui64), true),
                                    None => {
                                        tracing::warn!(
                                            "Failed to decrypt APS data frame from {:?}",
                                            nwk_frame.nwk_header.source
                                        );
                                        continue;
                                    }
                                }
                            }
                            Ok(ApsFrame::Ack(ack)) => {
                                self.handle_aps_ack(&nwk_frame, &ack);
                                continue;
                            }
                            Ok(ApsFrame::EncryptedAck(encrypted)) => {
                                match self.decrypt_aps_ack_frame(&nwk_frame, &encrypted) {
                                    Some(ack) => self.handle_aps_ack(&nwk_frame, &ack),
                                    None => tracing::warn!(
                                        "Failed to decrypt APS ACK from {:?}",
                                        nwk_frame.nwk_header.source
                                    ),
                                }
                                continue;
                            }
                            Ok(ApsFrame::Command(cmd)) => {
                                self.handle_aps_command_frame(
                                    &nwk_frame,
                                    &authenticated,
                                    &cmd,
                                    None,
                                    None,
                                );
                                continue;
                            }
                            Ok(ApsFrame::EncryptedCommand(encrypted_cmd)) => {
                                self.handle_encrypted_aps_command_frame(
                                    &nwk_frame,
                                    &authenticated,
                                    &encrypted_cmd,
                                );
                                continue;
                            }
                            Err(e) => {
                                tracing::warn!("Error parsing APS frame: {e:?}");
                                continue;
                            }
                        };

                    tracing::trace!("Received APS data frame: {aps_frame:?}");

                    // Spec 2.2.8.4.2: a retransmission is still acknowledged so the
                    // sender stops, but must not be delivered to the application twice.
                    let duplicate =
                        self.is_duplicate_aps_frame(nwk_frame.nwk_header.source, aps_frame.counter);

                    if aps_frame.frame_control.ack_request {
                        self.handle_aps_ack_request(&aps_frame, &nwk_frame, aps_source_eui64);
                    }

                    if duplicate {
                        tracing::debug!(
                            "Dropping duplicate APS frame (counter {}) from {:?}",
                            aps_frame.counter,
                            nwk_frame.nwk_header.source
                        );
                        continue;
                    }

                    // If the application has not registered any endpoints, we should
                    // assume it expects to handle ZCL and ZDO itself. This will be
                    // removed by Home Assistant Core 2027.1.0.
                    let passthrough_zcl_zdo = !self.core().descriptors.has_endpoints();
                    self.handle_zdp_frame(
                        &nwk_frame,
                        &aps_frame,
                        aps_source_eui64,
                        passthrough_zcl_zdo,
                    );

                    if !passthrough_zcl_zdo {
                        self.handle_zcl_frame(&nwk_frame, &aps_frame, aps_source_eui64);
                    }

                    let notification = ZigbeeNotification::ReceivedApsCommand {
                        source: nwk_frame.nwk_header.source,
                        destination: nwk_frame.nwk_header.destination,
                        group: aps_frame.group_id,
                        profile_id: aps_frame.profile_id,
                        cluster_id: aps_frame.cluster_id,
                        src_ep: aps_frame.source_endpoint,
                        dst_ep: aps_frame.destination_endpoint.unwrap_or(0),
                        lqi: hop.lqi,
                        rssi: hop.rssi,
                        aps_encrypted,
                        data: aps_frame.asdu.to_vec(),
                    };
                    self.push_notification(notification);
                }
                ziggurat_ieee_802154::Ieee802154Frame::Ack(_ack_frame) => {}
                ziggurat_ieee_802154::Ieee802154Frame::Beacon(beacon_frame) => {
                    self.handle_beacon(
                        Unauthenticated::new(&beacon_frame),
                        packet.channel,
                        packet.lqi,
                        packet.rssi,
                    );
                }
                ziggurat_ieee_802154::Ieee802154Frame::Command(command_frame) => {
                    self.handle_mac_command(
                        Unauthenticated::new(&command_frame),
                        packet.acked_frame_pending,
                    );
                }
            }
        }
    }

    /// The PHYs that carry frames now: the radio and every secondary PHY that is up.
    pub(crate) fn up_phys(&self) -> PhySet {
        self.phy_states.lock().up
    }

    /// Follow a secondary PHY's status. Its frames go out and come in only while it is
    /// up.
    async fn phy_status_task(&self, index: u8) {
        let phy = PhyIndex::Secondary(index);
        let mut statuses = self.secondary_phys[usize::from(index)].subscribe_status();

        while let Some(status) = statuses.recv().await {
            match status {
                PhyStatus::Up => self.phy_up(phy),
                PhyStatus::Down => self.phy_down(phy, false),
            }
        }

        self.phy_down(phy, true);
    }

    fn phy_up(&self, phy: PhyIndex) {
        {
            let mut states = self.phy_states.lock();
            if states.retired.contains(phy) || states.up.contains(phy) {
                return;
            }
            states.up = states.up.with(phy);
        }

        tracing::info!("{phy:?} is up");

        // Its peers learn their cost to us from our link status on it
        let network_address = self.core().nib.network_address;
        if let Err(err) = self.send_link_status_on(phy, network_address, false) {
            tracing::warn!("Failed to send a link status on {phy:?}: {err}");
        }
    }

    /// A secondary PHY went down, for good when `retire` is set. Its links are dropped,
    /// so its unicasts go out on another PHY, and its broadcasts send no further copy.
    // `commit_sends` takes the core guard; the lint misses that move
    #[allow(clippy::significant_drop_tightening)]
    fn phy_down(&self, phy: PhyIndex, retire: bool) {
        let was_up = {
            let mut states = self.phy_states.lock();
            if retire {
                states.retired = states.retired.with(phy);
            }
            let was_up = states.up.contains(phy);
            states.up = states.up.without(phy);
            was_up
        };

        if !was_up {
            return;
        }

        tracing::warn!("{phy:?} is down");

        let mut core = self.core();
        let stale_neighbors = core.nib.neighbors.drop_phy(phy);
        core.sends.phy_down(phy);
        self.commit_sends(core);

        for neighbor_nwk in stale_neighbors {
            self.invalidate_routes_via(neighbor_nwk);
        }
    }

    /// Wake every PHY's sender: a frame may have become ready for any of them.
    pub(crate) fn wake_senders(&self) {
        for wake in &self.send_wakes {
            wake.notify_one();
        }
    }

    /// The next frame from any PHY. The radio is polled first. A secondary PHY whose
    /// stream ends is down for good; the radio's ending is fatal.
    async fn recv_packet(&self) -> (PhyIndex, RxFrame) {
        let mut radio_rx = self
            .raw_frame_rx
            .try_lock()
            .expect("Raw frame receiver is locked");
        let mut secondary_rx = self
            .secondary_rx
            .try_lock()
            .expect("Secondary frame receivers are locked");

        loop {
            let open: Vec<_> = secondary_rx
                .iter_mut()
                .enumerate()
                .filter_map(|(index, rx)| rx.as_mut().map(|rx| (index, rx)))
                .collect();

            let (phy, packet) = if open.is_empty() {
                (PhyIndex::Radio, radio_rx.recv().await)
            } else {
                let radio = core::pin::pin!(async { (PhyIndex::Radio, radio_rx.recv().await) });
                let secondary = futures::future::select_all(open.into_iter().map(|(index, rx)| {
                    async move {
                        let index = u8::try_from(index).expect("at most 255 secondary PHYs");
                        (PhyIndex::Secondary(index), rx.recv().await)
                    }
                    .boxed()
                }));

                match futures::future::select(radio, secondary).await {
                    Either::Left((received, _)) => received,
                    Either::Right(((received, _, _), _)) => received,
                }
            };

            match (phy, packet) {
                (_, Some(packet)) => return (phy, packet),
                (PhyIndex::Radio, None) => panic!("Radio frame sender hung up"),
                (PhyIndex::Secondary(index), None) => {
                    secondary_rx[usize::from(index)] = None;
                    self.phy_down(phy, true);
                }
            }
        }
    }

    pub async fn start_network(&self) -> Result<(), StackError> {
        if self.closed.load(AtomicOrdering::Relaxed) {
            return Err(ShutDown.into());
        }

        self.reset_radio().await?;
        self.apply_radio_configuration().await?;

        // Each PHY's sender task drains its transmit queue; they must run before
        // anything enqueues a frame (the initial link status broadcast below would
        // otherwise block on a completion nobody resolves).
        for phy in PhySet::radio_and_secondary(self.secondary_phys.len()).iter() {
            self.spawn_tracked(move |arc_self| async move {
                arc_self.sender_task(phy).await;
            })?;
        }

        for index in 0..self.secondary_phys.len() {
            let index = u8::try_from(index).expect("at most 255 secondary PHYs");
            self.spawn_tracked(move |arc_self| async move {
                arc_self.phy_status_task(index).await;
            })?;
        }

        // Drives everything in the send table that waits on time: route discoveries,
        // unicast retries, broadcast retransmissions, and every send's deadline. Must
        // run before anything can be enqueued.
        self.spawn_tracked(|arc_self| async move {
            arc_self.send_timer_task().await;
        })?;

        // Drive the in-flight tasklets (multi-step flows like the join) on one task. Frame
        // counter reservations are stored by tasklets, so it must run before anything is
        // transmitted.
        self.spawn_tracked(|arc_self| async move {
            arc_self.tasklet_task().await;
        })?;

        // APS encryption cannot wait for a reservation, so the first one is stored before
        // anything is sent
        let reservation = self
            .core()
            .aib
            .aps_security
            .request_frame_counter_reservation();
        if let Some(reservation) = reservation {
            self.persist(Persisted::ApsFrameCounter(reservation))
                .stored()
                .await?;
            self.core()
                .aib
                .aps_security
                .frame_counter_reservation_stored(reservation);
        }

        // Sprays beacons while a beacon-spam window is open (the hack_beacon_spam_duration
        // hack). Idle unless beacon requests open the window.
        self.spawn_tracked(|arc_self| async move {
            arc_self.beacon_spam_task().await;
        })?;

        // To kick things off, send a link status broadcast. Silicon Labs routers will
        // "respond" to empty link status broadcasts proactively, independent of the
        // link status period
        tracing::info!("Sending initial link status broadcast");
        if let Ok(link_statuses) = self.send_link_status_broadcast(true) {
            for link_status in link_statuses {
                let _ = link_status.handed_off().await;
            }
        }

        let device_type = self.core().nib.device_type;
        if device_type != NwkDeviceType::Coordinator
            || !self.tunables.hack_skip_coordinator_device_annce()
        {
            self.send_device_annce();
        }

        self.core().nib.fast_link_statuses = self.tunables.fast_link_status_count();
        self.restart_link_status_period();
        self.spawn_tracked(|arc_self| async move {
            arc_self.periodic_link_status_broadcast_task().await;
        })?;
        self.spawn_tracked(|arc_self| async move {
            arc_self.gratuitous_link_status_task().await;
        })?;

        // Advertise many-to-one routes to ourselves so that devices can route inbound
        // traffic without per-device route discoveries, while we are a concentrator
        self.spawn_tracked(|arc_self| async move {
            arc_self.periodic_many_to_one_route_request_task().await;
        })?;

        // Reprogram the radio whenever it resets out from under us
        self.spawn_tracked(|arc_self| async move {
            arc_self.radio_recovery_task().await;
        })?;

        // Mirror the frames awaiting polls into the RCP source address match table
        self.spawn_tracked(|arc_self| async move {
            arc_self.src_match_sync_task().await;
        })?;

        // Age out silent children
        self.spawn_tracked(|arc_self| async move {
            arc_self.child_timeout_task().await;
        })?;

        // Announce our end device children to the other routers after boot. A finite
        // post-boot flow, so it rides the tasklet runner instead of holding a pool slot.
        let arc_self = self
            .self_weak
            .upgrade()
            .expect("Unable to upgrade self reference");

        self.push_tasklet(async move {
            arc_self.run_parent_annce().await;
        });

        // Broadcast jittered address-conflict reports (spec 3.6.1.10.5)
        self.spawn_tracked(|arc_self| async move {
            arc_self.address_conflict_task().await;
        })?;

        // BDB 7.3: a router checks that it reaches the trust center, and rejoins when it
        // does not
        let checks_trust_center = {
            let core = self.core();
            core.nib.device_type == NwkDeviceType::Router && core.trust_center.is_none()
        };
        if checks_trust_center {
            self.spawn_tracked(|arc_self| async move {
                arc_self.trust_center_contact_task().await;
            })?;
        }

        Ok(())
    }

    /// Reset the RCP and wait for it to announce itself, retrying if it stays silent.
    async fn reset_radio(&self) -> Result<(), RadioError> {
        let mut reset_rx = self.reset_rx.try_lock().expect("Reset receiver is locked");

        for attempt in 1..=RESET_ATTEMPTS {
            self.radio.reset().await?;

            match R::timeout(RESET_NOTIFICATION_TIMEOUT, reset_rx.recv()).await {
                Ok(Some(event)) => {
                    tracing::info!("Radio reset complete: {:?}", event.reason);
                    return Ok(());
                }
                Ok(None) => return Err(RadioError::TransportClosed),
                Err(_) => {
                    tracing::warn!("No reset notification, attempt {attempt}/{RESET_ATTEMPTS}");
                }
            }
        }

        Err(RadioError::Timeout)
    }

    /// Program the radio with our network parameters, or during a trip of our rejoin,
    /// with the setup the trip asked for. A radio reset wipes all of this, so it must be
    /// re-applied after every reset.
    async fn apply_radio_configuration(&self) -> Result<(), RadioError> {
        let _settings = self.radio_settings.lock().await;
        #[allow(clippy::option_if_let_else)]
        let setup = {
            let core = self.core();
            match core.rejoin.as_ref().and_then(|rejoin| rejoin.radio.clone()) {
                Some(trip) => trip,
                None => RadioSetup {
                    channel: core.nib.channel,
                    pan_id: core.nib.pan_id,
                    short_address: core.nib.network_address,
                    promiscuous: self.state.hack_disable_tx,
                },
            }
        };
        self.reconfigure_radio(&setup).await?;

        let tx_power = *self.tx_power.lock();
        self.radio.set_tx_power(tx_power).await?;

        Ok(())
    }

    /// Program the radio with `setup` and the frames awaiting polls. The caller holds
    /// `radio_settings`.
    async fn reconfigure_radio(&self, setup: &RadioSetup) -> Result<(), RadioError> {
        let (config, table) = {
            let core = self.core();
            let table = core
                .sends
                .poll_addresses(|eui64| core.nib.poll_short_address(eui64));

            let config = RadioConfig {
                channel: setup.channel,
                short_address: setup.short_address,
                extended_address: self.state.ieee_address,
                pan_id: setup.pan_id,
                promiscuous: setup.promiscuous,
                rx_on_when_idle: true,
                frame_pending_short: table.short_addresses.iter().copied().collect(),
                frame_pending_extended: table.extended_addresses.iter().copied().collect(),
            };

            drop(core);

            (config, table)
        };

        self.radio.reconfigure(&config).await?;

        *self.src_match_written.lock() = table;

        Ok(())
    }

    /// The radio's transmit power in dBm.
    pub fn tx_power(&self) -> i8 {
        *self.tx_power.lock()
    }

    /// Set the transmit power in dBm, and store it once the radio took it. The radio is
    /// given it again whenever it is programmed.
    pub async fn set_tx_power(&self, dbm: i8) -> Result<(), RadioError> {
        let _settings = self.radio_settings.lock().await;
        self.radio.set_tx_power(dbm).await?;
        *self.tx_power.lock() = dbm;
        // Nothing waits for it: a lost setting only changes the links until it is set again
        drop(self.persist(Persisted::TxPower(dbm)));
        Ok(())
    }

    /// Watches for radio resets (announced or synthesized from persistent command
    /// timeouts) and reprograms the radio. Mesh state survives a radio reset; only the
    /// radio configuration needs to be re-applied.
    #[allow(clippy::significant_drop_tightening)]
    async fn radio_recovery_task(&self) {
        let mut reset_rx = self.reset_rx.try_lock().expect("Reset receiver is locked");

        loop {
            let Some(event) = reset_rx.recv().await else {
                panic!("Radio reset notification sender hung up");
            };

            tracing::error!(
                "Radio reset detected ({:?}), reinitializing the radio",
                event.reason
            );

            while let Err(err) = self.apply_radio_configuration().await {
                tracing::error!("Failed to reprogram the radio: {err}, retrying");
                R::sleep(RADIO_RECOVERY_RETRY_INTERVAL).await;
            }

            tracing::info!("Radio reprogrammed, resuming normal operation");
        }
    }

    /// Open the beacon-collection window for an active scan. The scan state serves one
    /// scan at a time, so this returns `None` while another request holds it, or while
    /// the sweep of a request that was dropped still runs.
    pub fn begin_network_scan(&self) -> Option<NetworkScan<'_>> {
        if self.scan_claimed.swap(true, AtomicOrdering::AcqRel) {
            return None;
        }
        let scan = NetworkScan {
            claimed: &self.scan_claimed,
        };

        if self.scan_active.swap(true, AtomicOrdering::AcqRel) {
            return None;
        }
        self.scan_beacons.lock().clear();

        Some(scan)
    }

    /// Active scan: broadcast a beacon request on each channel and dwell to collect
    /// beacons.
    pub async fn run_network_scan(
        &self,
        channels: &[u8],
        duration_per_channel: Duration,
    ) -> Result<(), RadioError> {
        let beacon_request = self.beacon_request_psdu();
        let home_channel = self.core().nib.channel;

        let result: Result<(), RadioError> = async {
            let radio = self.radio.lock().await;
            radio.set_promiscuous(true).await?;

            let mut sweep: Result<(), RadioError> = Ok(());
            for &channel in channels {
                if let Err(e) = radio.set_channel(channel).await {
                    sweep = Err(e);
                    break;
                }
                let tx = radio
                    .transmit(TxFrame {
                        psdu: beacon_request.clone(),
                        channel: None,
                        csma_ca: true,
                        max_frame_retries: 0,
                        max_csma_backoffs: self.tunables.mac_max_csma_backoffs(),
                        security_processed: true,
                        tx_at: None,
                    })
                    .await;
                if let Err(e) = tx {
                    sweep = Err(e);
                    break;
                }
                R::sleep(duration_per_channel).await;
            }

            radio.set_promiscuous(false).await?;
            radio.set_channel(home_channel).await?;
            sweep
        }
        .await;

        // Close the window and wake the drainer so it delivers the last beacons and stops.
        self.scan_active.store(false, AtomicOrdering::Relaxed);
        self.scan_beacon_wake.notify_one();

        result
    }

    /// Wait for and take beacons collected so far by the active scan. Drains any
    /// remaining beacons even after the window closes, then returns empty once both
    /// the window is closed.
    pub async fn next_scan_beacons(&self) -> Vec<NetworkBeacon> {
        loop {
            let batch: Vec<NetworkBeacon> = self.scan_beacons.lock().drain(..).collect();
            if !batch.is_empty() {
                return batch;
            }
            if !self.scan_active.load(AtomicOrdering::Relaxed) {
                return Vec::new();
            }
            self.scan_beacon_wake.notified().await;
        }
    }

    /// One channel of an energy-detect scan: the maximum RSSI seen on `channel`. The
    /// manager loops over channels and streams the results; no radio state is held
    /// between calls.
    pub async fn energy_detect(&self, channel: u8, duration: Duration) -> Result<i8, RadioError> {
        self.radio.energy_detect(channel, duration).await
    }

    /// Retune the radio to a new channel, the coordinator's half of a network-wide
    /// channel migration. Mesh state is untouched; subsequent resets and energy scans
    /// return to the new channel. The channel is stored first.
    pub async fn set_channel(&self, channel: u8) -> Result<(), StackError> {
        let _change = self
            .store_network_change([Persisted::Channel(channel)])
            .await?;
        self.retune(channel).await?;
        Ok(())
    }

    /// The other devices were already told to move, so the stack takes the new channel
    /// even if the radio fails to: the radio is given it again when it is programmed.
    async fn retune(&self, channel: u8) -> Result<(), RadioError> {
        let _settings = self.radio_settings.lock().await;
        self.core().nib.channel = channel;
        self.radio.lock().await.set_channel(channel).await
    }

    /// Update the `nwkUpdateId` advertised in our beacons, bumped alongside a channel
    /// migration so devices comparing network instances pick the current one. The
    /// update id is stored first.
    pub async fn set_nwk_update_id(&self, update_id: u8) -> Result<(), ShutDown> {
        let _change = self
            .store_network_change([Persisted::UpdateId(update_id)])
            .await?;
        self.core().nib.update_id = update_id;
        Ok(())
    }

    /// Spawns a task tied to the stack's lifetime: it is stopped on `shutdown`. Once the
    /// stack is shut down, nothing is spawned.
    pub fn spawn_tracked<F, Fut>(&self, future_func: F) -> Result<(), ShutDown>
    where
        F: FnOnce(Arc<Self>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let id = self.next_task_id.fetch_add(1, AtomicOrdering::Relaxed);
        let cancel = Arc::new(Notify::new());
        let mut cancels = self.cancels.lock();
        if self.closed.load(AtomicOrdering::Relaxed) {
            return Err(ShutDown);
        }
        cancels.insert(id, cancel.clone());
        drop(cancels);

        // Hold a weak handle so a task that outlives `shutdown` (or finishes naturally) can
        // still deregister without keeping the stack alive.
        let weak = self.self_weak.clone();

        let arc_self = self
            .self_weak
            .upgrade()
            .expect("Unable to upgrade self reference");

        self.spawner.spawn(Box::pin(async move {
            // Run the task until it finishes or `shutdown` cancels it. Dropping the task
            // future at an await point is safe: the stack never holds the blocking core
            // lock across an await (enforced by `CoreGuard` being `!Send`).
            {
                let future = future_func(arc_self);
                let future = core::pin::pin!(future);
                let cancelled = core::pin::pin!(cancel.notified());
                let _ = futures::future::select(future, cancelled).await;
            }

            if let Some(stack) = weak.upgrade() {
                stack.cancels.lock().remove(&id);
                stack.tasks_drained.notify_one();
            }
        }));

        Ok(())
    }

    /// Stops all of the stack's tasks and waits for them to terminate, so that a
    /// replaced stack provably stops processing frames and transmitting before its
    /// successor takes over the shared Spinel client.
    pub async fn shutdown(&self) {
        // `spawn_tracked` and `push_tasklet` check this under the locks taken below, so
        // whatever they add before it is set is cancelled or dropped here.
        self.closed.store(true, AtomicOrdering::Relaxed);
        self.drop_queued_tasklets();

        // Cooperatively cancel every tracked task, then wait for each to deregister. This
        // is what stops the tasks on embassy, where the spawner cannot abort them.
        for cancel in self.cancels.lock().values() {
            cancel.notify_one();
        }

        while !self.cancels.lock().is_empty() {
            self.tasks_drained.notified().await;
        }

        // With the tasks that queue state stopped, store what they queued
        self.outbox.close().await;

        // With the NVRAM stored, deliver what it told the client
        self.notifications.close().await;

        // On executors that can abort (tokio), this also reaps the finished JoinSet
        // entries; on embassy it is a no-op.
        self.spawner.shutdown().await;

        let mut core = self.core();
        core.sends.abandon();
        self.run_send_actions(core);
    }

    pub fn next_aps_counter(&self) -> u8 {
        let mut core = self.core();
        core.aib.aps_counter = core.aib.aps_counter.wrapping_add(1);

        core.aib.aps_counter
    }

    /// The next outgoing NWK frame counter, waiting while its reservation is exhausted.
    pub async fn next_nwk_frame_counter(&self) -> u32 {
        let _turn = self.frame_counter_turn.lock().await;

        loop {
            let (counter, reservation) = {
                let mut core = self.core();
                (
                    core.nib.nwk_security.next_outgoing_frame_counter(),
                    core.nib.nwk_security.request_frame_counter_reservation(),
                )
            };

            if let Some(reservation) = reservation {
                self.reserve_frame_counters(Persisted::NwkFrameCounter(reservation), move |core| {
                    core.nib
                        .nwk_security
                        .frame_counter_reservation_stored(reservation);
                });
            }

            match counter {
                Ok(counter) => return counter,
                Err(Exhausted) => self.frame_counter_reserved.notified().await,
            }
        }
    }
}

fn parse_802154_frame(psdu: &[u8]) -> Option<Ieee802154Frame<&[u8]>> {
    match Ieee802154Frame::from_bytes_without_fcs(psdu) {
        Ok(frame) => {
            tracing::trace!("Received 802.15.4 frame: {frame:?}");
            Some(frame)
        }
        Err(e @ ParseError::Unsupported(_)) => {
            tracing::debug!("Ignoring unsupported IEEE 802.15.4 frame: {e:?}");
            None
        }
        Err(e) => {
            tracing::debug!("Error parsing IEEE 802.15.4 frame: {e:?}");
            None
        }
    }
}
