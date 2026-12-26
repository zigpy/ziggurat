//! The binary wire format, shared by both the WebSocket server and MCUs over serial.
//!
//! The transport provides the framing: one frame per WebSocket binary message, or
//! COBS-encoded frames delimited by `0x00` over a raw byte stream (serial, stdio).
//! Within a frame, fields pack LSB-first in declaration order and multi-byte integers
//! are little-endian.
//!
//! Every frame in both directions leads with the same 3-byte [`Header`], packing the
//! command, frame type, and request id into 24 bits (bit 0 leftmost within a byte):
//!
//! ```text
//!        byte 0            byte 1              byte 2
//! +----------------+------+------------+------------------+
//! |    command     | type | request id |    request id    |
//! |       u8       |  u2  | u14 (low)  |    u14 (high)    |
//! +----------------+------+------------+------------------+
//! ```
//!
//! Bytes 1-2 read as one little-endian u16 equal to `request_id << 2 | frame_type`.
//!
//! The [`FrameType`] distinguishes between requests, responses, and notifications.
//!
//! - `Request` (host -> device): asks the device to do something. Every request is
//!   answered by exactly one `Response` echoing its command and request id.
//! - `Event` (device -> host): a streamed item belonging to a still-pending request
//!   (table scan rows, beacons, captured packets), carrying that request's command and
//!   id. All of a request's events precede its response.
//! - `Response` (device -> host): the final reply to a request. The body begins with a
//!   [`Status`] byte and contains either the command response or an error-specific
//!   payload.
//! - `Notification` (device -> host): unsolicited notifications.
//!
//! Request ids are host-chosen: 14 bits wide, with 0 left for notifications.

use alloc::vec::Vec;
use core::time::Duration;

use abstract_bits::{abstract_bits, AbstractBits, BitReader};
use num_enum::TryFromPrimitive;

use ziggurat_ieee_802154::types::{Eui64, Key, Nwk, PanId};

pub const PROTOCOL_VERSION: u8 = 2;

/// Host-chosen request id. 14 bits on the wire: values must stay below `0x4000`.
pub type RequestId = u16;

/// Host -> device opcodes. `Response` and `Event` frames echo the opcode of the
/// request they belong to, so three frame types share this namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromPrimitive)]
#[repr(u8)]
pub enum RequestCommand {
    // Device management.
    Reset = 0x00,
    GetFirmwareInfo = 0x01,
    GetHwAddress = 0x02,
    Shutdown = 0x03,
    Leave = 0x04,
    // Phased bring-up: configure, load state into the stopped stack, start.
    #[deprecated(
        note = "use FactoryReset, the Set* requests and StartNetwork; removed after the deprecation period"
    )]
    Configure = 0x10,
    LoadKeyTable = 0x11,
    #[deprecated(
        note = "use LoadChildren, which carries the keepalive timeouts; removed after the deprecation period"
    )]
    DeprecatedLoadChildren = 0x12,
    LoadAddressCache = 0x13,
    LoadRouteTable = 0x14,
    LoadSourceRoutes = 0x15,
    StartNetwork = 0x16,
    // Introspection: one-shot info and streamed table scans.
    GetNetworkInfo = 0x20,
    ScanKeyTable = 0x21,
    ScanChildren = 0x22,
    ScanAddressCache = 0x23,
    ScanRouteTable = 0x24,
    // The send path and runtime control.
    SendUnicast = 0x30,
    SendBroadcast = 0x31,
    SendGroupcast = 0x32,
    CancelRequest = 0x33,
    PermitJoins = 0x34,
    SetChannel = 0x35,
    SetNwkUpdateId = 0x36,
    SetProvisionalKey = 0x37,
    SetTunable = 0x38,
    SendGpdf = 0x39,
    AddEndpoint = 0x3A,
    SetManufacturerCodes = 0x3B,
    SetConcentrator = 0x3C,
    SetTxPower = 0x3D,
    // Radio scans and packet capture.
    EnergyScan = 0x40,
    NetworkScan = 0x41,
    PacketCapture = 0x42,
    PacketCaptureChannel = 0x43,
    // Network state while stopped: erased, then stored field by field for the next start.
    FactoryReset = 0x44,
    SetRole = 0x45,
    SetDepth = 0x46,
    SetPanId = 0x47,
    SetExtendedPanId = 0x48,
    SetNwkAddress = 0x49,
    SetIeeeAddress = 0x4A,
    SetNetworkKey = 0x4B,
    SetTcLinkKey = 0x4C,
    SetTclkSeed = 0x4D,
    SetNwkFrameCounter = 0x4E,
    SetApsFrameCounter = 0x4F,
    SetNetworkManager = 0x50,
    SetChannelMask = 0x51,
    LoadChildren = 0x52,
    // Joining a network as a router.
    Steer = 0x53,
    SetTrustCenterAddress = 0x54,
}

impl From<RequestCommand> for u8 {
    fn from(command: RequestCommand) -> Self {
        command as Self
    }
}

/// Device -> host opcodes for unsolicited [`FrameType::Notification`] frames. A
/// separate namespace from [`RequestCommand`]; the frame type disambiguates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromPrimitive)]
#[repr(u8)]
pub enum NotificationCommand {
    // Connection lifecycle.
    Hello = 0x00,
    LastReset = 0x01,
    // Traffic: received frames and send verdicts.
    ReceivedAps = 0x10,
    SendConfirm = 0x11,
    ApsAckConfirm = 0x12,
    BroadcastConfirm = 0x13,
    ReceivedGpdf = 0x14,
    // Network membership.
    DeviceJoined = 0x20,
    DeviceLeft = 0x21,
    /// No payload. A remote device made the node leave its network for good, and the
    /// network was erased: the client stops restoring it. The outgoing NWK frame counter
    /// is still needed for the next network.
    NetworkLeft = 0x22,
    // Security and routing state the host must persist or act on.
    FrameCounter = 0x30,
    ApsFrameCounter = 0x31,
    LinkKey = 0x32,
    ApsDecryptFailure = 0x33,
    RouteRecord = 0x34,
    ChannelChanged = 0x35,
    UpdateIdChanged = 0x36,
    NetworkManagerChanged = 0x37,
    ChannelMaskChanged = 0x38,
    ChildChanged = 0x39,
    LinkKeyRemoved = 0x3A,
    RouteRecordRemoved = 0x3B,
    ChildRemoved = 0x3C,
    NwkAddressChanged = 0x3D,
    PanIdChanged = 0x3E,
    NetworkKeyChanged = 0x3F,
    DepthChanged = 0x40,
}

impl From<NotificationCommand> for u8 {
    fn from(command: NotificationCommand) -> Self {
        command as Self
    }
}

/// What a frame is, and which namespace its command byte indexes (see the module
/// docs). Two bits of the [`Header`].
#[abstract_bits(bits = 2)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromPrimitive)]
#[repr(u8)]
pub enum FrameType {
    Request = 0,
    Response = 1,
    Event = 2,
    Notification = 3,
}

/// Response status. `Ok` is followed by the command's response payload; any other
/// value by that status's tail (empty unless documented on the variant). The set is
/// append-only — a new failure condition gets a new code, never a repurposed one —
/// and clients must treat an unknown value as a generic failure.
#[abstract_bits(bits = 8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromPrimitive)]
#[repr(u8)]
pub enum Status {
    Ok = 0x00,
    /// The command is known but its payload did not decode.
    MalformedPayload = 0x01,
    UnknownCommand = 0x02,
    /// The request decoded but is semantically invalid: a non-request frame type,
    /// an empty source route, a bad tunable name or value.
    InvalidRequest = 0x03,
    // Lifecycle (the phased bring-up: unconfigured -> load window -> started).
    NotConfigured = 0x10,
    NotStarted = 0x11,
    AlreadyStarted = 0x12,
    // Send admission (synchronous rejects; delivery failures ride [`SendStatus`]).
    /// Tail: `retry_in_ms: u32` ([`RateLimitedPayload`]).
    RateLimited = 0x20,
    BudgetExhausted = 0x21,
    PayloadTooLong = 0x22,
    SecurityUnavailable = 0x23,
    /// No route to the destination exists, and the request's route control forbade
    /// discovering one.
    NoRoute = 0x24,
    // Execution.
    RadioError = 0x30,
    NetworkStartFailed = 0x31,
    ScanFailed = 0x32,
    /// Steering joined no network, or the joined network's trust center link key
    /// exchange failed and the network was left again.
    JoinFailed = 0x33,
    // Device-side failures.
    /// The device built a reply exceeding [`MAX_FRAME`].
    ResponseTooLarge = 0x40,
}

/// The node's logical device type.
#[abstract_bits(bits = 8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromPrimitive)]
#[repr(u8)]
pub enum NodeRole {
    Coordinator = 0,
    Router = 1,
    EndDevice = 2,
}

/// The trust-center-link-key derivation scheme carried over from a prior stack.
#[abstract_bits(bits = 8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromPrimitive)]
#[repr(u8)]
pub enum TclkFlavorId {
    ZStack = 0,
    Ezsp = 1,
}

/// A restored child's type. `Unknown` (a backup that didn't record it) is restored
/// as a sleepy end device - the safe default for frame-pending.
#[abstract_bits(bits = 2)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromPrimitive)]
#[repr(u8)]
pub enum ChildDeviceType {
    Unknown = 0,
    Router = 1,
    EndDevice = 2,
}

/// Which key an undecryptable APS frame was secured with (the NWK aux header's
/// key-id field). A byte-wide wire mirror of the driver's `NwkSecurityHeaderKeyId`.
#[abstract_bits(bits = 8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromPrimitive)]
#[repr(u8)]
pub enum KeyId {
    Data = 0,
    Network = 1,
    KeyTransport = 2,
    KeyLoad = 3,
}

/// How the stack learned a device left (mirrors the driver's `DeviceLeaveReason`).
/// The `rejoin` / `router` / `router_ieee` fields of the notification are only
/// meaningful for `Announced` / `RouterReported` respectively.
#[abstract_bits(bits = 8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromPrimitive)]
#[repr(u8)]
pub enum LeaveReason {
    Announced = 0,
    RouterReported = 1,
    KeepaliveTimeout = 2,
}

/// The 3-byte header leading every frame in both directions (the module docs show
/// the bit layout). `request_id` is `u14` on the wire, `u16` in Rust.
#[abstract_bits]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub command: u8,
    pub frame_type: FrameType,
    pub request_id: u14,
}

impl Header {
    /// Parse the header off the front of a frame, returning it and the number of
    /// bytes it consumed (the payload starts there).
    pub fn parse(bytes: &[u8]) -> Option<(Self, usize)> {
        let mut reader = BitReader::from(bytes);
        let header = Self::read_abstract_bits(&mut reader).ok()?;
        Some((header, reader.bytes_read()))
    }
}

// -- payload structs -------------------------------------------------------------

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct ResetPayload {
    pub hard: bool,
    pub reserved: u7,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct FirmwareInfoPayload {
    pub protocol_version: u8,
    pub version_len: u16,
    // A human-readable firmware version ("ziggurat/0.1.0"); inherently a string.
    #[abstract_bits(length_from = version_len)]
    pub version: Vec<u8>,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct HwAddressPayload {
    pub ieee: Eui64,
}

/// The persistent network state shared by `configure` and `get_network_info`
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct NetworkState {
    pub channel: u8,
    pub nwk_update_id: u8,
    pub pan_id: PanId,
    pub extended_pan_id: Eui64,
    pub nwk_address: Nwk,
    pub ieee_address: Eui64,
    pub network_key: Key,
    pub network_key_seq: u8,
    pub network_key_tx_counter: u32,
    pub tc_link_key: Key,
    pub has_tclk_seed: bool,
    pub reserved: u7,
    pub tclk_seed: Key,
    pub tclk_flavor: TclkFlavorId,
    pub tx_power: i8,
    pub aps_frame_counter: u32,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct ConfigurePayload {
    pub role: NodeRole,
    /// Deprecated: use `SetConcentrator`. Still honored as the starting concentrator
    /// state, for clients that predate the command.
    pub source_routing: bool,
    /// A router's tree depth; the coordinator's is always 0. Older clients leave these
    /// bits reserved, as 0.
    pub depth: u4,
    pub reserved: u3,
    pub state: NetworkState,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct KeyEntry {
    pub key: Key,
    pub tx_counter: u32,
    pub rx_counter: u32,
    pub seq: u8,
    pub partner_ieee: Eui64,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct LoadKeyTablePayload {
    pub count: u16,
    #[abstract_bits(length_from = count)]
    pub entries: Vec<KeyEntry>,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct ChildFlags {
    pub rx_on_when_idle: bool,
    pub device_type: ChildDeviceType,
    pub reserved: u5,
}

/// A child of `DeprecatedLoadChildren`, without its keepalive timeout.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct DeprecatedChildEntry {
    pub ieee: Eui64,
    pub nwk: Nwk,
    pub flags: ChildFlags,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct DeprecatedLoadChildrenPayload {
    pub count: u16,
    #[abstract_bits(length_from = count)]
    pub entries: Vec<DeprecatedChildEntry>,
}

/// A child, as `LoadChildren` takes it, `ScanChildren` streams it and the
/// `ChildChanged` notification reports a change to it. It starts like a
/// `DeprecatedChildEntry`, so clients that predate the timeout read the rest of a
/// `ScanChildren` event as that.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct ChildEntry {
    pub ieee: Eui64,
    pub nwk: Nwk,
    pub flags: ChildFlags,
    /// The keepalive timeout it negotiated, in seconds; 0 if unknown, and the child
    /// then ages out after a day
    pub timeout: u32,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct LoadChildrenPayload {
    pub count: u16,
    #[abstract_bits(length_from = count)]
    pub entries: Vec<ChildEntry>,
}

/// An end device child the client no longer restores.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct ChildRemovedPayload {
    pub ieee: Eui64,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct AddressEntry {
    pub ieee: Eui64,
    pub nwk: Nwk,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct LoadAddressCachePayload {
    pub count: u16,
    #[abstract_bits(length_from = count)]
    pub entries: Vec<AddressEntry>,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct LoadRouteTablePayload {
    pub count: u16,
    #[abstract_bits(length_from = count)]
    pub entries: Vec<RouteEntry>,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct SourceRouteEntry {
    pub destination: Nwk,
    pub relay_count: u8,
    #[abstract_bits(length_from = relay_count)]
    pub relays: Vec<Nwk>,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct LoadSourceRoutesPayload {
    pub count: u16,
    #[abstract_bits(length_from = count)]
    pub entries: Vec<SourceRouteEntry>,
}

/// The running network: everything a client writes back with the `Set*` requests to
/// restore it, with `key_count` and `started`.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct NetworkInfoPayload {
    pub state: NetworkState,
    pub key_count: u16,
    pub started: bool,
    pub reserved: u7,
    pub device_type: NodeRole,
    /// A router's tree depth; the coordinator's is 0
    pub depth: u8,
    /// `apsTrustCenterAddress`
    pub trust_center_address: Eui64,
    /// `nwkManagerAddr`
    pub network_manager: Nwk,
    /// `apsChannelMaskList`
    pub channel_mask: u32,
    pub concentrator: bool,
    pub reserved: u7,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct ScanCountPayload {
    pub count: u16,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct RouteEntry {
    pub destination: Nwk,
    pub next_hop: Nwk,
    pub path_cost: u8,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct SendUnicastFlags {
    pub has_eui64: bool,
    pub aps_ack: bool,
    pub aps_encryption: bool,
    /// The destination is a sleepy device. It only sees frames by polling its parent,
    /// so the APS ack wait must cover a poll cycle.
    pub sleepy_destination: bool,
    /// Send with `aps_seq` instead of a fresh APS counter, to retry an earlier send.
    pub force_aps_seq: bool,
    pub reserved: u3,
}

/// How the host wants a unicast routed.
#[abstract_bits(bits = 8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromPrimitive)]
#[repr(u8)]
pub enum RouteControl {
    /// Leave routing entirely to the stack. No route data follows.
    StackDecides = 0,
    /// Use `next_hop` only if the stack has no route of its own (stands in for discovery).
    HintNextHop = 1,
    /// Use `next_hop` unconditionally, overriding a known route and suppressing discovery.
    ForceNextHop = 2,
    /// Use `relays` as a source route only if the stack has no route of its own.
    HintSourceRoute = 3,
    /// Use `relays` as a source route unconditionally, overriding a known route.
    ForceSourceRoute = 4,
}

/// The ordered relay path of a host-supplied source route (excluding the destination).
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct SourceRouteRelays {
    pub relay_count: u8,
    #[abstract_bits(length_from = relay_count)]
    pub relays: Vec<Nwk>,
}

/// A unicast APS send. The route control and its optional `next_hop`/`relays` are
/// unicast-only; broadcast and groupcast have their own commands.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct SendUnicastPayload {
    pub flags: SendUnicastFlags,
    pub destination: Nwk,
    pub destination_eui64: Eui64,
    pub profile_id: u16,
    pub cluster_id: u16,
    pub src_ep: u8,
    pub dst_ep: u8,
    /// The APS counter to send with, used only with `force_aps_seq`. Otherwise the stack
    /// assigns one, so host sends cannot collide with stack-originated frames (ZDP, APS
    /// commands).
    pub aps_seq: u8,
    /// The NWK radius (maximum hops); 0 selects the default, twice `nwkcMaxDepth` (30).
    pub radius: u8,
    pub priority: i8,
    pub route: RouteControl,
    #[abstract_bits(
        presence_from = matches!(route, RouteControl::HintNextHop | RouteControl::ForceNextHop)
    )]
    pub next_hop: Option<Nwk>,
    #[abstract_bits(
        presence_from = matches!(route, RouteControl::HintSourceRoute | RouteControl::ForceSourceRoute)
    )]
    pub relays: Option<SourceRouteRelays>,
    pub asdu_len: u16,
    #[abstract_bits(length_from = asdu_len)]
    pub asdu: Vec<u8>,
}

/// The APS counter an accepted unicast was sent with.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct SendUnicastResultPayload {
    pub aps_seq: u8,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct SendBroadcastFlags {
    pub reserved: u8,
}

/// A broadcast APS send to a broadcast sink (`destination`). Never APS-secured or acked,
/// so it carries no flags, EUI64, or route control.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct SendBroadcastPayload {
    pub flags: SendBroadcastFlags,
    pub destination: Nwk,
    pub profile_id: u16,
    pub cluster_id: u16,
    pub src_ep: u8,
    pub dst_ep: u8,
    /// Ignored: the stack owns the APS counter space.
    pub _aps_seq: u8,
    /// The NWK radius (maximum hops); 0 selects the default, twice `nwkcMaxDepth` (30).
    pub radius: u8,
    pub priority: i8,
    pub asdu_len: u16,
    #[abstract_bits(length_from = asdu_len)]
    pub asdu: Vec<u8>,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct SendGroupcastFlags {
    pub reserved: u8,
}

/// A groupcast (APS multicast) send. The group lives in the APS header and the NWK frame
/// is broadcast to rx-on-when-idle devices, so there is no destination endpoint.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct SendGroupcastPayload {
    pub flags: SendGroupcastFlags,
    pub group_id: u16,
    pub profile_id: u16,
    pub cluster_id: u16,
    pub src_ep: u8,
    /// Ignored: the stack owns the APS counter space.
    pub _aps_seq: u8,
    /// The NWK radius (maximum hops); 0 selects the default, twice `nwkcMaxDepth` (30).
    pub radius: u8,
    pub priority: i8,
    pub asdu_len: u16,
    #[abstract_bits(length_from = asdu_len)]
    pub asdu: Vec<u8>,
}

/// Who a GPDF is for. A Maintenance frame carries no GPD ID, so it reaches whichever
/// GPD listens.
#[abstract_bits(bits = 2)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromPrimitive)]
#[repr(u8)]
pub enum GpdfTargetKind {
    SrcId = 0,
    Ieee = 1,
    Maintenance = 2,
}

/// A GPDF held until its GPD listens, then sent unprotected 20-25 ms after the GPDF
/// that said so. It replaces the GPDF still held for the same GPD. Its verdict is a
/// `SendConfirm`.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct SendGpdfPayload {
    pub target: GpdfTargetKind,
    pub reserved: u6,
    #[abstract_bits(presence_from = matches!(target, GpdfTargetKind::SrcId))]
    pub src_id: Option<u32>,
    #[abstract_bits(presence_from = matches!(target, GpdfTargetKind::Ieee))]
    pub gpd_ieee: Option<Eui64>,
    #[abstract_bits(presence_from = matches!(target, GpdfTargetKind::Ieee))]
    pub endpoint: Option<u8>,
    /// Channel Configuration is sent on the GPD's next channel, not the operational one
    pub channel: u8,
    /// How long the GPDF waits for its GPD to listen
    pub lifetime_ms: u32,
    pub command_id: u8,
    pub payload_len: u8,
    #[abstract_bits(length_from = payload_len)]
    pub payload: Vec<u8>,
}

/// Cancels an in-flight send by the `request_id` it was issued under. If the send has no
/// final status yet and is not in the radio at that moment, it fails with `Cancelled`
/// and its frame is never transmitted again. The reply reports whether that happened.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct CancelRequestPayload {
    pub request_id: RequestId,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct CancelResultPayload {
    pub cancelled: bool,
    pub reserved: u7,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct PermitJoinsPayload {
    pub duration: u16,
    pub accept_direct_joins: bool,
    pub reserved: u7,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct ChannelPayload {
    pub channel: u8,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct NwkUpdateIdPayload {
    pub nwk_update_id: u8,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct ProvisionalKeyPayload {
    pub ieee: Eui64,
    pub key: Key,
}

/// Sets one driver tunable by its Rust field name (see the `tunables!` block in
/// `ziggurat-zigbee`). The value is type-punned into a `u64`: integers as-is,
/// bools as 0/1, durations in microseconds, enums as their discriminant; the
/// stack rejects out-of-range values and unknown names.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct SetTunablePayload {
    pub name_len: u8,
    #[abstract_bits(length_from = name_len)]
    pub name: Vec<u8>,
    pub value: u64,
}

/// Registers a local endpoint, which the stack describes in its answers to ZDP
/// discovery requests. It replaces an earlier registration of the same endpoint. Valid
/// endpoints are 1 to 254.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct AddEndpointPayload {
    pub endpoint: u8,
    pub profile_id: u16,
    pub device_id: u16,
    pub device_version: u4,
    pub reserved: u4,
    pub input_count: u8,
    #[abstract_bits(length_from = input_count)]
    pub input_clusters: Vec<u16>,
    pub output_count: u8,
    #[abstract_bits(length_from = output_count)]
    pub output_clusters: Vec<u16>,
}

/// The manufacturer code reported in our node descriptor to devices whose EUI64 starts
/// with `prefix` (most significant byte first, at most 8 bytes). An empty prefix
/// matches every device.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct ManufacturerCodeEntry {
    pub prefix_len: u8,
    #[abstract_bits(length_from = prefix_len)]
    pub prefix: Vec<u8>,
    pub code: u16,
}

/// Replaces the whole manufacturer code table. For each device, the entry with the
/// longest matching prefix wins.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct SetManufacturerCodesPayload {
    pub count: u8,
    #[abstract_bits(length_from = count)]
    pub entries: Vec<ManufacturerCodeEntry>,
}

/// Become a concentrator, advertising many-to-one routes to the node and
/// source-routing through the route records they bring back, or stop being one. A
/// running network takes it at once; otherwise it is stored for the next start.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct ConcentratorPayload {
    pub enabled: bool,
    pub reserved: u7,
}

/// The node's role in the network.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct RolePayload {
    pub role: NodeRole,
}

/// A router's tree depth, at most 15. The coordinator's is always 0. In a request it
/// is stored for the next start; in a notification it is sent before the stack changes
/// it.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct DepthPayload {
    pub depth: u8,
}

/// In a request it is stored for the next start; in a notification it is sent before
/// the stack changes it.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct PanIdPayload {
    pub pan_id: PanId,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct ExtendedPanIdPayload {
    pub extended_pan_id: Eui64,
}

/// The node's own NWK address. In a request it is stored for the next start; in a
/// notification it is sent before the stack changes it.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct NwkAddressPayload {
    pub nwk_address: Nwk,
}

/// The node's own IEEE address, which may differ from the radio's.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct IeeeAddressPayload {
    pub ieee_address: Eui64,
}

/// In a request it is stored for the next start; in a notification it is sent before
/// the stack changes it.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct NetworkKeyPayload {
    pub key: Key,
    pub seq: u8,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct TcLinkKeyPayload {
    pub key: Key,
}

/// The TCLK seed of the stack the network was taken over from. Optional: without it,
/// unique link keys are generated randomly.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct TclkSeedPayload {
    pub seed: Key,
    pub flavor: TclkFlavorId,
}

/// `apsTrustCenterAddress`: the trust center's IEEE address. A coordinator's is its
/// own.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct TrustCenterAddressPayload {
    pub ieee_address: Eui64,
}

/// Off-network steering (BDB 9.8): scan, join a network as a router, and start it.
/// Write the outgoing NWK frame counter first: the joined network cannot start without
/// one.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct SteerPayload {
    pub ieee_address: Eui64,
    /// The trust center link key to join with: the well-known key, or one derived from
    /// an install code
    pub tc_link_key: Key,
    /// Join only the network with `extended_pan_id`
    pub has_extended_pan_id: bool,
    pub reserved: u7,
    pub extended_pan_id: Eui64,
    /// `bdbcfPrimaryChannelList`, one bit per channel
    pub primary_channels: u32,
    /// `bdbcfSecondaryChannelList`, scanned when no network on the primary channels
    /// could be joined
    pub secondary_channels: u32,
    /// `bdbcfScanDuration`, from 3 to 14: each channel is scanned for
    /// 15.36 ms * (2^n + 1)
    pub scan_duration: u8,
}

/// Set the radio's transmit power in dBm. A running network takes it at once; otherwise
/// it is stored for the next start.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct TxPowerPayload {
    pub dbm: i8,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct ScanRequestPayload {
    pub count: u16,
    #[abstract_bits(length_from = count)]
    pub channels: Vec<u8>,
    pub duration_per_channel_ms: u16,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct EnergyResultPayload {
    pub channel: u8,
    pub rssi: i8,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct BeaconPayload {
    pub channel: u8,
    pub source: Nwk, // 0xFFFF when the beacon had no short source
    pub pan_id: PanId,
    pub extended_pan_id: Eui64,
    pub permit_joining: bool,
    pub router_capacity: bool,
    pub end_device_capacity: bool,
    pub reserved: u5,
    pub stack_profile: u8,
    pub protocol_version: u8,
    pub device_depth: u8,
    pub update_id: u8,
    pub lqi: u8,
    pub rssi: i8,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct CapturedPacketPayload {
    pub channel: u8,
    pub rssi: i8,
    pub lqi: u8,
    pub psdu_len: u16,
    #[abstract_bits(length_from = psdu_len)]
    pub psdu: Vec<u8>,
}

/// The body of a `Status::RateLimited` response: the delay (milliseconds) after which
/// the host may retry the rejected send. Leads with `status` like every failed reply,
/// so the client dispatches on that byte and parses this body when it reads
/// `RateLimited`.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct RateLimitedPayload {
    pub status: Status,
    pub retry_in_ms: u32,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct HelloPayload {
    pub protocol_version: u8,
    pub configured: bool,
    pub reserved: u7,
}

/// Why the MCU last rebooted, when the reboot was abnormal (a fault dump or the
/// stored Rust panic message). Sent once, right after `hello`.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct LastResetPayload {
    pub message_len: u16,
    #[abstract_bits(length_from = message_len)]
    pub message: Vec<u8>,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct ReceivedApsPayload {
    pub source: Nwk,
    pub destination: Nwk,
    pub has_group: bool,
    pub aps_encrypted: bool,
    pub reserved: u6,
    pub group: u16,
    pub profile_id: u16,
    pub cluster_id: u16,
    pub src_ep: u8,
    pub dst_ep: u8,
    pub lqi: u8,
    pub rssi: i8,
    pub data_len: u16,
    #[abstract_bits(length_from = data_len)]
    pub data: Vec<u8>,
}

/// A Green Power frame received directly from a GPD, unprocessed: `data` is the stub NWK
/// header onward, including the MIC.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct ReceivedGpdfPayload {
    pub mac_sequence_number: u8,
    pub has_source_ieee: bool,
    pub reserved: u7,
    pub source_ieee: Eui64, // only for ApplicationID 0b010
    pub lqi: u8,
    pub rssi: i8,
    pub data_len: u16,
    #[abstract_bits(length_from = data_len)]
    pub data: Vec<u8>,
}

/// A send's terminal verdict, carried in its `SendConfirm` / `ApsAckConfirm` /
/// `BroadcastConfirm` notification. Mirrors the driver's `DeliveryError`; admission
/// failures ride the synchronous `Error` frame's [`Status`] instead.
#[abstract_bits(bits = 8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromPrimitive)]
#[repr(u8)]
pub enum SendStatus {
    Success = 0,
    RouteDiscoveryTimeout = 1,
    RouteDiscoveryNoEntry = 2,
    /// No longer sent. Kept so a confirmation from older firmware still decodes.
    RouteInactiveAfterDiscovery = 3,
    NwkNoAck = 4,
    CcaFailure = 5,
    TransmitFailed = 6,
    ApsAckTimeout = 7,
    /// No longer sent. Kept so a confirmation from older firmware still decodes.
    BroadcastQuorumNotReached = 8,
    IndirectExpired = 9,
    FrameBudgetExhausted = 10,
    Cancelled = 11,
    RadioError = 12,
    HandoffTimeout = 13,
    FrameTooLong = 14,
    GpdfExpired = 15,
    GpdfReplaced = 16,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct SendConfirmPayload {
    pub status: SendStatus,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct ApsAckConfirmPayload {
    pub status: SendStatus,
}

/// The verdict of a broadcast or groupcast send, sent once its retransmissions end.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct BroadcastConfirmPayload {
    pub status: SendStatus,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct DeviceJoinedPayload {
    pub nwk: Nwk,
    pub ieee: Eui64,
    pub parent: Nwk,
    pub flags: ChildFlags,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct DeviceLeftPayload {
    pub nwk: Nwk,
    pub has_ieee: bool,
    pub rejoin: bool,
    pub has_router_ieee: bool,
    pub reserved: u5,
    pub ieee: Eui64,
    pub reason: LeaveReason,
    pub router: Nwk, // 0xFFFF when not router_reported
    pub router_ieee: Eui64,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct FrameCounterPayload {
    pub frame_counter: u32,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct LinkKeyPayload {
    pub ieee: Eui64,
    pub key: Key,
}

/// A device whose link key the client no longer restores.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct LinkKeyRemovedPayload {
    pub ieee: Eui64,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct RouteRecordPayload {
    pub destination: Nwk,
    pub relay_count: u8,
    #[abstract_bits(length_from = relay_count)]
    pub relays: Vec<Nwk>,
}

/// A destination whose source route the client no longer restores.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct RouteRecordRemovedPayload {
    pub destination: Nwk,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct ApsFrameCounterPayload {
    pub frame_counter: u32,
}

/// The channel, sent before the stack changes it
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct ChannelChangedPayload {
    pub channel: u8,
}

/// The update ID, sent before the stack changes it
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct UpdateIdChangedPayload {
    pub nwk_update_id: u8,
}

/// `nwkManagerAddr`: the device that manages the network's channel. In a request it
/// is stored for the next start; in a notification it is sent before the stack
/// changes it.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct NetworkManagerPayload {
    pub nwk_address: Nwk,
}

/// `apsChannelMaskList`: the channels the network may use. In a request it is stored
/// for the next start; in a notification it is sent before the stack changes it.
#[abstract_bits]
#[derive(Debug, Clone)]
pub struct ChannelMaskPayload {
    pub channel_mask: u32,
}

#[abstract_bits]
#[derive(Debug, Clone)]
pub struct ApsDecryptFailPayload {
    pub source: Nwk,
    pub source_ieee: Eui64,
    pub frame_counter: u32,
    pub key_id: KeyId,
}

// -- typed frames ------------------------------------------------------------------

/// A parsed host -> device request.
pub enum Request {
    Reset(ResetPayload),
    GetFirmwareInfo,
    GetHwAddress,
    Shutdown,
    Leave,
    #[deprecated(
        note = "use FactoryReset, the Set* requests and StartNetwork; removed after the deprecation period"
    )]
    Configure(ConfigurePayload),
    LoadKeyTable(LoadKeyTablePayload),
    #[deprecated(
        note = "use LoadChildren, which carries the keepalive timeouts; removed after the deprecation period"
    )]
    DeprecatedLoadChildren(DeprecatedLoadChildrenPayload),
    LoadChildren(LoadChildrenPayload),
    LoadAddressCache(LoadAddressCachePayload),
    LoadRouteTable(LoadRouteTablePayload),
    LoadSourceRoutes(LoadSourceRoutesPayload),
    StartNetwork,
    GetNetworkInfo,
    ScanKeyTable,
    ScanChildren,
    ScanAddressCache,
    ScanRouteTable,
    SendUnicast(SendUnicastPayload),
    SendBroadcast(SendBroadcastPayload),
    SendGroupcast(SendGroupcastPayload),
    PermitJoins(PermitJoinsPayload),
    SetChannel(ChannelPayload),
    SetNwkUpdateId(NwkUpdateIdPayload),
    SetProvisionalKey(ProvisionalKeyPayload),
    EnergyScan(ScanRequestPayload),
    NetworkScan(ScanRequestPayload),
    PacketCapture(ChannelPayload),
    PacketCaptureChannel(ChannelPayload),
    SetTunable(SetTunablePayload),
    CancelRequest(CancelRequestPayload),
    SendGpdf(SendGpdfPayload),
    AddEndpoint(AddEndpointPayload),
    SetManufacturerCodes(SetManufacturerCodesPayload),
    SetConcentrator(ConcentratorPayload),
    SetTxPower(TxPowerPayload),
    FactoryReset,
    SetRole(RolePayload),
    SetDepth(DepthPayload),
    SetPanId(PanIdPayload),
    SetExtendedPanId(ExtendedPanIdPayload),
    SetNwkAddress(NwkAddressPayload),
    SetIeeeAddress(IeeeAddressPayload),
    SetNetworkKey(NetworkKeyPayload),
    SetTcLinkKey(TcLinkKeyPayload),
    SetTclkSeed(TclkSeedPayload),
    SetNwkFrameCounter(FrameCounterPayload),
    SetApsFrameCounter(ApsFrameCounterPayload),
    SetNetworkManager(NetworkManagerPayload),
    SetChannelMask(ChannelMaskPayload),
    SetTrustCenterAddress(TrustCenterAddressPayload),
    Steer(SteerPayload),
}

impl Request {
    pub fn parse(command: RequestCommand, payload: &[u8]) -> Result<Self, Error> {
        Ok(match command {
            RequestCommand::Reset => Self::Reset(require(payload)?),
            RequestCommand::GetFirmwareInfo => Self::GetFirmwareInfo,
            RequestCommand::GetHwAddress => Self::GetHwAddress,
            RequestCommand::Shutdown => Self::Shutdown,
            RequestCommand::Leave => Self::Leave,
            #[allow(deprecated)]
            RequestCommand::Configure => Self::Configure(require(payload)?),
            RequestCommand::LoadKeyTable => Self::LoadKeyTable(require(payload)?),
            #[allow(deprecated)]
            RequestCommand::DeprecatedLoadChildren => {
                Self::DeprecatedLoadChildren(require(payload)?)
            }
            RequestCommand::LoadChildren => Self::LoadChildren(require(payload)?),
            RequestCommand::LoadAddressCache => Self::LoadAddressCache(require(payload)?),
            RequestCommand::LoadRouteTable => Self::LoadRouteTable(require(payload)?),
            RequestCommand::LoadSourceRoutes => Self::LoadSourceRoutes(require(payload)?),
            RequestCommand::StartNetwork => Self::StartNetwork,
            RequestCommand::GetNetworkInfo => Self::GetNetworkInfo,
            RequestCommand::ScanKeyTable => Self::ScanKeyTable,
            RequestCommand::ScanChildren => Self::ScanChildren,
            RequestCommand::ScanAddressCache => Self::ScanAddressCache,
            RequestCommand::ScanRouteTable => Self::ScanRouteTable,
            RequestCommand::SendUnicast => Self::SendUnicast(require(payload)?),
            RequestCommand::SendBroadcast => Self::SendBroadcast(require(payload)?),
            RequestCommand::SendGroupcast => Self::SendGroupcast(require(payload)?),
            RequestCommand::PermitJoins => Self::PermitJoins(require(payload)?),
            RequestCommand::SetChannel => Self::SetChannel(require(payload)?),
            RequestCommand::SetNwkUpdateId => Self::SetNwkUpdateId(require(payload)?),
            RequestCommand::SetProvisionalKey => Self::SetProvisionalKey(require(payload)?),
            RequestCommand::EnergyScan => Self::EnergyScan(require(payload)?),
            RequestCommand::NetworkScan => Self::NetworkScan(require(payload)?),
            RequestCommand::PacketCapture => Self::PacketCapture(require(payload)?),
            RequestCommand::PacketCaptureChannel => Self::PacketCaptureChannel(require(payload)?),
            RequestCommand::SetTunable => Self::SetTunable(require(payload)?),
            RequestCommand::CancelRequest => Self::CancelRequest(require(payload)?),
            RequestCommand::SendGpdf => Self::SendGpdf(require(payload)?),
            RequestCommand::AddEndpoint => Self::AddEndpoint(require(payload)?),
            RequestCommand::SetManufacturerCodes => Self::SetManufacturerCodes(require(payload)?),
            RequestCommand::SetConcentrator => Self::SetConcentrator(require(payload)?),
            RequestCommand::SetTxPower => Self::SetTxPower(require(payload)?),
            RequestCommand::FactoryReset => Self::FactoryReset,
            RequestCommand::SetRole => Self::SetRole(require(payload)?),
            RequestCommand::SetDepth => Self::SetDepth(require(payload)?),
            RequestCommand::SetPanId => Self::SetPanId(require(payload)?),
            RequestCommand::SetExtendedPanId => Self::SetExtendedPanId(require(payload)?),
            RequestCommand::SetNwkAddress => Self::SetNwkAddress(require(payload)?),
            RequestCommand::SetIeeeAddress => Self::SetIeeeAddress(require(payload)?),
            RequestCommand::SetNetworkKey => Self::SetNetworkKey(require(payload)?),
            RequestCommand::SetTcLinkKey => Self::SetTcLinkKey(require(payload)?),
            RequestCommand::SetTclkSeed => Self::SetTclkSeed(require(payload)?),
            RequestCommand::SetNwkFrameCounter => Self::SetNwkFrameCounter(require(payload)?),
            RequestCommand::SetApsFrameCounter => Self::SetApsFrameCounter(require(payload)?),
            RequestCommand::SetNetworkManager => Self::SetNetworkManager(require(payload)?),
            RequestCommand::SetChannelMask => Self::SetChannelMask(require(payload)?),
            RequestCommand::SetTrustCenterAddress => Self::SetTrustCenterAddress(require(payload)?),
            RequestCommand::Steer => Self::Steer(require(payload)?),
        })
    }
}

/// The typed body of a successful response.
pub enum Response {
    Empty,
    FirmwareInfo(FirmwareInfoPayload),
    HwAddress(HwAddressPayload),
    NetworkInfo(NetworkInfoPayload),
    ScanCount(ScanCountPayload),
    CancelResult(CancelResultPayload),
    SendUnicastResult(SendUnicastResultPayload),
}

impl Response {
    pub fn frame(&self, command: u8, request_id: RequestId) -> Vec<u8> {
        let mut bytes = envelope(FrameType::Response, command, request_id);
        append(&mut bytes, &Status::Ok);
        let fits = match self {
            Self::Empty => true,
            Self::FirmwareInfo(payload) => append(&mut bytes, payload),
            Self::HwAddress(payload) => append(&mut bytes, payload),
            Self::NetworkInfo(payload) => append(&mut bytes, payload),
            Self::ScanCount(payload) => append(&mut bytes, payload),
            Self::CancelResult(payload) => append(&mut bytes, payload),
            Self::SendUnicastResult(payload) => append(&mut bytes, payload),
        };
        if !fits {
            return Error::Status(Status::ResponseTooLarge).frame(command, request_id);
        }
        bytes
    }
}

/// A failed reply. The client always branches on the `Status` byte that leads the
/// body; each variant serializes that status's tail (nothing, for most of them).
#[derive(Debug)]
pub enum Error {
    Status(Status),
    /// `Status::RateLimited` with a machine-readable retry delay, so the host can pace
    /// itself instead of busy-retrying a rejected broadcast.
    RateLimited {
        retry_in: Duration,
    },
}

impl From<Status> for Error {
    fn from(status: Status) -> Self {
        Self::Status(status)
    }
}

impl Error {
    pub const fn rate_limited(retry_in: Duration) -> Self {
        Self::RateLimited { retry_in }
    }

    pub fn frame(&self, command: u8, request_id: RequestId) -> Vec<u8> {
        let mut bytes = envelope(FrameType::Response, command, request_id);
        match self {
            Self::Status(status) => {
                append(&mut bytes, status);
            }
            Self::RateLimited { retry_in } => {
                append(
                    &mut bytes,
                    &RateLimitedPayload {
                        status: Status::RateLimited,
                        retry_in_ms: retry_in.as_millis() as u32,
                    },
                );
            }
        }
        bytes
    }
}

/// A streamed item, sent before its request's terminal response, carrying the
/// request's id.
pub enum Event {
    KeyEntry(KeyEntry),
    Child(ChildEntry),
    Address(AddressEntry),
    Route(RouteEntry),
    EnergyResult(EnergyResultPayload),
    Beacon(BeaconPayload),
    CapturedPacket(CapturedPacketPayload),
}

impl Event {
    pub fn frame(&self, request_id: RequestId) -> Option<Vec<u8>> {
        let command = match self {
            Self::KeyEntry(_) => RequestCommand::ScanKeyTable,
            Self::Child(_) => RequestCommand::ScanChildren,
            Self::Address(_) => RequestCommand::ScanAddressCache,
            Self::Route(_) => RequestCommand::ScanRouteTable,
            Self::EnergyResult(_) => RequestCommand::EnergyScan,
            Self::Beacon(_) => RequestCommand::NetworkScan,
            Self::CapturedPacket(_) => RequestCommand::PacketCapture,
        };
        let mut bytes = envelope(FrameType::Event, command.into(), request_id);
        let fits = match self {
            Self::KeyEntry(payload) => append(&mut bytes, payload),
            Self::Child(payload) => append(&mut bytes, payload),
            Self::Address(payload) => append(&mut bytes, payload),
            Self::Route(payload) => append(&mut bytes, payload),
            Self::EnergyResult(payload) => append(&mut bytes, payload),
            Self::Beacon(payload) => append(&mut bytes, payload),
            Self::CapturedPacket(payload) => append(&mut bytes, payload),
        };
        fits.then_some(bytes)
    }
}

/// An unsolicited device -> host frame. Confirms carry their originating send's
/// request id; everything else uses 0.
pub enum Notification {
    Hello(HelloPayload),
    LastReset(LastResetPayload),
    ReceivedAps(ReceivedApsPayload),
    SendConfirm(RequestId, SendConfirmPayload),
    ApsAckConfirm(RequestId, ApsAckConfirmPayload),
    BroadcastConfirm(RequestId, BroadcastConfirmPayload),
    ReceivedGpdf(ReceivedGpdfPayload),
    DeviceJoined(DeviceJoinedPayload),
    DeviceLeft(DeviceLeftPayload),
    NetworkLeft,
    FrameCounter(FrameCounterPayload),
    LinkKey(LinkKeyPayload),
    ApsDecryptFailure(ApsDecryptFailPayload),
    RouteRecord(RouteRecordPayload),
    ApsFrameCounter(ApsFrameCounterPayload),
    ChannelChanged(ChannelChangedPayload),
    UpdateIdChanged(UpdateIdChangedPayload),
    NetworkManagerChanged(NetworkManagerPayload),
    ChannelMaskChanged(ChannelMaskPayload),
    ChildChanged(ChildEntry),
    LinkKeyRemoved(LinkKeyRemovedPayload),
    RouteRecordRemoved(RouteRecordRemovedPayload),
    ChildRemoved(ChildRemovedPayload),
    NwkAddressChanged(NwkAddressPayload),
    PanIdChanged(PanIdPayload),
    NetworkKeyChanged(NetworkKeyPayload),
    DepthChanged(DepthPayload),
}

impl Notification {
    pub fn frame(&self) -> Option<Vec<u8>> {
        let (command, request_id) = match self {
            Self::Hello(_) => (NotificationCommand::Hello, 0),
            Self::LastReset(_) => (NotificationCommand::LastReset, 0),
            Self::ReceivedAps(_) => (NotificationCommand::ReceivedAps, 0),
            Self::SendConfirm(request_id, _) => (NotificationCommand::SendConfirm, *request_id),
            Self::ApsAckConfirm(request_id, _) => (NotificationCommand::ApsAckConfirm, *request_id),
            Self::BroadcastConfirm(request_id, _) => {
                (NotificationCommand::BroadcastConfirm, *request_id)
            }
            Self::ReceivedGpdf(_) => (NotificationCommand::ReceivedGpdf, 0),
            Self::DeviceJoined(_) => (NotificationCommand::DeviceJoined, 0),
            Self::DeviceLeft(_) => (NotificationCommand::DeviceLeft, 0),
            Self::NetworkLeft => (NotificationCommand::NetworkLeft, 0),
            Self::FrameCounter(_) => (NotificationCommand::FrameCounter, 0),
            Self::LinkKey(_) => (NotificationCommand::LinkKey, 0),
            Self::ApsDecryptFailure(_) => (NotificationCommand::ApsDecryptFailure, 0),
            Self::RouteRecord(_) => (NotificationCommand::RouteRecord, 0),
            Self::ApsFrameCounter(_) => (NotificationCommand::ApsFrameCounter, 0),
            Self::ChannelChanged(_) => (NotificationCommand::ChannelChanged, 0),
            Self::UpdateIdChanged(_) => (NotificationCommand::UpdateIdChanged, 0),
            Self::NetworkManagerChanged(_) => (NotificationCommand::NetworkManagerChanged, 0),
            Self::ChannelMaskChanged(_) => (NotificationCommand::ChannelMaskChanged, 0),
            Self::ChildChanged(_) => (NotificationCommand::ChildChanged, 0),
            Self::LinkKeyRemoved(_) => (NotificationCommand::LinkKeyRemoved, 0),
            Self::RouteRecordRemoved(_) => (NotificationCommand::RouteRecordRemoved, 0),
            Self::ChildRemoved(_) => (NotificationCommand::ChildRemoved, 0),
            Self::NwkAddressChanged(_) => (NotificationCommand::NwkAddressChanged, 0),
            Self::PanIdChanged(_) => (NotificationCommand::PanIdChanged, 0),
            Self::NetworkKeyChanged(_) => (NotificationCommand::NetworkKeyChanged, 0),
            Self::DepthChanged(_) => (NotificationCommand::DepthChanged, 0),
        };
        let mut bytes = envelope(FrameType::Notification, command.into(), request_id);
        let fits = match self {
            Self::Hello(payload) => append(&mut bytes, payload),
            Self::LastReset(payload) => append(&mut bytes, payload),
            Self::ReceivedAps(payload) => append(&mut bytes, payload),
            Self::SendConfirm(_, payload) => append(&mut bytes, payload),
            Self::ApsAckConfirm(_, payload) => append(&mut bytes, payload),
            Self::BroadcastConfirm(_, payload) => append(&mut bytes, payload),
            Self::ReceivedGpdf(payload) => append(&mut bytes, payload),
            Self::DeviceJoined(payload) => append(&mut bytes, payload),
            Self::DeviceLeft(payload) => append(&mut bytes, payload),
            Self::NetworkLeft => true,
            Self::FrameCounter(payload) => append(&mut bytes, payload),
            Self::LinkKey(payload) => append(&mut bytes, payload),
            Self::ApsDecryptFailure(payload) => append(&mut bytes, payload),
            Self::RouteRecord(payload) => append(&mut bytes, payload),
            Self::ApsFrameCounter(payload) => append(&mut bytes, payload),
            Self::ChannelChanged(payload) => append(&mut bytes, payload),
            Self::UpdateIdChanged(payload) => append(&mut bytes, payload),
            Self::NetworkManagerChanged(payload) => append(&mut bytes, payload),
            Self::ChannelMaskChanged(payload) => append(&mut bytes, payload),
            Self::ChildChanged(payload) => append(&mut bytes, payload),
            Self::LinkKeyRemoved(payload) => append(&mut bytes, payload),
            Self::RouteRecordRemoved(payload) => append(&mut bytes, payload),
            Self::ChildRemoved(payload) => append(&mut bytes, payload),
            Self::NwkAddressChanged(payload) => append(&mut bytes, payload),
            Self::PanIdChanged(payload) => append(&mut bytes, payload),
            Self::NetworkKeyChanged(payload) => append(&mut bytes, payload),
            Self::DepthChanged(payload) => append(&mut bytes, payload),
        };
        fits.then_some(bytes)
    }
}

// -- frame assembly ----------------------------------------------------------------

/// Bounds one encoded frame: the envelope plus the largest payload (a captured
/// packet or an error string).
pub const MAX_FRAME: usize = 512;

/// Append `value`'s serialization; false (nothing appended) if it exceeds
/// [`MAX_FRAME`].
pub fn append<T: AbstractBits>(bytes: &mut Vec<u8>, value: &T) -> bool {
    let mut buffer = [0u8; MAX_FRAME];
    let mut writer = abstract_bits::BitWriter::from(&mut buffer[..]);
    if value.write_abstract_bits(&mut writer).is_err() {
        return false;
    }
    let written = writer.bytes_written();
    bytes.extend_from_slice(&buffer[..written]);
    true
}

pub fn envelope(frame_type: FrameType, command: u8, request_id: RequestId) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(32);
    append(
        &mut bytes,
        &Header {
            command,
            frame_type,
            request_id,
        },
    );
    bytes
}

/// Parse one payload, ignoring trailing bytes (append-only forward compatibility).
pub fn parse<T: AbstractBits>(payload: &[u8]) -> Option<T> {
    let mut reader = BitReader::from(payload);
    T::read_abstract_bits(&mut reader).ok()
}

pub fn require<T: AbstractBits>(payload: &[u8]) -> Result<T, Error> {
    parse(payload).ok_or(Error::Status(Status::MalformedPayload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_left_is_a_bare_header() {
        let frame = Notification::NetworkLeft.frame().unwrap();
        assert_eq!(frame, [0x22, FrameType::Notification as u8, 0x00]);
    }
}
