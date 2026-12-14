use core::fmt;
use core::marker::PhantomData;
use core::ops::RangeBounds;
use core::sync::atomic::Ordering::Relaxed;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicUsize};
use core::time::Duration;

use num_enum::TryFromPrimitive;

use ziggurat_ieee_802154::types::Key;

use crate::nwk::commands::EndDeviceTimeout;

/// `nwkcProtocolVersion`: the NWK protocol version carried in every frame.
pub const PROTOCOL_VERSION: u8 = 2;

/// The protocol version in the stub NWK header of a Green Power frame (GP A.1.4.1.2).
pub const GP_PROTOCOL_VERSION: u8 = 3;

/// The stack profile advertised in beacons: 2 is Zigbee PRO.
pub const STACK_PROFILE: u8 = 2;

/// The maximum network depth in stack profile 2 (Zigbee PRO); the default frame
/// radius is twice this.
pub const MAX_DEPTH: u8 = 15;

/// `apsSecurityTimeOutPeriod` (spec Table 4-35): how long a joiner waits for each key
/// exchange step, such as the network key or a reply from the trust center.
pub const APS_SECURITY_TIMEOUT: Duration = Duration::from_secs(10);

/// `bdbcMinCommissioningTime` (BDB 5.1.2): the shortest time a node opens the network
/// for, in seconds.
pub const MIN_COMMISSIONING_TIME: u8 = 180;

/// The well-known global link key most joins encrypt the network key with.
pub const WELL_KNOWN_LINK_KEY: Key = Key::from_string(b"ZigBeeAlliance09");

/// A tunable set that failed: the driver maps these onto a protocol error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunableError {
    UnknownName,
    InvalidValue,
}

impl fmt::Display for TunableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownName => "unknown tunable",
            Self::InvalidValue => "value out of range",
        })
    }
}

/// A `Duration` stored as atomic microseconds, so tunables need no lock.
///
/// The `u32` backing (the widest atomic on every target, including the 32-bit MCUs)
/// caps it at ~71.6 minutes; every protocol timer is seconds-scale.
pub struct AtomicDuration(AtomicU32);

impl AtomicDuration {
    pub const fn new(duration: Duration) -> Self {
        Self(AtomicU32::new(duration.as_micros() as u32))
    }

    pub fn load(&self) -> Duration {
        Duration::from_micros(self.0.load(Relaxed).into())
    }

    pub fn store(&self, duration: Duration) {
        self.0.store(duration.as_micros() as u32, Relaxed);
    }
}

impl fmt::Debug for AtomicDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.load(), f)
    }
}

/// An enum stored as its `u8` discriminant in an atomic.
pub struct AtomicEnum<T>(AtomicU8, PhantomData<T>);

impl<T: Copy + Into<u8> + TryFromPrimitive<Primitive = u8>> AtomicEnum<T> {
    pub fn new(value: T) -> Self {
        Self(AtomicU8::new(value.into()), PhantomData)
    }

    pub fn load(&self) -> T {
        // Only `store` writes here, so the discriminant is always valid.
        T::try_from_primitive(self.0.load(Relaxed)).unwrap_or_else(|_| unreachable!())
    }

    pub fn store(&self, value: T) {
        self.0.store(value.into(), Relaxed);
    }
}

impl<T: Copy + Into<u8> + TryFromPrimitive<Primitive = u8> + fmt::Debug> fmt::Debug
    for AtomicEnum<T>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.load(), f)
    }
}

/// A [`Tunables`] field type.
///
/// Defines how the type is stored atomically and how it decodes from the wire's
/// `u64` value (bools are 0/1, durations are microseconds, enums are their
/// discriminant). `decode` rejects anything out of range.
pub trait TunableValue: Sized {
    type Atomic;

    fn new_atomic(value: Self) -> Self::Atomic;
    fn load(atomic: &Self::Atomic) -> Self;
    fn store(value: Self, atomic: &Self::Atomic);
    fn decode(raw: u64) -> Option<Self>;
}

impl TunableValue for u8 {
    type Atomic = AtomicU8;

    fn new_atomic(value: Self) -> Self::Atomic {
        AtomicU8::new(value)
    }

    fn load(atomic: &Self::Atomic) -> Self {
        atomic.load(Relaxed)
    }

    fn store(value: Self, atomic: &Self::Atomic) {
        atomic.store(value, Relaxed);
    }

    fn decode(raw: u64) -> Option<Self> {
        Self::try_from(raw).ok()
    }
}

impl TunableValue for usize {
    type Atomic = AtomicUsize;

    fn new_atomic(value: Self) -> Self::Atomic {
        AtomicUsize::new(value)
    }

    fn load(atomic: &Self::Atomic) -> Self {
        atomic.load(Relaxed)
    }

    fn store(value: Self, atomic: &Self::Atomic) {
        atomic.store(value, Relaxed);
    }

    fn decode(raw: u64) -> Option<Self> {
        Self::try_from(raw).ok()
    }
}

impl TunableValue for bool {
    type Atomic = AtomicBool;

    fn new_atomic(value: Self) -> Self::Atomic {
        AtomicBool::new(value)
    }

    fn load(atomic: &Self::Atomic) -> Self {
        atomic.load(Relaxed)
    }

    fn store(value: Self, atomic: &Self::Atomic) {
        atomic.store(value, Relaxed);
    }

    fn decode(raw: u64) -> Option<Self> {
        match raw {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
}

impl TunableValue for Duration {
    type Atomic = AtomicDuration;

    fn new_atomic(value: Self) -> Self::Atomic {
        AtomicDuration::new(value)
    }

    fn load(atomic: &Self::Atomic) -> Self {
        atomic.load()
    }

    fn store(value: Self, atomic: &Self::Atomic) {
        atomic.store(value);
    }

    fn decode(raw: u64) -> Option<Self> {
        // Bound the microseconds to the `AtomicDuration` backing width.
        u32::try_from(raw)
            .ok()
            .map(|micros| Self::from_micros(micros.into()))
    }
}

impl TunableValue for EndDeviceTimeout {
    type Atomic = AtomicEnum<Self>;

    fn new_atomic(value: Self) -> Self::Atomic {
        AtomicEnum::new(value)
    }

    fn load(atomic: &Self::Atomic) -> Self {
        atomic.load()
    }

    fn store(value: Self, atomic: &Self::Atomic) {
        atomic.store(value);
    }

    fn decode(raw: u64) -> Option<Self> {
        Self::try_from_primitive(u8::try_from(raw).ok()?).ok()
    }
}

/// Defines [`Tunables`] once: the struct, its defaults, the typed getters, and the
/// by-field-name `set` used by the `SetTunable` protocol command all come from this
/// single field list.
///
/// A field of an ordered type may end in `; valid <range>`: `set` then rejects a value
/// outside that range, for values the stack cannot run with at all (not every unwise
/// one).
macro_rules! tunables {
    ($($(#[$attr:meta])* $name:ident: $ty:ty = $default:expr $(; valid $valid:expr)?,)*) => {
        /// Protocol parameters and policy knobs, initialized to spec-derived defaults.
        ///
        /// Unlike the module-level constants above, every field here is tweakable at
        /// runtime: values are stored atomically and read at each use, so a `set`
        /// takes effect on the next read (in-flight waits and stamped deadlines
        /// finish under the value they started with).
        #[derive(Debug)]
        pub struct Tunables {
            $($name: <$ty as TunableValue>::Atomic,)*
        }

        impl Default for Tunables {
            fn default() -> Self {
                Self {
                    $($name: <$ty as TunableValue>::new_atomic($default),)*
                }
            }
        }

        impl Tunables {
            $(
                $(#[$attr])*
                pub fn $name(&self) -> $ty {
                    <$ty as TunableValue>::load(&self.$name)
                }
            )*

            /// Set a tunable from its Rust field name and a raw wire value.
            pub fn set(&self, name: &str, raw: u64) -> Result<(), TunableError> {
                match name {
                    $(stringify!($name) => {
                        let value = <$ty as TunableValue>::decode(raw)
                            .ok_or(TunableError::InvalidValue)?;
                        $(
                            if !RangeBounds::<$ty>::contains(&$valid, &value) {
                                return Err(TunableError::InvalidValue);
                            }
                        )?
                        <$ty as TunableValue>::store(value, &self.$name);
                    })*
                    _ => return Err(TunableError::UnknownName),
                }
                Ok(())
            }
        }
    };
}

tunables! {
    concentrator_radius: u8 = 10,
    transaction_persistence_time: Duration = Duration::from_millis(7680),
    max_source_route: u8 = 12,
    max_children: u8 = 32,
    /// How many devices may be attaching to us without the network key at once.
    max_unauthenticated_children: u8 = 16,

    /// Trust center policy: allow an unsecured (trust center) rejoin from a device that
    /// has not established a unique link key. Off by default — such a rejoin
    /// re-delivers the network key encrypted with the well-known key, exposing it to
    /// anyone who knows that key (spec 4.7.3.6).
    allow_unsecured_rejoins: bool = false,

    /// Trust center policy: accept an Update-Device command that is not APS-encrypted
    /// from a router with which we share a unique trust center link key. Off by default
    /// (spec Table 4-7 requires APS encryption in that case).
    allow_unencrypted_router_device_update: bool = false,

    passive_ack_timeout: Duration = Duration::from_millis(500),

    /// The maximum number of retries allowed after a broadcast transmission failure.
    max_broadcast_retries: u8 = 2,

    /// A broadcast with at least this many expected relayers is considered passively
    /// acknowledged once this many of them have been heard, instead of all of them.
    // TODO: replace the fixed quorum with probabilistic modeling of propagation,
    // e.g. per-neighbor estimates of how reliably we hear their rebroadcasts
    broadcast_passive_ack_quorum: usize = 8,

    /// Only router neighbors whose incoming and outgoing link costs are both at most
    /// this value are expected to relay our broadcasts. A relay over a bad link is
    /// often not heard, so waiting for it only causes needless retransmissions.
    broadcast_relayer_max_link_cost: u8 = 3,

    /// A stored source route is used only while our outgoing cost to its first hop, as
    /// that neighbor's link status reports it, is at most this value. The route was
    /// learned from frames sent toward us, which says nothing about the link outward.
    source_route_max_first_hop_cost: u8 = 3,

    /// A neighbor is sent to directly, with no route, only while its link cost is at
    /// most this value (spec 3.6.3.3). The link cost is the worse of the two directions.
    /// Every link costs at least 1, so a relayed path costs at least 2. A direct link
    /// of cost 1 or 2 is as cheap as any route a discovery could find. Above 2, a
    /// relayed path may be cheaper, so a discovery decides.
    direct_max_link_cost: u8 = 2,

    /// The minimum time between two consecutive many-to-one route requests, even when
    /// error thresholds are crossed.
    mtorr_min_interval: Duration = Duration::from_secs(10),

    /// The maximum time between two consecutive many-to-one route requests; the
    /// baseline advertisement period.
    mtorr_max_interval: Duration = Duration::from_secs(60),

    /// The number of received route-failure network status commands that triggers an
    /// early many-to-one route request.
    mtorr_route_error_threshold: u8 = 3,

    /// The number of locally failed unicast deliveries that triggers an early
    /// many-to-one route request.
    mtorr_delivery_failure_threshold: u8 = 1,

    /// The time between link status command frames. Activity decay divides by it, so
    /// it cannot be zero.
    link_status_period: Duration = Duration::from_secs(15); valid Duration::from_micros(1)..,

    /// Each link status period is shortened by a random amount up to this value (spec
    /// 3.6.4.4.1). Routers that start together would otherwise send in step forever,
    /// and a link status is sent once, without retries, so the same frames would
    /// collide every period.
    link_status_jitter: Duration = Duration::from_secs(1),

    /// The time between link status command frames right after the stack starts. Our
    /// neighbors refuse our route requests until a link status that lists them reaches
    /// them, and one sent during the join can collide with the join traffic.
    fast_link_status_period: Duration = Duration::from_millis(3750),

    /// How many link status periods after the stack starts last
    /// `fast_link_status_period` instead of `link_status_period`.
    fast_link_status_count: u8 = 3,

    /// `nwkcMinRouterBootstrapJitter`: the shortest delay before a gratuitous link
    /// status.
    min_router_bootstrap_jitter: Duration = Duration::from_millis(500),

    /// `nwkcMaxRouterBootstrapJitter`: the longest delay before a gratuitous link
    /// status.
    max_router_bootstrap_jitter: Duration = Duration::from_secs(1),

    /// The number of missed link status command frames before resetting the link costs
    /// to zero.
    router_age_limit: u8 = 3,

    route_discovery_time: Duration = Duration::from_millis(10000),
    max_broadcast_jitter: Duration = Duration::from_millis(64),
    initial_rreq_retries: u8 = 3,
    rreq_retries: u8 = 2,
    rreq_retry_interval: Duration = Duration::from_millis(254),

    /// A relayed route request waits this long per unit of cost of the link it came
    /// over, plus up to `rreq_jitter` at random. Over a path the waits add up to the
    /// path cost times this value, so copies tend to arrive cheapest first. The spec
    /// allows a cost-dependent delay (3.6.4.5.1.4). With link costs up to 7, the
    /// defaults stay within the spec's 2 x [2, 128] ms window.
    rreq_delay_per_link_cost: Duration = Duration::from_millis(32),
    rreq_jitter: Duration = Duration::from_millis(32),

    unicast_retries: u8 = 3,
    unicast_retry_delay: Duration = Duration::from_millis(50),
    broadcast_delivery_time: Duration = Duration::from_millis(9000),

    /// How many route discoveries a frame parked awaiting a route will trigger before
    /// it is discarded. `1` (the default) means a single discovery: if it fails, every
    /// frame waiting on that destination inherits the failure. Higher values keep the
    /// parked frames waiting while discovery is retried, the whole bucket riding along
    /// together.
    pending_route_discovery_attempts: u8 = 1,

    /// The default timeout for any end device child that does not negotiate a
    /// different value via the End Device Timeout Request command (spec 3.6.10.2).
    end_device_timeout_default: EndDeviceTimeout = EndDeviceTimeout::Minutes256,

    /// `apsParentAnnounceBaseTimer`: the base delay before each broadcast parent
    /// announcement.
    parent_annce_base_timer: Duration = Duration::from_secs(10),

    /// `apsParentAnnounceJitterMax`: the maximum random addition to
    /// [`Self::parent_annce_base_timer`].
    parent_annce_jitter_max: Duration = Duration::from_secs(10),

    /// Spec 2.2.8.4.2: how long an (originator, APS counter) pair is remembered for
    /// duplicate rejection. Must cover the sender's full APS retransmission window.
    aps_duplicate_rejection_timeout: Duration = Duration::from_secs(9),

    /// How long a router waits after its first failed rejoin before it tries again. The
    /// wait doubles after each failure, up to `rejoin_retry_max_delay`.
    rejoin_retry_initial_delay: Duration = Duration::from_secs(60),
    rejoin_retry_max_delay: Duration = Duration::from_secs(60 * 60),

    /// How long a rejoining router stays on its network after each trip away from it:
    /// one scan of one channel, or one rejoin request.
    rejoin_rest: Duration = Duration::from_secs(1),

    /// How many join attempts one network gets during steering before the next network
    /// is tried (BDB 9.8 step 7). The default is bdbcRecSameNetworkRetryAttempts. BDB
    /// allows up to bdbcMaxSameNetworkRetryAttempts (10).
    same_network_join_attempts: u8 = 3,

    /// How many more times steering runs after it ends without joining a network. BDB
    /// 9.8 allows up to 3.
    steering_retries: u8 = 3,

    /// The longest random wait before steering runs again. BDB 9.8 lets a joiner wait
    /// a random time of up to 5 s before steering.
    steering_retry_max_wait: Duration = Duration::from_secs(5),

    /// How long to wait for an APS ack once the next hop has accepted the frame.
    aps_ack_timeout: Duration = Duration::from_millis(5000),

    /// How long any send may wait to reach the mesh before it fails with
    /// `HandoffTimeout`. Should be longer than route discovery plus indirect
    /// persistence.
    handoff_timeout: Duration = Duration::from_secs(30),

    /// When a GPDF to a GPD starts after the start of the GPDF it answers. The GPD
    /// listens from 20 ms on and the reply must start by 25 ms (`gpTxOffset` and
    /// `gpMaxTxOffsetVariation`, GP A.1.5.2.1.2-3).
    gp_tx_offset: Duration = Duration::from_millis(21),

    /// How long after the stack gets a GPDF's trigger a reply may still be handed to
    /// the radio. It is `gp_tx_offset` minus the time the trigger takes to reach the
    /// stack and the time the reply takes to reach the radio. A reply later than this
    /// misses its window and waits for the next trigger.
    //
    // For an MG24 with OpenThread RCP at 460800 baud, latency is:
    //   4.8 ms / 10.2ms / 13.6ms / 33ms (p50 / p99 / p99.9 / max)
    // For embedded Ziggurat:
    //   2.1ms / 2.2ms / 4.8ms (p50 / p99 / max)
    gp_tx_handoff_window: Duration = Duration::from_millis(11),

    /// `macMaxCSMABackoffs`: how many times the radio backs off on a busy channel
    /// before declaring a transmit failed.
    mac_max_csma_backoffs: u8 = 2,

    /// `macMaxFrameRetries`: how many times the radio retransmits a unicast that goes
    /// unacknowledged before declaring it failed.
    mac_max_frame_retries: u8 = 5,

    /// `macResponseWaitTime`, the 802.15.4 PIB attribute: how long a device waits for
    /// the response to a request, such as an association or rejoin response. 802.15.4
    /// allows 2 to 64 aBaseSuperframeDuration and says it "may be set to match the
    /// specific requirements of the network". The default is 32 aBaseSuperframeDuration.
    mac_response_wait_time: Duration = Duration::from_micros(32 * 960 * 16),

    /// Broadcast admission budget: a token bucket shared across traffic classes,
    /// bounding broadcast *rate*.
    broadcast_budget_tokens: u8 = 40,

    /// Time to regenerate one broadcast token; the reciprocal is the sustained
    /// admission rate (~1.48/s here).
    broadcast_token_refill: Duration = Duration::from_millis(675),

    /// Broadcast tokens only stack-critical broadcasts (route discovery, key updates,
    /// leaves, ZDO management) may draw; a host flood can never consume them.
    broadcast_critical_reserve: u8 = 3,

    /// Broadcast tokens reserved for relayed (transit) broadcasts above the host floor,
    /// so a host flood cannot stop us relaying the mesh's own broadcasts.
    broadcast_forwarding_reserve: u8 = 2,

    /// An intentional spec deviation: while permitting joins, spray a beacon every 5 ms
    /// for this long after each beacon request, to out-compete neighbouring networks
    /// that permanently permit joins. Zero disables it (a single beacon per request,
    /// the spec behaviour).
    hack_beacon_spam_duration: Duration = Duration::from_millis(100),

    /// Uncooperative on a large network: as the coordinator, send an extra link status
    /// within a second of the first link status from a router we did not know, so it
    /// learns its cost without waiting for the next period. After a restart every
    /// router is unknown, which means a burst of link statuses. When false, such a
    /// router waits for the periodic link status.
    hack_early_link_status_for_unknown_routers: bool = true,

    /// As the coordinator, do not broadcast a Device_annce at startup. Other nodes
    /// reset their routes to a device that announces itself, so every coordinator
    /// restart would reset routing across the network.
    hack_skip_coordinator_device_annce: bool = true,
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_set_hack_beacon_spam_duration() {
        let tunables = Tunables::default();
        assert_eq!(
            tunables.hack_beacon_spam_duration(),
            Duration::from_millis(100)
        );

        // Durations go over the wire in microseconds.
        tunables.set("hack_beacon_spam_duration", 250_000).unwrap();
        assert_eq!(
            tunables.hack_beacon_spam_duration(),
            Duration::from_millis(250)
        );

        tunables.set("hack_beacon_spam_duration", 0).unwrap();
        assert!(tunables.hack_beacon_spam_duration().is_zero());

        // Beyond the `AtomicDuration` backing width: rejected, value unchanged.
        assert_eq!(
            tunables.set("hack_beacon_spam_duration", u64::from(u32::MAX) + 1),
            Err(TunableError::InvalidValue)
        );
        assert!(tunables.hack_beacon_spam_duration().is_zero());
    }

    #[test]
    fn test_set_rejects_value_outside_valid_range() {
        let tunables = Tunables::default();

        // A zero link status period: rejected, value unchanged.
        assert_eq!(
            tunables.set("link_status_period", 0),
            Err(TunableError::InvalidValue)
        );
        assert_eq!(tunables.link_status_period(), Duration::from_secs(15));

        tunables.set("link_status_period", 1).unwrap();
        assert_eq!(tunables.link_status_period(), Duration::from_micros(1));
    }
}
