use crate::flat_map::FlatMap;
use alloc::vec::Vec;

use crate::Instant;
use crate::nwk::activity::{Activity, ActivityParams, take_decay_steps};
use crate::nwk::commands::NwkRouteRequestManyToOne;
use core::time::Duration;
use ziggurat_ieee_802154::types::Nwk;

use crate::nwk::frame::BROADCAST_ALL_ROUTERS_AND_COORDINATOR;

#[cfg(test)]
mod tests;

pub type RouteRequestId = u8;

const UNKNOWN_NEXT_HOP: Nwk = Nwk(0xFFFF);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Active = 0,
    DiscoveryUnderway = 1,
    /// Never set: the spec defines the value but an unanswered discovery deletes its
    /// entry (3.6.4.5.1.7).
    DiscoveryFailed = 2,
    Inactive = 3,
}

/// Spec 3.6.4.5.5: whether a concentrator still needs our route record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteRecordState {
    /// The concentrator has our route, or never asked for it.
    Known,
    /// The concentrator asked for our route record, and we have not sent one since.
    Needed,
    /// We sent a route record, but the concentrator has not yet shown it has our route.
    Sent,
}

#[derive(Debug)]
pub struct TableEntry {
    /// Destination address the routing table entry is for
    pub destination: Nwk,
    pub status: Status,

    /// A flag indicating that the destination indicated by this address does not store
    /// source routes.
    pub no_route_cache: bool,

    /// A flag indicating that the destination is a concentrator that issued a
    /// many-to-one route request.
    pub many_to_one: bool,

    /// Whether a route record command frame SHOULD be sent to the destination prior to
    /// the next data packet (the spec's "route record required" flag).
    pub route_record_state: RouteRecordState,

    /// When set to TRUE, this flag indicates that an expected regular many-to-one route
    /// request was missed, i.e. the last many-to-one route request for this destination
    /// was received more than `nwkConcentratorDiscoveryTime` + `nwkRouteDiscoveryTime`
    /// seconds ago. When the entry is created, this field is initially set to FALSE.
    /// This flag only has meaning for entries, which have the many-to-one field set to
    /// TRUE.
    pub expired: bool,

    /// The 16-bit network address of the next hop on the way to the destination.
    /// This is the routing table entry's primary purpose.
    pub next_hop_address: Nwk,

    /// The accumulated path cost of this route, used to apply the spec 3.6.4.5.3
    /// suitability rule: an ACTIVE route is only replaced by a strictly cheaper one.
    /// `u8::MAX` means the cost is not yet known.
    pub path_cost: u8,

    /// A 32-bit saturating counter, which is incremented whenever this routing table
    /// entry is used to forward a data packet towards its destination
    pub total_usage_count: u32,

    /// An 8-bit saturating counter, which is pre-loaded with `nwkRouterAgeLimit` when the
    /// routing table entry is created; incremented whenever this routing table entry is
    /// used to forward a state packet towards its destination; and decremented
    /// unconditionally once every `nwkLinkStatusPeriod`. A value of 0 indicates no
    /// packets have recently been forwarded along this route.
    pub recent_activity: Activity,
}

impl TableEntry {
    /// Whether our data frames to this concentrator need a route record first. One that
    /// keeps no route cache needs one before every frame.
    pub fn route_record_required(&self) -> bool {
        self.no_route_cache || self.route_record_state != RouteRecordState::Known
    }

    const fn new(
        destination: Nwk,
        status: Status,
        next_hop_address: Nwk,
        activity: ActivityParams,
    ) -> Self {
        Self {
            destination,
            status,
            no_route_cache: false,
            many_to_one: false,
            route_record_state: RouteRecordState::Known,
            expired: false,
            next_hop_address,
            path_cost: u8::MAX,
            total_usage_count: 0,
            recent_activity: Activity::new(activity.initial_count),
        }
    }

    /// Update this entry to route through `next_hop` at advertised `cost`, honoring the
    /// spec 3.6.4.5.3 suitability rule: an ACTIVE entry is only replaced by a strictly
    /// cheaper route, so a worse advertisement never clobbers a good route or forms a
    /// loop.
    fn consider_route(&mut self, next_hop: Nwk, cost: u8) -> bool {
        if self.status == Status::Active && cost >= self.path_cost {
            return false;
        }

        let previous_next_hop = (self.status == Status::Active).then_some(self.next_hop_address);

        self.status = Status::Active;
        self.next_hop_address = next_hop;
        self.path_cost = cost;

        previous_next_hop != Some(next_hop)
    }
}

/// What storing a route record changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteRecordChange {
    /// The source route to the record's sender changed. Only these are worth the
    /// client persisting.
    pub source: bool,
    /// Some stored source route changed: the sender's, or that of a relay on its path.
    /// A send held for any of them may now have a route.
    pub any: bool,
}

#[derive(Debug)]
pub struct DiscoveryEntry {
    /// A sequence number for a route request command frame that is incremented each time
    /// a device initiates a route request. Notice that this 8-bit identifier is
    /// distinct from the 16-bit Routing Sequence Number. The former is used to discern
    /// route requests originating in a particular router; the latter is used to
    /// identify stale routing information.
    pub route_request_id: RouteRequestId,
    /// The 16-bit network address of the route request’s initiator.
    pub source_address: Nwk,
    /// The 16-bit network address of the device that has sent the most recent lowest
    /// cost route request command frame corresponding to this entry’s route request
    /// identifier and source address. This field is used to determine the path that an
    /// eventual route reply command frame SHOULD follow.
    pub sender_address: Nwk,
    /// The accumulated path cost from the source of the route request to the current
    /// device.
    pub forward_cost: u8,
    /// The accumulated path cost from the current device to the destination device.
    /// `None` until a route reply is accepted.
    pub residual_cost: Option<u8>,
    /// A countdown timer indicating the number of milliseconds until route discovery
    /// expires. The initial value is `nwkcRouteDiscoveryTime`.
    pub expiration_time: Instant,
    /// The 16-bit network address of the device this route discovery entry is
    /// identifying a route for. This isn't mentioned in the spec as being a required
    /// field.
    pub destination_address: Nwk,
    /// A copy at `forward_cost` was relayed or replied to (our own requests start
    /// handled). Until one is, an equal-cost copy is still fresh: the copies so far may
    /// have arrived with no radius left to relay them. Not in the spec.
    pub handled: bool,
}

/// An outbound routing decision for a frame we originate.
#[derive(Debug, PartialEq, Eq)]
pub enum Route {
    /// Transmit to this next hop; intermediate routers handle the rest
    NextHop(Nwk),
    /// Embed a source route subframe; the MAC destination is the last relay
    SourceRouted(Vec<Nwk>),
}

/// What to do with an accepted route reply.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "the driver must act on the disposition (relay onward or mark the route \
    established); dropping it silently discards the route reply"]
pub enum RouteReplyDisposition {
    /// Stale, unsolicited, or no better than what we already have
    Drop,
    /// The reply answers our own request: the route to the responder is usable now
    Established,
    /// Relay the reply toward the request originator via `next_hop`, advertising
    /// `path_cost` (the next hop's own link cost still needs to be added)
    Relay { next_hop: Nwk, path_cost: u8 },
}

/// A route established or re-pointed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteUpdate {
    pub destination: Nwk,
    pub next_hop: Nwk,
    pub path_cost: u8,
}

/// The result of processing a received route request: whether it was accepted, whether
/// it is worth replying to or relaying, and any route it established.
#[derive(Debug)]
pub struct RouteRequestOutcome {
    /// Not a strictly worse duplicate: the discovery entry now names its sender, and
    /// the route back to the originator through it was considered (it may still be
    /// declined, see `update`).
    pub accepted: bool,
    /// The first copy of the request, one with a strictly better forward cost, or an
    /// equal-cost copy while no copy at that cost was relayed or replied to yet (see
    /// `Routing::note_route_request_handled`). Only these are replied to or relayed.
    /// This deviates from spec 3.6.4.5.1.2, which drops only costlier copies: an
    /// equal-cost copy (an originator's or a relay's retry) adds no path information,
    /// yet relaying it again, with its own retries, multiplies every discovery.
    pub fresh: bool,
    pub update: Option<RouteUpdate>,
}

/// The result of processing a received route reply: what to do with it and any route
/// it established.
#[derive(Debug)]
#[must_use = "the driver must act on the disposition and forward the route update"]
pub struct RouteReplyOutcome {
    pub disposition: RouteReplyDisposition,
    pub update: Option<RouteUpdate>,
}

/// What a timer pass decided about the route discoveries we started.
#[derive(Debug, Default, PartialEq, Eq)]
#[must_use = "restarted discoveries need their route request broadcast, and frames \
    held for an unreachable destination must fail"]
pub struct DiscoveryTick {
    /// Discoveries started for frames that wait with none underway: the destination,
    /// and the identifier to put in the new route request.
    pub restarted: Vec<(Nwk, RouteRequestId)>,
    /// Destinations given up on, with no restart left. Frames held for a route to them
    /// fail.
    pub unreachable: Vec<Nwk>,
}

/// The NWK routing layer: route table, route discovery table, and route record table,
/// with the decision logic for route request/reply processing.
#[derive(Debug, Default)]
pub struct Routing {
    /// Route-repair signals counted since the last many-to-one route request
    /// (route-failure network statuses and locally failed unicast deliveries);
    /// crossing a threshold warrants advertising the concentrator early
    mtorr_route_errors: u8,
    mtorr_delivery_failures: u8,

    route_table: FlatMap<Nwk, TableEntry>,
    discovery_table: FlatMap<(Nwk, RouteRequestId), DiscoveryEntry>,
    route_record_table: FlatMap<Nwk, Vec<Nwk>>,

    /// The destinations our frames wait for a route to, with how many more discoveries
    /// each may get. An entry lasts from the first frame that wants the route until a
    /// timer pass finds no frame waiting, or gives up. The discoveries themselves are
    /// only in the two spec tables above.
    discoveries_left: FlatMap<Nwk, u8>,

    /// Implied from the spec: "notice that this 8-bit identifier is distinct from the
    /// 16-bit Routing Sequence Number. The former is used to discern route requests
    /// originating in a particular router; the latter is used to identify stale routing
    /// information."
    request_sequence_number: RouteRequestId,

    /// Up to when `recent_activity` has been decayed
    activity_decayed_at: Instant,
}

impl Routing {
    /// Count a received route-failure network status toward an early many-to-one
    /// route request. Returns whether the accumulated signals reach `threshold`.
    pub const fn note_route_error(&mut self, threshold: u8) -> bool {
        self.mtorr_route_errors = self.mtorr_route_errors.saturating_add(1);
        self.mtorr_route_errors >= threshold
    }

    /// Count a locally failed unicast delivery toward an early many-to-one route
    /// request. Returns whether the accumulated signals reach `threshold`.
    pub const fn note_delivery_failure(&mut self, threshold: u8) -> bool {
        self.mtorr_delivery_failures = self.mtorr_delivery_failures.saturating_add(1);
        self.mtorr_delivery_failures >= threshold
    }

    /// A many-to-one route request went out: the accumulated route-repair signals
    /// are spent.
    pub const fn reset_mtorr_triggers(&mut self) {
        self.mtorr_route_errors = 0;
        self.mtorr_delivery_failures = 0;
    }

    pub fn route_status(&self, destination: Nwk) -> Option<Status> {
        self.route_table.get(&destination).map(|entry| entry.status)
    }

    pub fn entries(&self) -> impl Iterator<Item = &TableEntry> {
        self.route_table.values()
    }

    /// The next hop toward a destination with an active route.
    pub fn next_hop(&self, destination: Nwk) -> Option<Nwk> {
        self.route_table
            .get(&destination)
            .filter(|entry| entry.status == Status::Active)
            .map(|entry| {
                assert!(entry.next_hop_address != UNKNOWN_NEXT_HOP);
                entry.next_hop_address
            })
    }

    /// When the last live discovery we started toward a destination lapses.
    fn own_discovery_lapse(
        &self,
        own_address: Nwk,
        destination: Nwk,
        now: Instant,
    ) -> Option<Instant> {
        self.discovery_table
            .values()
            .filter(|entry| {
                entry.source_address == own_address
                    && entry.destination_address == destination
                    && entry.expiration_time > now
            })
            .map(|entry| entry.expiration_time)
            .max()
    }

    /// Spec 3.6.4.3: a frame waits on a discovery that is underway only if we started
    /// it. The status alone does not say so: relaying another router's route request
    /// sets it too, even after our own discovery was answered and its route lost. So
    /// a discovery of ours must also be live and have no reply yet.
    pub fn own_discovery_underway(&self, own_address: Nwk, destination: Nwk, now: Instant) -> bool {
        self.route_status(destination) == Some(Status::DiscoveryUnderway)
            && self.discovery_table.values().any(|entry| {
                entry.source_address == own_address
                    && entry.destination_address == destination
                    && entry.expiration_time > now
                    && entry.residual_cost.is_none()
            })
    }

    /// One of our frames needs a route to `destination`. Returns the identifier to put
    /// in the route request to broadcast, or `None` when the frame waits on a discovery
    /// that exists or that the next timer pass starts. A discovery we started that is
    /// still underway counts as the first of the frame's `attempts`: its route request
    /// is on the network whatever became of the frames that wanted it.
    pub fn want_route(
        &mut self,
        own_address: Nwk,
        destination: Nwk,
        now: Instant,
        route_discovery_time: Duration,
        attempts: u8,
        activity: ActivityParams,
    ) -> Option<RouteRequestId> {
        self.decay_activity(now, activity.period);

        if self.discoveries_left.contains_key(&destination) {
            return None;
        }

        self.discoveries_left
            .insert(destination, attempts.saturating_sub(1));

        if self.own_discovery_underway(own_address, destination, now) {
            return None;
        }

        Some(self.begin_discovery(
            own_address,
            destination,
            now,
            route_discovery_time,
            activity,
        ))
    }

    /// Decide what becomes of each destination our frames wait for a route to.
    /// `wanted` says whether a frame still waits, after the frames the routing table
    /// can now route have left.
    pub fn tick_discoveries(
        &mut self,
        own_address: Nwk,
        now: Instant,
        route_discovery_time: Duration,
        activity: ActivityParams,
        wanted: impl Fn(Nwk) -> bool,
    ) -> DiscoveryTick {
        self.decay_activity(now, activity.period);

        let mut tick = DiscoveryTick::default();

        self.expire_discoveries(now);

        // Out of `self` for the pass, so the discovery tables can change beside it.
        // Nothing below reads it.
        let mut discoveries_left = core::mem::take(&mut self.discoveries_left);

        discoveries_left.retain(|&destination, discoveries_left| {
            if !wanted(destination) {
                return false;
            }

            if self.own_discovery_underway(own_address, destination, now) {
                return true;
            }

            // A frame waits and no discovery of ours is underway: it lapsed, or its
            // route was lost before the frame could use it
            if *discoveries_left > 0 {
                *discoveries_left -= 1;
                let request_id = self.begin_discovery(
                    own_address,
                    destination,
                    now,
                    route_discovery_time,
                    activity,
                );
                tick.restarted.push((destination, request_id));
                true
            } else {
                tick.unreachable.push(destination);
                false
            }
        });

        self.discoveries_left = discoveries_left;
        tick
    }

    /// When the next discovery a frame of ours waits on lapses, or `None` when none
    /// is live.
    pub fn next_discovery_lapse(&self, own_address: Nwk, now: Instant) -> Option<Instant> {
        self.discoveries_left
            .keys()
            .filter_map(|destination| self.own_discovery_lapse(own_address, *destination, now))
            .min()
    }

    /// A frame was forwarded along the route: bump its usage counters.
    pub fn record_usage(&mut self, destination: Nwk, now: Instant, period: Duration) {
        self.decay_activity(now, period);

        if let Some(entry) = self.route_table.get_mut(&destination) {
            entry.recent_activity.record_use();
            entry.total_usage_count = entry.total_usage_count.saturating_add(1);
        }
    }

    /// Decay the `recent_activity` of every routing table entry by the time passed
    /// since the last call, at one count per `period` (`nwkLinkStatusPeriod`).
    pub fn decay_activity(&mut self, now: Instant, period: Duration) {
        let steps = take_decay_steps(&mut self.activity_decayed_at, now, period);

        if steps == 0 {
            return;
        }

        // Spec Table 3-77: "decremented unconditionally", whatever the route's status
        for entry in self.route_table.values_mut() {
            entry.recent_activity.decay(steps);
        }
    }

    /// Whether the active route to `destination` was learned from its many-to-one
    /// route request.
    pub fn is_many_to_one_route(&self, destination: Nwk) -> bool {
        self.route_table
            .get(&destination)
            .is_some_and(|entry| entry.status == Status::Active && entry.many_to_one)
    }

    /// Mark every active route through the given next hop as inactive, forcing a fresh
    /// discovery on next use. Returns the destinations whose routes it invalidated, so
    /// route refresh can try them again once the hop recovers.
    pub fn invalidate_via(&mut self, next_hop: Nwk) -> Vec<Nwk> {
        let mut invalidated = Vec::new();

        for entry in self.route_table.values_mut() {
            if entry.status == Status::Active && entry.next_hop_address == next_hop {
                tracing::info!(
                    "Invalidating route to {:?} via unreachable next hop {next_hop:?}",
                    entry.destination
                );
                entry.status = Status::Inactive;
                invalidated.push(entry.destination);
            }
        }

        invalidated
    }

    /// The destinations with an active route.
    pub fn active_destinations(&self) -> Vec<Nwk> {
        self.route_table
            .values()
            .filter(|entry| entry.status == Status::Active)
            .map(|entry| entry.destination)
            .collect()
    }

    /// The destinations whose active route a refresh could improve, for the settle
    /// trigger. A route at path cost 1 cannot get strictly cheaper. A concentrator
    /// sends by a usable route record rather than by the routing table, so a refresh
    /// of its table route would change nothing it uses.
    pub fn refreshable_destinations(
        &self,
        is_concentrator: bool,
        max_source_route: u8,
    ) -> Vec<Nwk> {
        self.route_table
            .values()
            .filter(|entry| entry.status == Status::Active && entry.path_cost > 1)
            .filter(|entry| {
                !is_concentrator
                    || !self
                        .route_record_table
                        .get(&entry.destination)
                        .is_some_and(|relays| relays.len() < max_source_route as usize)
            })
            .map(|entry| entry.destination)
            .collect()
    }

    /// Whether a frame of ours waits for a route discovery. Route refresh yields to
    /// these: its discoveries hold no frame.
    pub const fn frames_await_discovery(&self) -> bool {
        !self.discoveries_left.is_empty()
    }

    /// Start a route refresh: a discovery toward `destination` that no frame waits on,
    /// so it never registers in `discoveries_left`. Returns the identifier to put in
    /// the route request, or `None` when a discovery toward it is already underway.
    ///
    /// An active route stays `Active` and in use. Its discovery entry starts with the
    /// route's path cost as the residual cost and `accept_route_reply` is unchanged:
    /// seeding the residual cost is what lets only a strictly cheaper reply replace
    /// the route. Without an active route this is an ordinary discovery.
    pub fn begin_refresh(
        &mut self,
        own_address: Nwk,
        destination: Nwk,
        now: Instant,
        route_discovery_time: Duration,
        activity: ActivityParams,
    ) -> Option<RouteRequestId> {
        self.expire_discoveries(now);

        let path_cost = match self.route_table.get(&destination) {
            Some(entry) if entry.status == Status::DiscoveryUnderway => return None,
            Some(entry) if entry.status == Status::Active => entry.path_cost,
            _ => {
                return Some(self.begin_discovery(
                    own_address,
                    destination,
                    now,
                    route_discovery_time,
                    activity,
                ));
            }
        };

        self.request_sequence_number = self.request_sequence_number.wrapping_add(1);
        let request_id = self.request_sequence_number;

        self.discovery_table.insert(
            (own_address, request_id),
            DiscoveryEntry {
                route_request_id: request_id,
                source_address: own_address,
                sender_address: UNKNOWN_NEXT_HOP,
                forward_cost: 0,
                residual_cost: Some(path_cost),
                expiration_time: now + route_discovery_time,
                destination_address: destination,
                handled: true,
            },
        );

        Some(request_id)
    }

    /// Remove the route to a destination, returning whether an entry was removed. An
    /// entry in `DiscoveryUnderway` holds no route and stays: without it the reply to
    /// the discovery is dropped (spec 3.6.4.5.2).
    pub fn remove_route(&mut self, destination: Nwk) -> bool {
        if self.route_status(destination) == Some(Status::DiscoveryUnderway) {
            return false;
        }

        self.route_table.remove(&destination).is_some()
    }

    /// The device at `nwk` left or joined again, clear associated state.
    pub fn forget(&mut self, own_address: Nwk, nwk: Nwk, now: Instant, activity: ActivityParams) {
        self.decay_activity(now, activity.period);

        self.route_table.remove(&nwk);
        self.route_record_table.remove(&nwk);
        self.discoveries_left.remove(&nwk);

        // Only our own discoveries toward it are dropped. Discoveries we relay stay
        // until they expire: they are the only duplicate check for late copies of
        // their route requests.
        self.discovery_table.retain(|_, entry| {
            entry.source_address != own_address || entry.destination_address != nwk
        });

        // A discovery another router started toward it can still be answered, by the
        // device that just joined again. Without a routing entry the reply is dropped
        // (spec 3.6.4.5.2), so the old route makes way for a `DiscoveryUnderway` entry,
        // which the discovery's expiry retires.
        if self
            .discovery_table
            .values()
            .any(|entry| entry.destination_address == nwk)
        {
            self.route_table.insert(
                nwk,
                TableEntry::new(nwk, Status::DiscoveryUnderway, UNKNOWN_NEXT_HOP, activity),
            );
        }
    }

    /// Seed an active routing entry restored by the client on startup. Unlike a route
    /// learned at runtime, this does not record a change (the client already has it).
    pub fn restore_route(
        &mut self,
        destination: Nwk,
        next_hop: Nwk,
        path_cost: u8,
        now: Instant,
        activity: ActivityParams,
    ) {
        self.decay_activity(now, activity.period);

        let mut entry = TableEntry::new(destination, Status::Active, next_hop, activity);
        entry.path_cost = path_cost;
        self.route_table.insert(destination, entry);
    }

    /// Store the route record `source` sent, and the routes to its relays that follow
    /// from it. Most route records are redundant, so the result says what changed.
    pub fn store_route_record(&mut self, source: Nwk, relays: Vec<Nwk>) -> RouteRecordChange {
        let mut relay_changed = false;

        // Spec 3.6.4.5.5: the new route also replaces any existing source routes to
        // the intermediary relays. The relays between relay `i` and us form its own
        // route; the last relay delivered the record to us directly.
        for i in 1..relays.len() {
            relay_changed |= self.replace_route_record(relays[i - 1], relays[i..].to_vec());
        }
        if let Some(&last) = relays.last() {
            relay_changed |= self.replace_route_record(last, Vec::new());
        }

        let source_changed = self.replace_route_record(source, relays);

        RouteRecordChange {
            source: source_changed,
            any: source_changed || relay_changed,
        }
    }

    /// Store one source route, returning whether it differs from the one it replaces.
    fn replace_route_record(&mut self, destination: Nwk, relays: Vec<Nwk>) -> bool {
        let changed = self.route_record_table.get(&destination) != Some(&relays);
        self.route_record_table.insert(destination, relays);

        changed
    }

    pub fn remove_route_record(&mut self, destination: Nwk) -> bool {
        self.route_record_table.remove(&destination).is_some()
    }

    /// Spec 3.6.4.8.1: a router could not deliver a frame of ours toward `destination`.
    /// The route record goes with the routing entry: it wins over the routing table, so
    /// a stale one would keep the broken path in use. Returns whether a route record
    /// was removed.
    pub fn forget_route_to(&mut self, destination: Nwk) -> bool {
        self.remove_route(destination);
        self.remove_route_record(destination)
    }

    /// Spec 3.6.4.5.5: whether a route record has to precede a data frame toward
    /// `destination` over its many-to-one route. A frame relayed for one of our end
    /// device children always needs one. A frame we originate needs one until the
    /// concentrator shows it has our route. A concentrator that keeps no route cache
    /// needs one before every frame.
    pub fn route_record_required(&self, destination: Nwk, for_end_device_child: bool) -> bool {
        let Some(entry) = self.route_table.get(&destination) else {
            return false;
        };

        if entry.status != Status::Active || !entry.many_to_one {
            return false;
        }

        for_end_device_child || entry.route_record_required()
    }

    /// `next_hop` acked our route record to `concentrator`. A concentrator that is our
    /// neighbor got it directly, and needs no source route to reach us. A concentrator
    /// that already has our route keeps it: a later route record does not undo that.
    pub fn note_route_record_acked(&mut self, concentrator: Nwk, next_hop: Nwk) {
        if let Some(entry) = self.route_table.get_mut(&concentrator) {
            if next_hop == concentrator {
                entry.route_record_state = RouteRecordState::Known;
            } else if entry.route_record_state == RouteRecordState::Needed {
                entry.route_record_state = RouteRecordState::Sent;
            }
        }
    }

    /// A frame source-routed by `concentrator` reached us, so it has a source route
    /// through us (spec 3.6.4.3.2). It only proves the concentrator has our route if
    /// our route record went out after its last advertisement.
    pub fn note_source_routed_frame(&mut self, concentrator: Nwk) {
        if let Some(entry) = self.route_table.get_mut(&concentrator)
            && entry.route_record_state == RouteRecordState::Sent
        {
            entry.route_record_state = RouteRecordState::Known;
        }
    }

    /// The outbound route for a frame we originate. A stored source route wins over
    /// the routing table: it is self-contained, while a table entry relies on every
    /// intermediate router still holding state (and our entries toward devices are
    /// mostly reverse-route side effects of their discoveries). This deviates from
    /// the spec's table-first order (3.6.4.3).
    ///
    /// A source route is the reverse of the path a route record took toward us, so it
    /// only proves the links in that direction. It is used only when `first_hop_usable`
    /// accepts our link to its first hop: the last relay, or the destination itself
    /// when there are none. Otherwise the cost-aware routing table decides.
    pub fn route_to(
        &self,
        destination: Nwk,
        max_source_route: u8,
        first_hop_usable: impl Fn(Nwk) -> bool,
    ) -> Option<Route> {
        let record = self
            .route_record_table
            .get(&destination)
            // A record with no relays needs no source route header, so the limit does not
            // apply to it
            .filter(|relays| relays.is_empty() || relays.len() < max_source_route as usize)
            .filter(|relays| first_hop_usable(*relays.last().unwrap_or(&destination)));

        match record {
            // Spec 3.6.4.3.1: no intermediate relays means direct transmission
            Some(relays) if relays.is_empty() => Some(Route::NextHop(destination)),
            Some(relays) => Some(Route::SourceRouted(relays.clone())),
            None => self.next_hop(destination).map(Route::NextHop),
        }
    }

    /// Prepare table state for a route discovery we originate: the routing entry enters
    /// `DiscoveryUnderway` and a discovery entry keyed by our own address is created.
    /// Returns the request identifier to put in the route request command.
    fn begin_discovery(
        &mut self,
        own_address: Nwk,
        destination: Nwk,
        now: Instant,
        route_discovery_time: Duration,
        activity: ActivityParams,
    ) -> RouteRequestId {
        // Expire stale discoveries before establishing the new one. A just-expired
        // discovery toward this same destination would otherwise tear down the
        // `DiscoveryUnderway` route entry created below.
        self.expire_discoveries(now);

        let route_table_entry = self.route_table.entry(destination).or_insert_with(|| {
            TableEntry::new(destination, Status::Inactive, UNKNOWN_NEXT_HOP, activity)
        });
        route_table_entry.status = Status::DiscoveryUnderway;

        self.request_sequence_number = self.request_sequence_number.wrapping_add(1);
        let request_id = self.request_sequence_number;

        let key = (own_address, request_id);
        let discovery_entry = self
            .discovery_table
            .entry(key)
            .or_insert_with(|| DiscoveryEntry {
                route_request_id: request_id,
                source_address: own_address,
                sender_address: UNKNOWN_NEXT_HOP,
                forward_cost: 0,
                residual_cost: None,
                expiration_time: now + route_discovery_time,
                destination_address: destination,
                handled: true,
            });

        tracing::trace!("Route discovery entry: [{key:?}] = {discovery_entry:?}");

        request_id
    }

    /// Register the discovery entry backing a many-to-one route advertisement, which
    /// is addressed to a broadcast address and never answered with a reply.
    pub fn begin_many_to_one_advertisement(
        &mut self,
        own_address: Nwk,
        now: Instant,
        route_discovery_time: Duration,
    ) -> RouteRequestId {
        self.request_sequence_number = self.request_sequence_number.wrapping_add(1);
        let request_id = self.request_sequence_number;

        self.expire_discoveries(now);

        // The discovery entry exists purely for loop detection: relayed copies of our
        // own request will compare against the zero forward cost and be dropped
        self.discovery_table.insert(
            (own_address, request_id),
            DiscoveryEntry {
                route_request_id: request_id,
                source_address: own_address,
                sender_address: UNKNOWN_NEXT_HOP,
                forward_cost: 0,
                residual_cost: None,
                expiration_time: now + route_discovery_time,
                destination_address: BROADCAST_ALL_ROUTERS_AND_COORDINATOR,
                handled: true,
            },
        );

        request_id
    }

    /// Deduplicate a received route request and track the best path back to its
    /// originator. Returns false for duplicates with a strictly worse forward cost
    /// (our own requests, seeded at cost 0, still never echo back); an equal-cost
    /// request updates the reverse path to the latest sender, and any accepted request
    /// establishes the route back to the originator through the sending device
    /// (spec 3.6.4.5.1.2). The caller reports a fresh copy it relayed or replied to with
    /// `note_route_request_handled`.
    #[allow(clippy::too_many_arguments)]
    pub fn accept_route_request(
        &mut self,
        originator: Nwk,
        request_id: RouteRequestId,
        destination: Nwk,
        sender: Nwk,
        updated_path_cost: u8,
        many_to_one: NwkRouteRequestManyToOne,
        now: Instant,
        route_discovery_time: Duration,
        activity: ActivityParams,
    ) -> RouteRequestOutcome {
        self.decay_activity(now, activity.period);

        self.expire_discoveries(now);

        let fresh = match self.discovery_table.get_mut(&(originator, request_id)) {
            Some(discovery_entry) => {
                if updated_path_cost > discovery_entry.forward_cost {
                    tracing::debug!("Ignoring route request with a worse cost");
                    return RouteRequestOutcome {
                        accepted: false,
                        fresh: false,
                        update: None,
                    };
                }

                let better = updated_path_cost < discovery_entry.forward_cost;
                discovery_entry.forward_cost = updated_path_cost;
                discovery_entry.sender_address = sender;

                // Nothing was relayed or replied at a strictly better cost yet
                if better {
                    discovery_entry.handled = false;
                }

                !discovery_entry.handled
            }
            None => {
                self.discovery_table.insert(
                    (originator, request_id),
                    DiscoveryEntry {
                        route_request_id: request_id,
                        source_address: originator,
                        sender_address: sender,
                        forward_cost: updated_path_cost,
                        residual_cost: None,
                        expiration_time: now + route_discovery_time,
                        destination_address: destination,
                        handled: false,
                    },
                );
                true
            }
        };

        // Spec 3.6.4.5.1.2: the route back to the originator runs through the device we
        // accepted the request from, subject to the 3.6.4.5.3 suitability rule.
        let originator_entry = self.route_table.entry(originator).or_insert_with(|| {
            TableEntry::new(originator, Status::Inactive, UNKNOWN_NEXT_HOP, activity)
        });

        let route_changed = originator_entry.consider_route(sender, updated_path_cost);

        // Spec 3.6.4.5.1.2: a many-to-one request marks its originator as a
        // concentrator; spec 3.6.4.5.1.8: a later plain request never clears it
        if many_to_one != NwkRouteRequestManyToOne::NotManyToOne {
            originator_entry.many_to_one = true;
            originator_entry.route_record_state = RouteRecordState::Needed;
            originator_entry.no_route_cache = many_to_one
                == NwkRouteRequestManyToOne::ManyToOneSenderDoesntSupportRouteRecordTable;
        }

        let update = route_changed.then_some(RouteUpdate {
            destination: originator,
            next_hop: sender,
            path_cost: updated_path_cost,
        });

        RouteRequestOutcome {
            accepted: true,
            fresh,
            update,
        }
    }

    /// A fresh copy of a route request was relayed or replied to: later copies at the
    /// same cost are duplicates.
    pub fn note_route_request_handled(&mut self, originator: Nwk, request_id: RouteRequestId) {
        if let Some(discovery_entry) = self.discovery_table.get_mut(&(originator, request_id)) {
            discovery_entry.handled = true;
        }
    }

    /// Before relaying a route request: mark the destination's entry as
    /// `DiscoveryUnderway`, so the reply we relay back finds it (spec 3.6.4.5.1.2).
    pub fn note_relayed_discovery(
        &mut self,
        destination: Nwk,
        now: Instant,
        activity: ActivityParams,
    ) {
        self.decay_activity(now, activity.period);

        self.route_table
            .entry(destination)
            .and_modify(|entry| {
                if entry.status != Status::Active {
                    entry.status = Status::DiscoveryUnderway;
                }
            })
            .or_insert_with(|| {
                TableEntry::new(
                    destination,
                    Status::DiscoveryUnderway,
                    UNKNOWN_NEXT_HOP,
                    activity,
                )
            });
    }

    /// Process a received route reply against the discovery and route tables and
    /// decide whether to drop it, accept it for our own request, or relay it onward.
    /// `updated_path_cost` is the advertised cost plus the sender's outgoing link cost.
    #[allow(clippy::too_many_arguments)]
    pub fn accept_route_reply(
        &mut self,
        own_address: Nwk,
        originator: Nwk,
        request_id: RouteRequestId,
        responder: Nwk,
        sender: Nwk,
        updated_path_cost: u8,
        now: Instant,
        activity: ActivityParams,
    ) -> RouteReplyOutcome {
        self.decay_activity(now, activity.period);

        // A reply to a discovery that has lapsed finds no entry and is dropped
        self.expire_discoveries(now);

        let Some(discovery_entry) = self.discovery_table.get_mut(&(originator, request_id)) else {
            tracing::debug!("Route reply for unknown route discovery, ignoring");
            return RouteReplyOutcome {
                disposition: RouteReplyDisposition::Drop,
                update: None,
            };
        };

        let Some(routing_entry) = self.route_table.get_mut(&responder) else {
            tracing::debug!("Route reply with unknown responder, ignoring");
            return RouteReplyOutcome {
                disposition: RouteReplyDisposition::Drop,
                update: None,
            };
        };

        // If we are the originator, handling is simplified
        if originator == own_address {
            if routing_entry.status == Status::Active
                && discovery_entry
                    .residual_cost
                    .is_some_and(|residual_cost| updated_path_cost >= residual_cost)
            {
                tracing::debug!(
                    "Ignoring route reply for us with higher cost ({} > {:?})",
                    updated_path_cost,
                    discovery_entry.residual_cost
                );
                return RouteReplyOutcome {
                    disposition: RouteReplyDisposition::Drop,
                    update: None,
                };
            }

            tracing::debug!(
                "Updating routing entry for NWK {responder:?} ({:?}) to next hop {sender:?} (residual cost {updated_path_cost})",
                routing_entry.status,
            );

            let previous_next_hop =
                (routing_entry.status == Status::Active).then_some(routing_entry.next_hop_address);
            routing_entry.status = Status::Active;
            routing_entry.next_hop_address = sender;
            routing_entry.path_cost = updated_path_cost;
            discovery_entry.residual_cost = Some(updated_path_cost);

            let update = (previous_next_hop != Some(sender)).then_some(RouteUpdate {
                destination: responder,
                next_hop: sender,
                path_cost: updated_path_cost,
            });

            return RouteReplyOutcome {
                disposition: RouteReplyDisposition::Established,
                update,
            };
        }

        // Otherwise, we need to decide if we need to update our own routes and possibly
        // relay the frame
        if discovery_entry
            .residual_cost
            .is_some_and(|residual_cost| updated_path_cost >= residual_cost)
        {
            tracing::debug!(
                "Ignoring unsolicited route reply with higher cost ({} > {:?})",
                updated_path_cost,
                discovery_entry.residual_cost
            );
            return RouteReplyOutcome {
                disposition: RouteReplyDisposition::Drop,
                update: None,
            };
        }

        routing_entry.status = Status::Active;
        routing_entry.next_hop_address = sender;
        routing_entry.path_cost = updated_path_cost;
        discovery_entry.residual_cost = Some(updated_path_cost);

        // The reply travels back along the path the request came from
        let next_hop = discovery_entry.sender_address;
        let forward_cost = discovery_entry.forward_cost;

        // Spec 3.6.4.5.2.1: relaying the reply also establishes the reverse route
        // toward the originator of the route request, subject to the 3.6.4.5.3
        // suitability rule so a worse path never replaces a good ACTIVE route.
        let reverse_entry = self.route_table.entry(originator).or_insert_with(|| {
            TableEntry::new(originator, Status::Inactive, UNKNOWN_NEXT_HOP, activity)
        });

        let update = reverse_entry
            .consider_route(next_hop, forward_cost)
            .then_some(RouteUpdate {
                destination: originator,
                next_hop,
                path_cost: forward_cost,
            });

        RouteReplyOutcome {
            disposition: RouteReplyDisposition::Relay {
                next_hop,
                path_cost: updated_path_cost,
            },
            update,
        }
    }

    /// Clean expired entries from the route discovery table. Their lifetime is ~10s.
    /// Spec 3.6.4.5.1.7: a discovery that never completed must not leave the routing
    /// entry stuck in DISCOVERY_UNDERWAY, which would block future discoveries.
    fn expire_discoveries(&mut self, now: Instant) {
        let expired = self
            .discovery_table
            .values()
            .filter(|entry| entry.expiration_time <= now);

        for entry in expired {
            let destination = entry.destination_address;

            // Another discovery toward the destination keeps its routing entry
            if self.discovery_table.values().any(|other| {
                other.destination_address == destination && other.expiration_time > now
            }) {
                continue;
            }

            if self
                .route_table
                .get(&destination)
                .is_some_and(|entry| entry.status == Status::DiscoveryUnderway)
            {
                tracing::debug!(
                    "Removing routing entry for expired route discovery: {destination:?}"
                );
                self.route_table.remove(&destination);
            }
        }

        self.discovery_table.retain(|_, entry| {
            if entry.expiration_time <= now {
                tracing::debug!("Removing expired route discovery entry: {entry:?}");
                false
            } else {
                true
            }
        });
    }
}
