//! The send tables: every outgoing frame the stack holds, from admission to its verdict.
//!
//! A send is one record in exactly one of four tables, and its frame lives only in
//! that record, or on loan to the radio while it is transmitted. Once the record is
//! settled (removed) there is nothing left to transmit.
//!
//! - [`Unicasts`](unicasts::Unicasts): a frame with a known next hop, delivered directly
//!   (with retries) or to a sleepy child when it polls.
//! - [`UnroutedUnicasts`](unrouted::UnroutedUnicasts): a unicast with no route yet, held
//!   until a timer pass finds a next hop for it. The routing table decides when a route
//!   discovery is started or given up on; the driver reports a destination it gave up
//!   on, and the sends held for it fail.
//! - [`Broadcasts`](broadcasts::Broadcasts): a frame sent once, or rebroadcast on a
//!   schedule until its passive-ack quorum is heard.
//! - [`Gpdfs`](gpdfs::Gpdfs): a Green Power frame held until its GPD listens, then sent
//!   at a set time after the GPDF that said so.
//!
//! [`Sends`] fronts the four with one id space: each PHY's sender dequeues the highest
//! priority frame ready for that PHY across them, and a cancel or a transmit report is
//! routed to the table holding the id.
//!
//! The tables never read a clock and never notify anyone: `now` is passed in, and every
//! mutation queues the [`Action`]s the driver must carry out, for the driver to take
//! with [`Sends::next_action`]. They are generic over the
//! frame type `F` and the driver's error type `E`, which they only
//! ever need to build from a [`SendFailure`].
//!
//! Every record carries a deadline, so no send can be stranded: a record past its
//! deadline fails with the error its state implies.

mod broadcasts;
mod gpdfs;
#[cfg(test)]
mod tests;
mod unicasts;
mod unrouted;

use alloc::collections::VecDeque;
use core::cmp::Reverse;
use core::time::Duration;

use ziggurat_ieee_802154::Ieee802154Address;
use ziggurat_ieee_802154::types::{Eui64, Nwk};

use crate::Instant;
use crate::aps::frame::ApsAckFrame;
use crate::constants::Tunables;
use crate::flat_map::{FlatMap, FlatSet};
use crate::gp::GpdfTarget;
use crate::nwk::routing::RouteRequestId;
use crate::phy::PhyIndex;

pub use broadcasts::{Broadcast, Schedule};
pub use gpdfs::{Gpdf, GpdfTrigger};
pub use unicasts::{Routed, Unicast};
pub use unrouted::UnroutedUnicast;

use broadcasts::Broadcasts;
use gpdfs::Gpdfs;
use unicasts::Unicasts;
use unrouted::UnroutedUnicasts;

/// Identifies a send for its whole life. Allocated in admission order and never reused,
/// so a lower id is always an older send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SendId(u32);

impl SendId {
    pub const fn as_u32(self) -> u32 {
        self.0
    }
}

/// Transmit scheduling priority. Higher transmits first when the radio is contended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TxPriority {
    Background,
    UserLow,
    UserNormal,
    UserHigh,
    UserCritical,
    StackCritical,
    /// A frame that misses its deadline if it waits behind any other, such as a GPDF
    /// timed to its GPD's brief receive window.
    Realtime,
}

impl TxPriority {
    /// Map a host-supplied wire priority (an `i8`, 0 = normal) to a level, clamped
    /// below [`Self::StackCritical`]: the host cannot preempt the stack's own
    /// machinery.
    pub const fn from_host(value: i8) -> Self {
        match value {
            i8::MIN..=-2 => Self::Background,
            -1 => Self::UserLow,
            0 => Self::UserNormal,
            1 => Self::UserHigh,
            _ => Self::UserCritical,
        }
    }
}

/// What an end-to-end APS ack is matched on.
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct ApsAckData {
    pub src: Nwk,
    pub destination_endpoint: Option<u8>,
    pub cluster_id: Option<u16>,
    pub profile_id: Option<u16>,
    pub source_endpoint: Option<u8>,
    pub counter: u8,
}

impl ApsAckData {
    pub const fn from_aps_ack(src: Nwk, ack: &ApsAckFrame) -> Self {
        Self {
            src,
            destination_endpoint: ack.destination_endpoint,
            cluster_id: ack.cluster_id,
            profile_id: ack.profile_id,
            source_endpoint: ack.source_endpoint,
            counter: ack.counter,
        }
    }
}

/// A failure a table decides on its own. The driver's error type is built from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendFailure {
    /// The send was never handed to the mesh before its deadline.
    HandoffTimeout,
    ApsAckTimeout,
    /// The device never polled for the frame before it expired.
    IndirectExpired {
        destination: Ieee802154Address,
    },
    RouteDiscoveryTimeout,
    Cancelled,
    /// The GPD never listened before the GPDF expired.
    GpdfExpired,
    /// A newer GPDF for the same GPD took its place.
    GpdfReplaced,
}

/// Why the sender failed to transmit a lent frame.
#[derive(Debug)]
pub enum TransmitError<E> {
    /// This attempt failed. A later attempt may succeed.
    Failed(E),
    /// The frame can never be transmitted, for example because it is too long. The send
    /// fails at once with no retries, and the next hop is not blamed.
    Rejected(E),
}

/// What settles a unicast send's `delivered` verdict.
#[derive(Debug)]
pub enum Confirm {
    /// Next-hop acceptance is the whole verdict.
    OnHandoff,
    /// The end-to-end APS ack matching `ack`, waited for `wait` after handoff.
    ApsAck { ack: ApsAckData, wait: Duration },
}

/// What a transmitted copy is known to have reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// Every receiver it was addressed to confirmed it. The radio never confirms a
    /// broadcast: its passive-ack quorum does.
    Confirmed,
    /// It went out, but nothing confirmed it.
    Unconfirmed,
}

/// How the sender transmits a dequeued frame.
#[derive(Debug, Clone, Copy)]
pub enum Transmit {
    /// A MAC unicast to `next_hop`. `frame_pending` tells a polling device that more
    /// frames await it (802.15.4 spec 6.7.3). `first_attempt` is false for a retry.
    Unicast {
        next_hop: Nwk,
        frame_pending: bool,
        first_attempt: bool,
    },
    Broadcast,
    /// A GPDF timed from its trigger, without CSMA, retries, or an ACK.
    Gpdf(GpdfTrigger),
}

/// A send on loan to a PHY.
///
/// Its frame left the record with the PHY's sender, which transmits it and hands it
/// back, with the result, through `transmitted`. Only `dequeue` issues one and only
/// `transmitted` consumes one, so a frame handed to a PHY always comes back, reported
/// on.
#[must_use = "a dequeued send stays in its PHY until it is reported through `transmitted`"]
#[derive(Debug)]
pub struct InFlight<F> {
    id: SendId,
    frame: F,
    transmit: Transmit,
    phy: PhyIndex,
}

impl<F> InFlight<F> {
    pub const fn frame_mut(&mut self) -> &mut F {
        &mut self.frame
    }

    pub const fn transmit(&self) -> Transmit {
        self.transmit
    }

    pub const fn phy(&self) -> PhyIndex {
        self.phy
    }
}

/// A frame the send tables hold.
pub trait SendFrame {
    /// What the driver reads from a unicast's frame once the unicast fails at its next
    /// hop.
    type Failure: core::fmt::Debug;

    fn failure(&self) -> Self::Failure;
}

/// Something the driver must do because of a mutation, taken with
/// [`Sends::next_action`].
#[derive(Debug)]
pub enum Action<F: SendFrame, E> {
    /// The mesh accepted the send's frame.
    HandedOff(SendId),
    /// The send is over and its frame is dropped. `failed_hop` names the next hop a
    /// unicast exhausted its attempts at, with what the driver needs from its frame.
    Settled {
        id: SendId,
        result: Result<(), E>,
        failed_hop: Option<(Nwk, F::Failure)>,
    },
}

/// The actions mutations queued, oldest first. Its storage is kept between drains, so
/// a mutation allocates only when it queues more actions than any before it.
type Outbox<F, E> = VecDeque<Action<F, E>>;

/// The source address match table the radio should hold: every device with a frame
/// awaiting its poll, under both its address forms (the device may poll with either).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SrcMatchTable {
    pub short_addresses: FlatSet<Nwk>,
    pub extended_addresses: FlatSet<Eui64>,
}

/// The four send tables behind one id space.
///
/// Mutations queue the actions they cause instead of returning them. The driver takes
/// them with [`Sends::next_action`] after every mutation, while it still holds the
/// table, so actions are carried out in the order they happened.
#[derive(Debug)]
pub struct Sends<F: SendFrame, E> {
    next_id: u32,
    unicasts: Unicasts<F, E>,
    unrouted_unicasts: UnroutedUnicasts<F, E>,
    broadcasts: Broadcasts<F, E>,
    gpdfs: Gpdfs<F, E>,
    /// The broadcast carrying the latest route request toward a destination, while it
    /// still has copies to send. Kept to stop those copies when the discovery is
    /// replaced or abandoned.
    route_requests: FlatMap<Nwk, SendId>,
    /// The broadcast relaying another router's route request, by originator and
    /// request identifier, while it still has copies to send. Kept to stop those copies
    /// when a cheaper copy of the request is relayed.
    relayed_route_requests: FlatMap<(Nwk, RouteRequestId), SendId>,
    outbox: Outbox<F, E>,
}

impl<F: SendFrame, E> Default for Sends<F, E> {
    fn default() -> Self {
        Self {
            next_id: 0,
            unicasts: Unicasts::default(),
            unrouted_unicasts: UnroutedUnicasts::default(),
            broadcasts: Broadcasts::default(),
            gpdfs: Gpdfs::default(),
            route_requests: FlatMap::new(),
            relayed_route_requests: FlatMap::new(),
            outbox: VecDeque::new(),
        }
    }
}

impl<F: SendFrame, E: From<SendFailure>> Sends<F, E> {
    const fn next_id(&mut self) -> SendId {
        let id = SendId(self.next_id);
        self.next_id += 1;
        id
    }

    /// The oldest action a mutation queued.
    pub fn next_action(&mut self) -> Option<Action<F, E>> {
        self.outbox.pop_front()
    }

    /// Enqueue a unicast with a known next hop.
    pub fn enqueue_unicast(
        &mut self,
        unicast: Unicast<F>,
        now: Instant,
        tunables: &Tunables,
    ) -> SendId {
        let id = self.next_id();
        self.unicasts
            .enqueue(id, unicast, now, None, None, tunables);
        id
    }

    /// Enqueue a broadcast's copy for one sleepy child (spec 3.6.6).
    pub fn enqueue_broadcast_copy(
        &mut self,
        broadcast: SendId,
        unicast: Unicast<F>,
        now: Instant,
        tunables: &Tunables,
    ) -> SendId {
        let id = self.next_id();
        self.unicasts
            .enqueue(id, unicast, now, None, Some(broadcast), tunables);
        id
    }

    /// Enqueue a unicast with no route yet, held until a timer pass finds it a next
    /// hop. The caller tells the routing table a route is wanted.
    pub fn enqueue_unrouted_unicast(
        &mut self,
        send: UnroutedUnicast<F>,
        now: Instant,
        tunables: &Tunables,
    ) -> SendId {
        let id = self.next_id();
        self.unrouted_unicasts.enqueue(id, send, now, tunables);
        id
    }

    /// Enqueue a broadcast. Its first copy goes out on the next tick its schedule says
    /// it is due (a `Once` schedule queues it right away).
    pub fn enqueue_broadcast(
        &mut self,
        broadcast: Broadcast<F>,
        now: Instant,
        tunables: &Tunables,
    ) -> SendId
    where
        F: Clone,
    {
        let id = self.next_id();
        self.broadcasts.enqueue(id, broadcast, now, tunables);
        id
    }

    /// Hold a GPDF until its GPD listens, replacing the one still held for it.
    pub fn enqueue_gpdf(&mut self, gpdf: Gpdf<F>, now: Instant) -> SendId {
        let id = self.next_id();
        self.gpdfs.enqueue(id, gpdf, now, &mut self.outbox);
        id
    }

    /// A GPDF after which `target` listens. `accept` decides on the frame held for it:
    /// `Ok(true)` queues it to answer `trigger`, `Ok(false)` ignores the trigger, and an
    /// error fails the send.
    pub fn gpdf_triggered(
        &mut self,
        target: GpdfTarget,
        trigger: GpdfTrigger,
        now: Instant,
        accept: impl FnOnce(&F) -> Result<bool, E>,
    ) {
        self.gpdfs
            .triggered(target, trigger, now, accept, &mut self.outbox);
    }

    /// Lend the highest-priority frame queued for `phy` (oldest first within a
    /// priority) to its sender, which must hand it back through `transmitted`. A frame
    /// past its deadline is never lent: once in a PHY its deadline no longer applies.
    ///
    /// `unicast_phy` picks the PHY for a unicast's next attempt, from its frame and
    /// next hop. A frame held for a sleepy child's poll goes over the radio, as do
    /// GPDFs.
    pub fn dequeue(
        &mut self,
        now: Instant,
        phy: PhyIndex,
        unicast_phy: impl FnMut(&F, Nwk) -> PhyIndex,
    ) -> Option<InFlight<F>> {
        #[derive(Clone, Copy)]
        enum Table {
            Unicasts,
            Broadcasts,
            Gpdfs,
        }

        let unicast = self
            .unicasts
            .best_queued(now, phy, unicast_phy)
            .map(|(id, priority)| (id, priority, Table::Unicasts));
        let broadcast = self
            .broadcasts
            .best_queued(now, phy)
            .map(|(id, priority)| (id, priority, Table::Broadcasts));
        let gpdf = self
            .gpdfs
            .best_queued(now)
            .filter(|_| phy == PhyIndex::Radio)
            .map(|(id, priority)| (id, priority, Table::Gpdfs));

        // Higher priority first; between equal priorities the older send (lower id)
        let (id, _, table) = [unicast, broadcast, gpdf]
            .into_iter()
            .flatten()
            .max_by_key(|(id, priority, _)| (*priority, Reverse(*id)))?;

        Some(match table {
            Table::Unicasts => self.unicasts.dequeue(id, phy),
            Table::Broadcasts => self.broadcasts.dequeue(id, phy),
            Table::Gpdfs => self.gpdfs.dequeue(id),
        })
    }

    /// The sender's report for a lent frame, which comes back with it. `retry_delay`
    /// is how long a failed unicast waits before its next attempt;
    /// `passive_ack_interval` how long a passive-ack broadcast waits before its next
    /// copy.
    pub fn transmitted(
        &mut self,
        in_flight: InFlight<F>,
        result: Result<Delivery, TransmitError<E>>,
        now: Instant,
        retry_delay: Duration,
        passive_ack_interval: Duration,
    ) {
        let InFlight {
            id,
            frame,
            transmit,
            phy,
        } = in_flight;

        // Each kind of transmit only ever comes from its own table
        match transmit {
            Transmit::Unicast { .. } => {
                self.unicasts.transmitted(
                    id,
                    frame,
                    result.map(drop),
                    now,
                    retry_delay,
                    &mut self.outbox,
                );
            }
            Transmit::Broadcast => {
                self.broadcasts.transmitted(
                    id,
                    phy,
                    frame,
                    result,
                    now,
                    passive_ack_interval,
                    &mut self.outbox,
                );
            }
            Transmit::Gpdf(_) => {
                self.gpdfs
                    .transmitted(id, frame, result.map(drop), now, &mut self.outbox);
            }
        }
    }

    /// 802.15.4 spec 6.7.3: a MAC Data Request extracts the oldest frame awaiting the
    /// polling device. Returns whether one was queued for the sender.
    pub fn poll(&mut self, eui64: Option<Eui64>, nwk: Option<Nwk>, now: Instant) -> bool {
        self.unicasts.poll(eui64, nwk, now)
    }

    /// An end-to-end APS ack arrived.
    pub fn aps_ack_received(&mut self, ack: &ApsAckData) {
        self.unicasts.ack_received(ack, &mut self.outbox);
    }

    /// Whether any unrouted send waits for a route to `destination`.
    pub fn has_unrouted(&self, destination: Nwk) -> bool {
        self.unrouted_unicasts.has_sends_to(destination)
    }

    /// The driver broadcast `request`, a route request toward `destination`. Copies of
    /// the request it replaces still to come are not sent.
    pub fn route_request_sent(&mut self, destination: Nwk, request: SendId) {
        if let Some(previous) = self.route_requests.insert(destination, request) {
            self.broadcasts.stop(previous, &mut self.outbox);
        }
    }

    /// The driver relayed `relay`, a copy of `originator`'s route request `request_id`.
    /// Copies still to come of the copy it relayed before are not sent: a cheaper path
    /// replaced theirs (spec 3.6.4.5.1.4 allows discarding them).
    pub fn route_request_relayed(
        &mut self,
        originator: Nwk,
        request_id: RouteRequestId,
        relay: SendId,
    ) {
        if let Some(previous) = self
            .relayed_route_requests
            .insert((originator, request_id), relay)
        {
            self.broadcasts.stop(previous, &mut self.outbox);
        }
    }

    /// Fail every unrouted send to `destination`: no route to it will be found. Copies
    /// of its route request still to come are not sent.
    pub fn fail_unrouted(&mut self, destination: Nwk) {
        self.unrouted_unicasts.fail(destination, &mut self.outbox);

        if let Some(request) = self.route_requests.remove(&destination) {
            self.broadcasts.stop(request, &mut self.outbox);
        }
    }

    /// Move every unrouted send that `route` finds a next hop for.
    fn route_unicasts(
        &mut self,
        now: Instant,
        tunables: &Tunables,
        mut route: impl FnMut(&mut F) -> Option<Routed>,
    ) {
        // A send without a next hop stays held
        for (id, unrouted, routed) in self.unrouted_unicasts.take_routed(&mut route) {
            // The send keeps the deadline it was held with
            self.unicasts.enqueue(
                id,
                Unicast {
                    frame: unrouted.frame,
                    priority: unrouted.priority,
                    confirm: unrouted.confirm,
                    next_hop: routed.next_hop,
                    poll_address: routed.poll_address,
                },
                now,
                Some(unrouted.deadline),
                None,
                tunables,
            );
        }
    }

    /// Deliver every broadcast whose passive-ack quorum `heard` says was heard. `heard`
    /// is asked about each broadcast still waiting for its quorum, by its key.
    pub fn deliver_broadcasts(&mut self, heard: impl FnMut((Nwk, u8)) -> bool) {
        self.broadcasts.deliver(heard, &mut self.outbox);
    }

    /// A secondary PHY went down: broadcasts send no further copy on it. Unicasts need
    /// nothing here, since each picks its PHY when it is dequeued.
    pub fn phy_down(&mut self, phy: PhyIndex) {
        self.broadcasts.phy_down(phy, &mut self.outbox);
    }

    /// Fail the frames awaiting a device's poll under `nwk`, and under `eui64` when
    /// given: it is no longer a child, or it rejoined.
    pub fn drop_indirect_unicasts(&mut self, eui64: Option<Eui64>, nwk: Nwk) {
        self.unicasts.drop_indirect(eui64, nwk, &mut self.outbox);
    }

    /// Empty every table and settle each send that was still live as cancelled, for
    /// the driver to fail: the stack is shutting down, so no send is ever reported on
    /// again. A frame on loan to the radio is left with the sender that holds it.
    pub fn abandon(&mut self) {
        self.unicasts.abandon(&mut self.outbox);
        self.unrouted_unicasts.abandon(&mut self.outbox);
        self.broadcasts.abandon(&mut self.outbox);
        self.gpdfs.abandon(&mut self.outbox);
        self.route_requests.clear();
        self.relayed_route_requests.clear();
    }

    /// Cancel a send. Returns whether it was cancelled: not if it is unknown, already
    /// over, or in the radio right now (its own report settles it within the radio's
    /// timeout).
    pub fn cancel(&mut self, id: SendId) -> bool {
        if self.unicasts.contains(id) {
            self.unicasts.cancel(id, &mut self.outbox)
        } else if self.unrouted_unicasts.contains(id) {
            self.unrouted_unicasts.cancel(id, &mut self.outbox);
            true
        } else if self.gpdfs.contains(id) {
            self.gpdfs.cancel(id, &mut self.outbox)
        } else {
            self.cancel_broadcast(id)
        }
    }

    /// Cancel every send whose frame `pick` picks, broadcasts with their copies to
    /// sleepy children. A frame in the radio right now is left to its own report.
    pub fn cancel_where(&mut self, mut pick: impl FnMut(&F) -> bool) {
        self.unicasts.cancel_where(&mut pick, &mut self.outbox);
        self.unrouted_unicasts
            .cancel_where(&mut pick, &mut self.outbox);
        for id in self.broadcasts.ids_where(&mut pick) {
            self.cancel_broadcast(id);
        }
    }

    /// Cancel a broadcast with its sleepy child copies, or nothing if any is in the radio.
    fn cancel_broadcast(&mut self, id: SendId) -> bool {
        if self.unicasts.copy_transmitting(id) {
            return false;
        }

        if !self.broadcasts.cancel(id, &mut self.outbox) {
            return false;
        }
        self.unicasts.cancel_copies(id, &mut self.outbox);
        true
    }

    /// The timer pass over the four tables.
    pub fn tick(
        &mut self,
        now: Instant,
        tunables: &Tunables,
        // How a held frame is sent once it has a route, `None` while it has none
        route: impl FnMut(&mut F) -> Option<Routed>,
    ) {
        // Fail the sends past their deadline first, so routing never revives one
        self.unrouted_unicasts.tick(now, &mut self.outbox);
        self.route_unicasts(now, tunables, route);

        self.unicasts.tick(now, &mut self.outbox);
        self.broadcasts.tick(now, &mut self.outbox);
        self.gpdfs.tick(now, &mut self.outbox);

        // A route request with no copy left to send needs no stopping
        self.route_requests
            .retain(|_, request| self.broadcasts.contains(*request));
        self.relayed_route_requests
            .retain(|_, relay| self.broadcasts.contains(*relay));
    }

    /// When the timer must next run, or `None` when nothing is waiting on time.
    pub fn next_wake(&self) -> Option<Instant> {
        [
            self.unicasts.next_wake(),
            self.unrouted_unicasts.next_wake(),
            self.broadcasts.next_wake(),
            self.gpdfs.next_wake(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// The source address match table the radio should hold.
    /// `short_address` is the address a device polls with besides its EUI64.
    pub fn poll_addresses(&self, short_address: impl Fn(Eui64) -> Option<Nwk>) -> SrcMatchTable {
        self.unicasts.poll_addresses(short_address)
    }

    /// Whether a device has a frame awaiting its poll under this exact address.
    pub fn has_unicast_awaiting_poll(&self, address: Ieee802154Address) -> bool {
        self.unicasts.has_awaiting_poll(address)
    }
}
