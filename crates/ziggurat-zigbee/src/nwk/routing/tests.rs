use alloc::vec;
use alloc::vec::Vec;
use core::time::Duration;

use ziggurat_ieee_802154::types::Nwk;

use crate::Instant;
use crate::nwk::commands::NwkRouteRequestManyToOne;

use super::*;

const OWN: Nwk = Nwk(0x0000);
const DEVICE: Nwk = Nwk(0x1111);
const OTHER_DEVICE: Nwk = Nwk(0x2222);
const ROUTER: Nwk = Nwk(0x3333);
const NEIGHBOR: Nwk = Nwk(0x4444);

const START: Instant = Instant::from_micros(0);
const ROUTE_DISCOVERY_TIME: Duration = Duration::from_secs(10);
const MAX_SOURCE_ROUTE: u8 = 11;
const ROUTER_AGE_LIMIT: u8 = 3;
const ACTIVITY: ActivityParams = ActivityParams {
    initial_count: ROUTER_AGE_LIMIT,
    period: Duration::from_secs(15),
};

/// A route request relayed to us by `NEIGHBOR`.
#[derive(Clone, Copy)]
struct RouteRequest {
    originator: Nwk,
    destination: Nwk,
    path_cost: u8,
}

/// Receive a route request. Returns whether it was accepted as new or as a better path.
fn receive(routing: &mut Routing, request: RouteRequest, now: Instant) -> bool {
    routing
        .accept_route_request(
            request.originator,
            1,
            request.destination,
            NEIGHBOR,
            request.path_cost,
            NwkRouteRequestManyToOne::NotManyToOne,
            now,
            ROUTE_DISCOVERY_TIME,
            ACTIVITY,
        )
        .accepted
}

// Issue #88: a device that joins again never heard the route request we sent before it
// joined. Our discovery toward it must go, or it blocks a new one until it expires.
#[test]
fn test_forget_drops_our_discovery_toward_the_device() {
    let mut routing = Routing::default();
    routing.begin_discovery(OWN, DEVICE, START, ROUTE_DISCOVERY_TIME, ACTIVITY);
    assert_eq!(
        routing.own_discovery_lapse(OWN, DEVICE, START),
        Some(START + ROUTE_DISCOVERY_TIME)
    );
    assert_eq!(
        routing.route_status(DEVICE),
        Some(Status::DiscoveryUnderway)
    );

    routing.forget(OWN, DEVICE, START, ACTIVITY);

    assert_eq!(routing.own_discovery_lapse(OWN, DEVICE, START), None);
    assert_eq!(routing.route_status(DEVICE), None);
}

#[test]
fn test_recent_activity_decays_on_an_inactive_route() {
    let period = Duration::from_secs(15);
    let mut routing = Routing::default();
    routing.restore_route(DEVICE, NEIGHBOR, 3, START, ACTIVITY);
    routing.invalidate_via(NEIGHBOR);
    assert_eq!(routing.route_status(DEVICE), Some(Status::Inactive));

    routing.decay_activity(START + period, period);

    let entry = routing.entries().next().unwrap();
    assert_eq!(entry.recent_activity, Activity::new(ROUTER_AGE_LIMIT - 1));
}

#[test]
fn test_new_route_is_not_charged_for_time_before_it_existed() {
    // Created a minute in: the minute before must not decay its counter
    let created = START + Duration::from_secs(60);
    let mut routing = Routing::default();
    routing.restore_route(DEVICE, NEIGHBOR, 3, created, ACTIVITY);

    routing.decay_activity(created + Duration::from_secs(1), ACTIVITY.period);

    let entry = routing.entries().next().unwrap();
    assert_eq!(entry.recent_activity.count(), ROUTER_AGE_LIMIT - 1);
}

#[test]
fn test_forget_drops_the_route_and_the_route_record() {
    let mut routing = Routing::default();
    routing.restore_route(DEVICE, NEIGHBOR, 3, START, ACTIVITY);
    routing.store_route_record(DEVICE, vec![ROUTER]);
    assert!(
        routing
            .route_to(DEVICE, MAX_SOURCE_ROUTE, |_| true)
            .is_some()
    );

    routing.forget(OWN, DEVICE, START, ACTIVITY);

    assert_eq!(routing.next_hop(DEVICE), None);
    assert_eq!(routing.route_to(DEVICE, MAX_SOURCE_ROUTE, |_| true), None);
}

#[test]
fn test_forget_leaves_other_destinations_alone() {
    let mut routing = Routing::default();
    routing.restore_route(OTHER_DEVICE, NEIGHBOR, 3, START, ACTIVITY);
    routing.begin_discovery(OWN, ROUTER, START, ROUTE_DISCOVERY_TIME, ACTIVITY);

    routing.forget(OWN, DEVICE, START, ACTIVITY);

    assert_eq!(routing.next_hop(OTHER_DEVICE), Some(NEIGHBOR));
    assert_eq!(
        routing.own_discovery_lapse(OWN, ROUTER, START),
        Some(START + ROUTE_DISCOVERY_TIME)
    );
}

// Route requests bypass the broadcast transaction table, so the discovery entry is the
// only duplicate check for a relayed request. Forgetting its originator must not make
// a late copy look new, or we rebroadcast it.
#[test]
fn test_forget_keeps_the_duplicate_check_for_a_request_the_device_originated() {
    let mut routing = Routing::default();
    let request = RouteRequest {
        originator: DEVICE,
        destination: OTHER_DEVICE,
        path_cost: 5,
    };
    assert!(receive(&mut routing, request, START));

    routing.forget(OWN, DEVICE, START, ACTIVITY);

    let late_copy = RouteRequest {
        path_cost: 7,
        ..request
    };
    assert!(!receive(&mut routing, late_copy, START));
}

#[test]
fn test_forget_keeps_the_duplicate_check_for_a_request_toward_the_device() {
    let mut routing = Routing::default();
    let request = RouteRequest {
        originator: OTHER_DEVICE,
        destination: DEVICE,
        path_cost: 5,
    };
    assert!(receive(&mut routing, request, START));

    routing.forget(OWN, DEVICE, START, ACTIVITY);

    let late_copy = RouteRequest {
        path_cost: 7,
        ..request
    };
    assert!(!receive(&mut routing, late_copy, START));
}

// A device that rejoins while we relay another router's discovery toward it can answer
// that discovery. Forgetting its old route must leave the reply a routing entry to
// land on, or we drop it and the other router gets no route through us.
#[test]
fn test_forget_keeps_a_relayed_discovery_toward_the_device_answerable() {
    let mut routing = Routing::default();
    let request = RouteRequest {
        originator: ROUTER,
        destination: DEVICE,
        path_cost: 5,
    };
    assert!(receive(&mut routing, request, START));
    routing.note_relayed_discovery(DEVICE, START, ACTIVITY);

    routing.forget(OWN, DEVICE, START, ACTIVITY);
    assert_eq!(
        routing.route_status(DEVICE),
        Some(Status::DiscoveryUnderway)
    );

    let reply = routing.accept_route_reply(OWN, ROUTER, 1, DEVICE, DEVICE, 1, START, ACTIVITY);
    assert_eq!(
        reply.disposition,
        RouteReplyDisposition::Relay {
            next_hop: NEIGHBOR,
            path_cost: 1
        }
    );
    assert_eq!(routing.next_hop(DEVICE), Some(DEVICE));
}

// The placeholder holds no route: once the relayed discovery lapses, it goes too.
#[test]
fn test_forget_placeholder_for_a_relayed_discovery_expires_with_it() {
    let mut routing = Routing::default();
    let request = RouteRequest {
        originator: ROUTER,
        destination: DEVICE,
        path_cost: 5,
    };
    assert!(receive(&mut routing, request, START));
    routing.restore_route(DEVICE, OTHER_DEVICE, 3, START, ACTIVITY);
    routing.note_relayed_discovery(DEVICE, START, ACTIVITY);

    routing.forget(OWN, DEVICE, START, ACTIVITY);
    assert_eq!(routing.next_hop(DEVICE), None);
    assert_eq!(
        routing.route_status(DEVICE),
        Some(Status::DiscoveryUnderway)
    );

    // Any later request runs the expiry
    let unrelated = RouteRequest {
        originator: OTHER_DEVICE,
        destination: NEIGHBOR,
        path_cost: 5,
    };
    let after_expiry = START + ROUTE_DISCOVERY_TIME + Duration::from_secs(1);
    receive(&mut routing, unrelated, after_expiry);

    assert_eq!(routing.route_status(DEVICE), None);
}

// A relayed request marks its destination `DiscoveryUnderway`. Only the expiry of the
// discovery entry retires that mark, so the entry must survive forgetting the
// originator.
#[test]
fn test_relayed_discovery_still_expires_after_its_originator_is_forgotten() {
    let mut routing = Routing::default();
    let request = RouteRequest {
        originator: DEVICE,
        destination: OTHER_DEVICE,
        path_cost: 5,
    };
    assert!(receive(&mut routing, request, START));
    routing.note_relayed_discovery(OTHER_DEVICE, START, ACTIVITY);
    assert_eq!(
        routing.route_status(OTHER_DEVICE),
        Some(Status::DiscoveryUnderway)
    );

    routing.forget(OWN, DEVICE, START, ACTIVITY);

    // Any later request runs the expiry
    let unrelated = RouteRequest {
        originator: ROUTER,
        destination: NEIGHBOR,
        path_cost: 5,
    };
    let after_expiry = START + ROUTE_DISCOVERY_TIME + Duration::from_secs(1);
    receive(&mut routing, unrelated, after_expiry);

    assert_eq!(routing.route_status(OTHER_DEVICE), None);
}

// Most route records repeat what is stored. Only a changed one is reported.
#[test]
fn test_route_record_reports_only_a_changed_source_route() {
    let mut routing = Routing::default();
    let changed = RouteRecordChange {
        source: true,
        any: true,
    };
    let unchanged = RouteRecordChange {
        source: false,
        any: false,
    };

    let first = routing.store_route_record(DEVICE, vec![ROUTER, NEIGHBOR]);
    let repeat = routing.store_route_record(DEVICE, vec![ROUTER, NEIGHBOR]);
    let new_path = routing.store_route_record(DEVICE, vec![NEIGHBOR]);

    assert_eq!([first, repeat, new_path], [changed, unchanged, changed]);
}

// A record also carries the routes to its relays. An unchanged record restores a relay
// route that was dropped: the device's own route is the same, but a send held for the
// relay can be routed again.
#[test]
fn test_unchanged_route_record_reports_a_relay_route_it_restores() {
    let mut routing = Routing::default();
    routing.store_route_record(DEVICE, vec![ROUTER, NEIGHBOR]);
    assert!(routing.remove_route_record(ROUTER));

    let change = routing.store_route_record(DEVICE, vec![ROUTER, NEIGHBOR]);

    assert_eq!(
        change,
        RouteRecordChange {
            source: false,
            any: true,
        }
    );
    assert_eq!(
        routing.route_to(ROUTER, MAX_SOURCE_ROUTE, |_| true),
        Some(Route::SourceRouted(vec![NEIGHBOR]))
    );
}

// With source routes turned off, a route record with no relays is still a direct route
#[test]
fn test_empty_route_record_is_used_with_source_routes_off() {
    let mut routing = Routing::default();
    routing.store_route_record(DEVICE, vec![]);
    routing.store_route_record(OTHER_DEVICE, vec![ROUTER]);

    assert_eq!(
        routing.route_to(DEVICE, 0, |_| true),
        Some(Route::NextHop(DEVICE))
    );
    assert_eq!(routing.route_to(OTHER_DEVICE, 0, |_| true), None);
}

// A route record wins over the routing table, so a reported failure must remove it
// too, whether it is direct or a source route.
#[test]
fn test_forget_route_to_drops_the_route_record_and_the_routing_entry() {
    for relays in [vec![], vec![ROUTER]] {
        let mut routing = Routing::default();
        routing.restore_route(DEVICE, NEIGHBOR, 3, START, ACTIVITY);
        routing.store_route_record(DEVICE, relays);

        assert!(routing.forget_route_to(DEVICE));
        assert_eq!(routing.route_to(DEVICE, MAX_SOURCE_ROUTE, |_| true), None);
    }
}

#[test]
fn test_forget_route_to_reports_only_a_removed_route_record() {
    let mut routing = Routing::default();
    routing.restore_route(DEVICE, NEIGHBOR, 3, START, ACTIVITY);

    assert!(!routing.forget_route_to(DEVICE));
    assert_eq!(routing.next_hop(DEVICE), None);
}

#[test]
fn test_forget_route_to_leaves_other_destinations_alone() {
    let mut routing = Routing::default();
    routing.store_route_record(DEVICE, vec![ROUTER]);

    routing.forget_route_to(DEVICE);

    assert_eq!(
        routing.route_to(ROUTER, MAX_SOURCE_ROUTE, |_| true),
        Some(Route::NextHop(ROUTER))
    );
}

/// A frame of ours wants a route to `DEVICE`. Returns whether that starts a discovery.
fn want(routing: &mut Routing, now: Instant, attempts: u8) -> bool {
    routing
        .want_route(OWN, DEVICE, now, ROUTE_DISCOVERY_TIME, attempts, ACTIVITY)
        .is_some()
}

/// Run a timer pass, with a frame still waiting for the route or not.
fn tick(routing: &mut Routing, now: Instant, wanted: bool) -> DiscoveryTick {
    routing.tick_discoveries(OWN, now, ROUTE_DISCOVERY_TIME, ACTIVITY, |_| wanted)
}

#[test]
fn test_wanting_a_route_starts_one_discovery() {
    let mut routing = Routing::default();

    assert!(want(&mut routing, START, 1));
    assert!(!want(&mut routing, START, 1));

    assert_eq!(
        routing.route_status(DEVICE),
        Some(Status::DiscoveryUnderway)
    );
    assert_eq!(
        routing.next_discovery_lapse(OWN, START),
        Some(START + ROUTE_DISCOVERY_TIME)
    );
}

// Spec 3.6.4.5.1.7: an unanswered discovery deletes its routing entry.
#[test]
fn test_lapsed_discovery_without_a_restart_makes_the_destination_unreachable() {
    let mut routing = Routing::default();
    assert!(want(&mut routing, START, 1));

    let lapsed = START + ROUTE_DISCOVERY_TIME;
    assert_eq!(tick(&mut routing, lapsed, true).unreachable, vec![DEVICE]);

    assert_eq!(routing.route_status(DEVICE), None);
    // The next frame starts over
    assert!(want(&mut routing, lapsed, 1));
}

#[test]
fn test_lapsed_discovery_is_restarted_while_a_frame_waits() {
    let mut routing = Routing::default();
    assert!(want(&mut routing, START, 2));

    let lapsed = START + ROUTE_DISCOVERY_TIME;
    let restarted = tick(&mut routing, lapsed, true).restarted;

    assert_eq!(restarted.len(), 1);
    assert_eq!(restarted[0].0, DEVICE);
    assert_eq!(
        routing.next_discovery_lapse(OWN, lapsed),
        Some(lapsed + ROUTE_DISCOVERY_TIME)
    );

    // The restart was the last one
    let lapsed_again = lapsed + ROUTE_DISCOVERY_TIME;
    assert_eq!(
        tick(&mut routing, lapsed_again, true).unreachable,
        vec![DEVICE]
    );
}

// A discovery nothing waits on is over, not failed: it is neither restarted nor
// reported.
#[test]
fn test_lapsed_discovery_nothing_waits_on_ends_quietly() {
    let mut routing = Routing::default();
    assert!(want(&mut routing, START, 2));

    let lapsed = START + ROUTE_DISCOVERY_TIME;
    assert_eq!(tick(&mut routing, lapsed, false), DiscoveryTick::default());

    assert!(want(&mut routing, lapsed, 2));
}

#[test]
fn test_live_discovery_is_left_alone() {
    let mut routing = Routing::default();
    assert!(want(&mut routing, START, 1));

    let live = START + Duration::from_secs(1);
    assert_eq!(tick(&mut routing, live, true), DiscoveryTick::default());
    assert_eq!(tick(&mut routing, live, false), DiscoveryTick::default());
}

// The route request is on the network whatever became of the frames that wanted it.
// A later frame waits on it, and it is that frame's one attempt.
#[test]
fn test_new_frame_waits_on_a_discovery_whose_frames_are_gone() {
    let mut routing = Routing::default();
    assert!(want(&mut routing, START, 1));

    let live = START + Duration::from_secs(1);
    assert_eq!(tick(&mut routing, live, false), DiscoveryTick::default());
    assert!(!want(&mut routing, live, 1));

    let lapsed = START + ROUTE_DISCOVERY_TIME;
    assert_eq!(tick(&mut routing, lapsed, true).unreachable, vec![DEVICE]);
}

// Spec 3.6.4.3: relaying a route request also marks the destination's entry as
// `DiscoveryUnderway`. A frame of ours does not wait on another router's discovery.
#[test]
fn test_relayed_discovery_toward_the_destination_is_not_ours() {
    let mut routing = Routing::default();
    let request = RouteRequest {
        originator: ROUTER,
        destination: DEVICE,
        path_cost: 3,
    };
    assert!(receive(&mut routing, request, START));
    routing.note_relayed_discovery(DEVICE, START, ACTIVITY);

    assert!(want(&mut routing, START, 1));
}

#[test]
fn test_relayed_discovery_does_not_keep_ours_alive() {
    let mut routing = Routing::default();
    assert!(want(&mut routing, START, 1));

    let request = RouteRequest {
        originator: ROUTER,
        destination: DEVICE,
        path_cost: 3,
    };
    assert!(receive(
        &mut routing,
        request,
        START + Duration::from_secs(5)
    ));

    let lapsed = START + ROUTE_DISCOVERY_TIME;
    assert_eq!(routing.next_discovery_lapse(OWN, lapsed), None);
    assert_eq!(tick(&mut routing, lapsed, true).unreachable, vec![DEVICE]);
}

// A relay can report an earlier frame undeliverable after the next frame started a
// discovery. The report is about the old route. The discovery must still take its reply.
#[test]
fn test_removing_the_route_keeps_a_discovery_underway() {
    let mut routing = Routing::default();
    routing.restore_route(DEVICE, NEIGHBOR, 3, START, ACTIVITY);
    assert!(routing.remove_route(DEVICE));

    let request_id = routing
        .want_route(OWN, DEVICE, START, ROUTE_DISCOVERY_TIME, 1, ACTIVITY)
        .unwrap();
    assert!(!routing.remove_route(DEVICE));
    assert!(!routing.forget_route_to(DEVICE));

    let reply = reply(&mut routing, request_id, START);
    assert_eq!(reply.disposition, RouteReplyDisposition::Established);
    assert_eq!(routing.next_hop(DEVICE), Some(NEIGHBOR));
}

/// `DEVICE` answers our route request through `NEIGHBOR`.
fn reply(routing: &mut Routing, request_id: RouteRequestId, now: Instant) -> RouteReplyOutcome {
    routing.accept_route_reply(OWN, OWN, request_id, DEVICE, NEIGHBOR, 3, now, ACTIVITY)
}

/// Start a discovery toward `DEVICE` and have the device answer it.
fn answered_discovery(routing: &mut Routing, attempts: u8) {
    let request_id = routing
        .want_route(OWN, DEVICE, START, ROUTE_DISCOVERY_TIME, attempts, ACTIVITY)
        .unwrap();

    let reply = reply(routing, request_id, START);
    assert_eq!(reply.disposition, RouteReplyDisposition::Established);
    assert_eq!(routing.next_hop(DEVICE), Some(NEIGHBOR));
}

// The reply makes the route active, so no discovery is underway any more. If the route
// is lost later, the next frame starts a new discovery instead of waiting on a request
// that was already answered.
#[test]
fn test_frame_after_an_answered_discovery_starts_a_new_one() {
    let mut routing = Routing::default();
    answered_discovery(&mut routing, 1);

    assert_eq!(tick(&mut routing, START, false), DiscoveryTick::default());

    routing.invalidate_via(NEIGHBOR);
    assert!(want(&mut routing, START, 1));
}

// Relaying another router's route request marks the entry `DiscoveryUnderway` again.
// Our answered discovery is still in the table, but its request is spent.
#[test]
fn test_relayed_discovery_does_not_revive_our_answered_one() {
    let mut routing = Routing::default();
    answered_discovery(&mut routing, 1);
    assert_eq!(tick(&mut routing, START, false), DiscoveryTick::default());
    routing.invalidate_via(NEIGHBOR);

    let request = RouteRequest {
        originator: ROUTER,
        destination: DEVICE,
        path_cost: 3,
    };
    assert!(receive(&mut routing, request, START));
    routing.note_relayed_discovery(DEVICE, START, ACTIVITY);
    assert_eq!(
        routing.route_status(DEVICE),
        Some(Status::DiscoveryUnderway)
    );

    assert!(want(&mut routing, START, 1));
}

// A reply can carry the highest path cost. It still answers the discovery.
#[test]
fn test_reply_with_the_highest_path_cost_answers_the_discovery() {
    let mut routing = Routing::default();
    let request_id = routing
        .want_route(OWN, DEVICE, START, ROUTE_DISCOVERY_TIME, 1, ACTIVITY)
        .unwrap();

    let reply = routing.accept_route_reply(
        OWN,
        OWN,
        request_id,
        DEVICE,
        NEIGHBOR,
        u8::MAX,
        START,
        ACTIVITY,
    );
    assert_eq!(reply.disposition, RouteReplyDisposition::Established);
    assert_eq!(tick(&mut routing, START, false), DiscoveryTick::default());

    routing.invalidate_via(NEIGHBOR);
    routing.note_relayed_discovery(DEVICE, START, ACTIVITY);

    assert!(want(&mut routing, START, 1));
}

// The route can be lost between the reply and the pass that would have released the
// held frame. The frame must not be left waiting with no discovery behind it.
#[test]
fn test_answered_discovery_is_restarted_for_a_frame_its_route_did_not_release() {
    let mut routing = Routing::default();
    answered_discovery(&mut routing, 2);
    routing.invalidate_via(NEIGHBOR);

    assert_eq!(tick(&mut routing, START, true).restarted.len(), 1);

    // With no restart left the frame fails instead
    let mut routing = Routing::default();
    answered_discovery(&mut routing, 1);
    routing.invalidate_via(NEIGHBOR);

    assert_eq!(tick(&mut routing, START, true).unreachable, vec![DEVICE]);
}

#[test]
fn test_forget_ends_our_discovery_toward_the_device() {
    let mut routing = Routing::default();
    assert!(want(&mut routing, START, 1));

    routing.forget(OWN, DEVICE, START, ACTIVITY);

    assert_eq!(routing.next_discovery_lapse(OWN, START), None);
    assert!(want(&mut routing, START, 1));
}

// Nothing wakes the timer for a discovery no frame waits on, so its entry can outlive
// its expiry. A reply must not find it.
#[test]
fn test_reply_to_a_lapsed_discovery_is_dropped() {
    let mut routing = Routing::default();
    let request_id = routing
        .want_route(OWN, DEVICE, START, ROUTE_DISCOVERY_TIME, 1, ACTIVITY)
        .unwrap();

    let late = reply(&mut routing, request_id, START + ROUTE_DISCOVERY_TIME);

    assert_eq!(late.disposition, RouteReplyDisposition::Drop);
    assert_eq!(routing.route_status(DEVICE), None);
}

/// One event in the life of our route discovery toward `DEVICE`.
#[derive(Debug, Clone, Copy)]
enum Step {
    /// A frame is held for the route.
    Hold,
    /// The held frames are gone: cancelled, or past their deadline.
    Release,
    /// Time passes until every discovery has lapsed.
    Lapse,
    Tick,
    /// The device answers the latest discovery.
    Reply,
    /// We relay another router's route request toward the device.
    Relay,
    /// A router reports that it could not deliver a frame of ours to the device: a
    /// route we had is lost.
    ForgetRoute,
}

const STEPS: [Step; 7] = [
    Step::Hold,
    Step::Release,
    Step::Lapse,
    Step::Tick,
    Step::Reply,
    Step::Relay,
    Step::ForgetRoute,
];

/// What `Routing` should hold about `DEVICE`.
#[derive(Debug, Default)]
struct Model {
    /// A frame waits for the route.
    wanted: bool,
    /// How many more discoveries the waiting frames may get. Kept from the first frame
    /// that wants the route until a pass finds no frame waiting, or gives up.
    discoveries_left: Option<u8>,
    /// The status of the routing entry, if there is one.
    status: Option<Status>,
    /// A discovery we started has not lapsed.
    live: bool,
    /// A discovery we relay has not lapsed.
    relayed_live: bool,
    /// The device answered the latest discovery.
    replied: bool,
}

impl Model {
    /// A route request of ours is on the network and may still be answered. This is
    /// what a waiting frame needs, whatever the routing entry says.
    const fn request_pending(&self) -> bool {
        self.live && !self.replied
    }

    fn underway(&self) -> bool {
        self.request_pending() && self.status == Some(Status::DiscoveryUnderway)
    }

    /// Lapsed discoveries are only cleaned up by a pass, a received route request or
    /// the next discovery. The last one to go takes an unanswered routing entry with it.
    fn expire(&mut self) {
        if !self.live && !self.relayed_live && self.status == Some(Status::DiscoveryUnderway) {
            self.status = None;
        }
    }

    fn begin_discovery(&mut self) {
        self.expire();
        self.status = Some(Status::DiscoveryUnderway);
        self.live = true;
        self.replied = false;
    }
}

/// Run `steps` against `Routing` and the model, comparing them after each one.
fn check_own_discovery(steps: &[Step], attempts: u8) {
    let mut routing = Routing::default();
    let mut model = Model::default();
    let mut now = START;
    let mut request_id = None;

    for step in steps {
        match *step {
            // The driver only holds a frame when it has no route
            Step::Hold if routing.next_hop(DEVICE).is_some() => {}
            Step::Hold => {
                let started =
                    routing.want_route(OWN, DEVICE, now, ROUTE_DISCOVERY_TIME, attempts, ACTIVITY);

                // Only the first frame to wait can start a discovery, and a discovery
                // of ours that is still underway serves it
                let starts = model.discoveries_left.is_none() && !model.underway();
                assert_eq!(started.is_some(), starts, "{steps:?}");

                // The first frame to wait is never left to a request that is spent
                assert!(
                    started.is_some()
                        || model.discoveries_left.is_some()
                        || model.request_pending(),
                    "{steps:?}"
                );

                if model.discoveries_left.is_none() {
                    model.discoveries_left = Some(attempts - 1);
                }
                if let Some(started) = started {
                    request_id = Some(started);
                    model.begin_discovery();
                }
                model.wanted = true;
            }
            Step::Release => model.wanted = false,
            Step::Lapse => {
                now = now + ROUTE_DISCOVERY_TIME;
                model.live = false;
                model.relayed_live = false;
            }
            Step::Tick => {
                // The send tables go first: a held frame leaves once it has a next hop
                if routing.next_hop(DEVICE).is_some() {
                    model.wanted = false;
                }

                let tick = tick(&mut routing, now, model.wanted);
                let mut restarted = false;
                let mut unreachable = false;

                model.expire();

                match model.discoveries_left {
                    None => {}
                    Some(_) if !model.wanted => model.discoveries_left = None,
                    Some(_) if model.underway() => {}
                    Some(0) => {
                        model.discoveries_left = None;
                        // The driver fails the frames held for the destination
                        model.wanted = false;
                        unreachable = true;
                    }
                    Some(left) => {
                        model.discoveries_left = Some(left - 1);
                        model.begin_discovery();
                        restarted = true;
                    }
                }

                let destinations: Vec<Nwk> = tick.restarted.iter().map(|r| r.0).collect();
                assert_eq!(
                    destinations,
                    [DEVICE][..usize::from(restarted)],
                    "{steps:?}"
                );
                assert_eq!(
                    tick.unreachable,
                    [DEVICE][..usize::from(unreachable)],
                    "{steps:?}"
                );

                if let Some(restart) = tick.restarted.first() {
                    request_id = Some(restart.1);
                }

                // A pass leaves every waiting frame with a request that may still be
                // answered, and with a wake for when it lapses
                assert!(!model.wanted || model.request_pending(), "{steps:?}");
                assert!(
                    !model.wanted || routing.next_discovery_lapse(OWN, now).is_some(),
                    "{steps:?}"
                );
            }
            Step::Reply if model.request_pending() => {
                let reply = reply(&mut routing, request_id.unwrap(), now);
                assert_eq!(
                    reply.disposition,
                    RouteReplyDisposition::Established,
                    "{steps:?}"
                );

                // The held frames leave at the next pass, if the route is still there
                model.status = Some(Status::Active);
                model.replied = true;
            }
            // A reply that comes after its discovery lapsed is too late
            Step::Reply if !model.live && request_id.is_some() => {
                let reply = reply(&mut routing, request_id.unwrap(), now);
                assert_eq!(reply.disposition, RouteReplyDisposition::Drop, "{steps:?}");

                model.expire();
            }
            Step::Reply => {}
            Step::Relay => {
                let request = RouteRequest {
                    originator: ROUTER,
                    destination: DEVICE,
                    path_cost: 3,
                };
                assert!(receive(&mut routing, request, now), "{steps:?}");
                routing.note_relayed_discovery(DEVICE, START, ACTIVITY);

                model.expire();
                model.relayed_live = true;
                if model.status != Some(Status::Active) {
                    model.status = Some(Status::DiscoveryUnderway);
                }
            }
            Step::ForgetRoute => {
                routing.forget_route_to(DEVICE);

                // An entry that waits for a reply holds no route
                if model.status != Some(Status::DiscoveryUnderway) {
                    model.status = None;
                }
            }
        }

        assert_eq!(routing.route_status(DEVICE), model.status, "{steps:?}");
        assert_eq!(
            routing.next_discovery_lapse(OWN, now).is_some(),
            model.discoveries_left.is_some() && model.live,
            "{steps:?}"
        );

        // A frame that waits always has something that will release or fail it: a
        // route, or a count a later pass acts on
        assert!(
            !model.wanted || model.discoveries_left.is_some() || routing.next_hop(DEVICE).is_some(),
            "a frame waits with no route and nothing a pass acts on: {steps:?}"
        );
    }
}

/// Check every sequence of seven events.
fn check_every_short_sequence(attempts: u8) {
    const LENGTH: u32 = 7;

    for mut sequence in 0..STEPS.len().pow(LENGTH) {
        let mut steps = Vec::new();
        for _ in 0..LENGTH {
            steps.push(STEPS[sequence % STEPS.len()]);
            sequence /= STEPS.len();
        }

        check_own_discovery(&steps, attempts);
    }
}

#[test]
fn test_own_discovery_matches_the_model_with_one_attempt() {
    check_every_short_sequence(1);
}

#[test]
fn test_own_discovery_matches_the_model_with_two_attempts() {
    check_every_short_sequence(2);
}

/// Receive a copy of the same route request at `path_cost`, as relayed by `NEIGHBOR`.
/// The caller marks it handled if it relayed or replied to it.
fn receive_copy(routing: &mut Routing, path_cost: u8) -> RouteRequestOutcome {
    routing.accept_route_request(
        DEVICE,
        1,
        OWN,
        NEIGHBOR,
        path_cost,
        NwkRouteRequestManyToOne::NotManyToOne,
        START,
        ROUTE_DISCOVERY_TIME,
        ACTIVITY,
    )
}

#[test]
fn test_first_copy_of_a_route_request_is_fresh() {
    let mut routing = Routing::default();
    let outcome = receive_copy(&mut routing, 3);
    assert!(outcome.accepted);
    assert!(outcome.fresh);
}

// Each retry of a request (the originator sends it several times, every relay several
// more) arrives at the same cost. Relaying every one multiplied a single discovery into
// a dozen broadcasts per relay.
#[test]
fn test_equal_cost_copy_is_accepted_but_not_fresh() {
    let mut routing = Routing::default();
    let _ = receive_copy(&mut routing, 3);
    routing.note_route_request_handled(DEVICE, 1);
    let outcome = receive_copy(&mut routing, 3);
    assert!(outcome.accepted);
    assert!(!outcome.fresh);
}

#[test]
fn test_strictly_better_copy_is_fresh() {
    let mut routing = Routing::default();
    let _ = receive_copy(&mut routing, 3);
    let outcome = receive_copy(&mut routing, 2);
    assert!(outcome.accepted);
    assert!(outcome.fresh);
}

#[test]
fn test_worse_copy_is_neither_accepted_nor_fresh() {
    let mut routing = Routing::default();
    let _ = receive_copy(&mut routing, 3);
    let outcome = receive_copy(&mut routing, 4);
    assert!(!outcome.accepted);
    assert!(!outcome.fresh);
}

#[test]
fn test_equal_cost_copy_keeps_the_route_back_to_the_originator() {
    let mut routing = Routing::default();
    let _ = receive_copy(&mut routing, 3);
    let _ = receive_copy(&mut routing, 3);
    assert_eq!(routing.next_hop(DEVICE), Some(NEIGHBOR));
}

// A first copy that arrives with radius 1 is accepted but cannot be relayed. A later
// copy at the same cost, with radius to spare, has to be relayed in its place, or the
// request goes no further than this router.
#[test]
fn test_equal_cost_copy_is_fresh_while_no_copy_was_handled() {
    let mut routing = Routing::default();
    let _ = receive_copy(&mut routing, 3);
    let outcome = receive_copy(&mut routing, 3);
    assert!(outcome.accepted);
    assert!(outcome.fresh);
}

#[test]
fn test_equal_cost_copy_after_a_handled_copy_is_not_fresh() {
    let mut routing = Routing::default();
    let _ = receive_copy(&mut routing, 3);
    let _ = receive_copy(&mut routing, 3);
    routing.note_route_request_handled(DEVICE, 1);
    let outcome = receive_copy(&mut routing, 3);
    assert!(outcome.accepted);
    assert!(!outcome.fresh);
}

// A cheaper copy that cannot be relayed either leaves the cheaper cost unrelayed, even
// though a costlier copy was relayed before it.
#[test]
fn test_equal_cost_copy_is_fresh_after_an_unhandled_cheaper_copy() {
    let mut routing = Routing::default();
    let _ = receive_copy(&mut routing, 3);
    routing.note_route_request_handled(DEVICE, 1);
    assert!(receive_copy(&mut routing, 2).fresh);
    assert!(receive_copy(&mut routing, 2).fresh);
    routing.note_route_request_handled(DEVICE, 1);
    assert!(!receive_copy(&mut routing, 2).fresh);
}

// A source route only proves its links toward us. With a poor outbound link to its
// first hop, the routing table's route is used instead.
#[test]
fn test_route_to_skips_a_source_route_with_an_unusable_first_hop() {
    let mut routing = Routing::default();
    routing.restore_route(DEVICE, NEIGHBOR, 3, START, ACTIVITY);
    routing.store_route_record(DEVICE, vec![OTHER_DEVICE, ROUTER]);

    assert_eq!(
        routing.route_to(DEVICE, MAX_SOURCE_ROUTE, |hop| hop == ROUTER),
        Some(Route::SourceRouted(vec![OTHER_DEVICE, ROUTER]))
    );
    assert_eq!(
        routing.route_to(DEVICE, MAX_SOURCE_ROUTE, |hop| hop != ROUTER),
        Some(Route::NextHop(NEIGHBOR))
    );

    // With no relays the destination itself is the first hop
    routing.store_route_record(DEVICE, vec![]);
    assert_eq!(
        routing.route_to(DEVICE, MAX_SOURCE_ROUTE, |hop| hop != DEVICE),
        Some(Route::NextHop(NEIGHBOR))
    );
}

// Route refresh: a discovery toward a destination whose route stays in use until a
// strictly cheaper reply arrives.

fn refresh(routing: &mut Routing, now: Instant) -> Option<RouteRequestId> {
    routing.begin_refresh(OWN, DEVICE, now, ROUTE_DISCOVERY_TIME, ACTIVITY)
}

fn refresh_reply(routing: &mut Routing, request_id: RouteRequestId, cost: u8) -> RouteReplyOutcome {
    routing.accept_route_reply(OWN, OWN, request_id, DEVICE, ROUTER, cost, START, ACTIVITY)
}

#[test]
fn test_refresh_of_an_active_route_returns_a_request_id() {
    let mut routing = Routing::default();
    routing.restore_route(DEVICE, NEIGHBOR, 12, START, ACTIVITY);

    assert!(refresh(&mut routing, START).is_some());
}

#[test]
fn test_refresh_keeps_the_route_active_through_the_same_next_hop() {
    let mut routing = Routing::default();
    routing.restore_route(DEVICE, NEIGHBOR, 12, START, ACTIVITY);

    let _ = refresh(&mut routing, START);

    assert_eq!(routing.route_status(DEVICE), Some(Status::Active));
    assert_eq!(routing.next_hop(DEVICE), Some(NEIGHBOR));
}

#[test]
fn test_refresh_reply_with_a_strictly_cheaper_path_moves_the_route() {
    let mut routing = Routing::default();
    routing.restore_route(DEVICE, NEIGHBOR, 12, START, ACTIVITY);
    let request_id = refresh(&mut routing, START).unwrap();

    let _ = refresh_reply(&mut routing, request_id, 3);

    assert_eq!(routing.next_hop(DEVICE), Some(ROUTER));
}

#[test]
fn test_refresh_reply_with_an_equal_or_costlier_path_keeps_the_route() {
    for cost in [12, 13] {
        let mut routing = Routing::default();
        routing.restore_route(DEVICE, NEIGHBOR, 12, START, ACTIVITY);
        let request_id = refresh(&mut routing, START).unwrap();

        let reply = refresh_reply(&mut routing, request_id, cost);

        assert_eq!(reply.disposition, RouteReplyDisposition::Drop);
        assert_eq!(routing.next_hop(DEVICE), Some(NEIGHBOR));
    }
}

#[test]
fn test_refresh_without_a_route_starts_a_discovery() {
    let mut routing = Routing::default();

    assert!(refresh(&mut routing, START).is_some());
    assert_eq!(
        routing.route_status(DEVICE),
        Some(Status::DiscoveryUnderway)
    );
}

#[test]
fn test_refresh_of_an_inactive_route_starts_a_discovery() {
    let mut routing = Routing::default();
    routing.restore_route(DEVICE, NEIGHBOR, 12, START, ACTIVITY);
    let _ = routing.invalidate_via(NEIGHBOR);

    assert!(refresh(&mut routing, START).is_some());
    assert_eq!(
        routing.route_status(DEVICE),
        Some(Status::DiscoveryUnderway)
    );
}

#[test]
fn test_refresh_without_a_route_holds_no_frame() {
    let mut routing = Routing::default();

    let _ = refresh(&mut routing, START);

    assert!(!routing.frames_await_discovery());
}

#[test]
fn test_refresh_skips_a_destination_under_discovery() {
    let mut routing = Routing::default();
    assert!(want(&mut routing, START, 1));

    assert_eq!(refresh(&mut routing, START), None);
}

#[test]
fn test_active_destinations_lists_only_active_routes() {
    let mut routing = Routing::default();
    routing.restore_route(DEVICE, NEIGHBOR, 3, START, ACTIVITY);
    routing.restore_route(OTHER_DEVICE, ROUTER, 3, START, ACTIVITY);
    let _ = routing.invalidate_via(ROUTER);
    let _ = routing.begin_discovery(OWN, NEIGHBOR, START, ROUTE_DISCOVERY_TIME, ACTIVITY);

    assert_eq!(routing.active_destinations(), vec![DEVICE]);
}

#[test]
fn test_invalidate_via_returns_the_destinations_through_the_hop() {
    let mut routing = Routing::default();
    routing.restore_route(DEVICE, NEIGHBOR, 3, START, ACTIVITY);
    routing.restore_route(OTHER_DEVICE, NEIGHBOR, 3, START, ACTIVITY);
    routing.restore_route(ROUTER, ROUTER, 1, START, ACTIVITY);

    let mut invalidated = routing.invalidate_via(NEIGHBOR);
    invalidated.sort_by_key(|nwk| nwk.0);

    assert_eq!(invalidated, vec![DEVICE, OTHER_DEVICE]);
}

#[test]
fn test_invalidate_via_leaves_the_routes_through_the_hop_inactive() {
    let mut routing = Routing::default();
    routing.restore_route(DEVICE, NEIGHBOR, 3, START, ACTIVITY);
    routing.restore_route(OTHER_DEVICE, NEIGHBOR, 3, START, ACTIVITY);

    let _ = routing.invalidate_via(NEIGHBOR);

    assert_eq!(routing.route_status(DEVICE), Some(Status::Inactive));
    assert_eq!(routing.route_status(OTHER_DEVICE), Some(Status::Inactive));
}

#[test]
fn test_frames_await_discovery_while_a_frame_wants_a_route() {
    let mut routing = Routing::default();
    let _ = want(&mut routing, START, 1);

    assert!(routing.frames_await_discovery());
}

#[test]
fn test_frames_await_no_discovery_when_none_waits() {
    let routing = Routing::default();

    assert!(!routing.frames_await_discovery());
}

#[test]
fn test_refreshable_destinations_skip_a_route_at_the_lowest_cost() {
    let mut routing = Routing::default();
    routing.restore_route(DEVICE, DEVICE, 1, START, ACTIVITY);
    routing.restore_route(OTHER_DEVICE, NEIGHBOR, 2, START, ACTIVITY);

    assert_eq!(
        routing.refreshable_destinations(true, MAX_SOURCE_ROUTE),
        vec![OTHER_DEVICE]
    );
}

#[test]
fn test_refreshable_destinations_of_a_concentrator_skip_a_source_routed_destination() {
    let mut routing = Routing::default();
    routing.restore_route(DEVICE, NEIGHBOR, 5, START, ACTIVITY);
    routing.store_route_record(DEVICE, vec![ROUTER]);

    assert_eq!(
        routing.refreshable_destinations(true, MAX_SOURCE_ROUTE),
        Vec::new()
    );
}

#[test]
fn test_refreshable_destinations_of_a_router_keep_a_destination_with_a_route_record() {
    let mut routing = Routing::default();
    routing.restore_route(DEVICE, NEIGHBOR, 5, START, ACTIVITY);
    routing.store_route_record(DEVICE, vec![ROUTER]);

    assert_eq!(
        routing.refreshable_destinations(false, MAX_SOURCE_ROUTE),
        vec![DEVICE]
    );
}

#[test]
fn test_refreshable_destinations_skip_inactive_routes() {
    let mut routing = Routing::default();
    routing.restore_route(DEVICE, NEIGHBOR, 5, START, ACTIVITY);
    let _ = routing.invalidate_via(NEIGHBOR);

    assert_eq!(
        routing.refreshable_destinations(false, MAX_SOURCE_ROUTE),
        Vec::new()
    );
}
