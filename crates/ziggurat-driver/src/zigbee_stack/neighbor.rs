use crate::runtime::Runtime;
use alloc::vec::Vec;
use ziggurat_ieee_802154::types::{Eui64, Nwk};
use ziggurat_phy::{RadioPhy, SecondaryPhy};

use ziggurat_zigbee::aps::frame::ApsUpdateDeviceStatus;
use ziggurat_zigbee::nwk::NwkDeviceType;
use ziggurat_zigbee::nwk::commands::{NwkCommand, NwkLeaveCommand, NwkLinkStatusCommand};
use ziggurat_zigbee::nwk::frame::{
    BROADCAST_ALL_ROUTERS_AND_COORDINATOR, BROADCAST_RX_ON_WHEN_IDLE, NwkFrame, is_broadcast,
};
use ziggurat_zigbee::nwk::next_hop;

use super::TrafficClass;
use super::authorization::Authorization;

use super::{
    Broadcast, DeviceLeaveReason, EnqueueError, LeaveAnnouncementError, NwkSecurityMode, PhyIndex,
    PhySet, RxHopInfo, SendHandle, TxPolicy, TxPriority, ZigbeeNotification, ZigbeeStack,
};

impl<P: RadioPhy, S: SecondaryPhy, R: Runtime> ZigbeeStack<P, S, R> {
    /// Keep the router or coordinator we just joined through as our parent. We send to
    /// it directly until link statuses give us a link to it.
    pub fn add_parent(&self, eui64: Eui64, nwk: Nwk, lqi: u8) {
        let device_type = if nwk == Nwk(0x0000) {
            NwkDeviceType::Coordinator
        } else {
            NwkDeviceType::Router
        };
        let now = self.core_now();
        let activity = self.activity_params();

        self.core()
            .nib
            .neighbors
            .add_parent(eui64, nwk, device_type, lqi, now, activity);

        // Our startup link status was empty, and the parent drops our route requests
        // until one from us lists it: send one now, not a full period later
        if let Err(err) = self.send_link_status_broadcast(false) {
            tracing::warn!("Failed to send a link status listing our parent: {err}");
        }
    }

    pub(super) fn maybe_recompute_lqa(&self, hop: RxHopInfo) {
        let now = self.core_now();
        let link_status_due = self
            .core()
            .nib
            .neighbors
            .record_lqa(hop.sender, hop.phy, hop.lqi, now);

        if link_status_due {
            self.request_link_status_for_new_router();
        }
    }

    /// Send a link status soon: a router it will newly list waits for it to learn its
    /// cost. Both callers go through here, so clearing
    /// `hack_early_link_status_for_unknown_routers` turns every such request off.
    fn request_link_status_for_new_router(&self) {
        if !self.tunables.hack_early_link_status_for_unknown_routers() {
            return;
        }

        // Coordinator only. Routers must not run this as it is: every router that
        // hears a new neighbor would send within the same half second, each with its
        // whole list, and most of those frames would collide.
        if self.core().nib.device_type == NwkDeviceType::Coordinator {
            self.request_early_link_status();
        }
    }

    /// Spec 3.6.4.4.2: send a gratuitous link status after a random bootstrap delay.
    fn request_early_link_status(&self) {
        let min_jitter = self.tunables.min_router_bootstrap_jitter();
        let max_jitter = self.tunables.max_router_bootstrap_jitter();
        let jitter = min_jitter
            + max_jitter
                .saturating_sub(min_jitter)
                .mul_f32(crate::rng::random_f32::<R>());

        let at = self.core_now() + jitter;

        // Requests close together share one link status, sent at the earliest time
        let mut core = self.core();
        if core
            .nib
            .gratuitous_link_status_at
            .is_some_and(|due| due <= at)
        {
            return;
        }
        core.nib.gratuitous_link_status_at = Some(at);
        drop(core);

        self.gratuitous_link_status_wake.notify_one();
    }

    pub(super) fn end_device_child_eui64(&self, nwk: Nwk) -> Option<Eui64> {
        self.core().nib.neighbors.end_device_child_eui64(nwk)
    }

    /// Whether a unicast goes straight to its destination, with no route: an end device
    /// child, a router child that has sent no link status yet, or a neighbor with a good
    /// link.
    #[allow(clippy::significant_drop_tightening)]
    pub(super) fn sends_directly_to(&self, destination: Nwk) -> bool {
        let now = self.core_now();
        let core = self.core();
        let policy = self.next_hop_policy(&core.nib);

        next_hop::reaches_directly(&core.nib.neighbors, destination, policy, now)
    }

    pub(super) fn sleepy_child_eui64(&self, nwk: Nwk) -> Option<Eui64> {
        self.core().nib.neighbors.sleepy_child_eui64(nwk)
    }

    /// Clean up after a child that attached to another parent: leftover state would
    /// keep hijacking its unicasts into our indirect queue. The address map entry and
    /// any negotiated link key are kept, exactly as for a leave.
    pub(super) fn cleanup_moved_child(&self, eui64: Eui64, nwk: Nwk, new_parent: Nwk) {
        tracing::info!("Child {eui64:?} ({nwk:?}) is now parented by {new_parent:?}");

        self.drop_indirect_transactions(Some(eui64), nwk);
        self.core().nib.routing.remove_route(nwk);
    }

    /// Drop our child entry for a device known to have attached to another parent.
    pub(super) fn forget_moved_child(&self, eui64: Eui64, new_parent: Nwk) {
        let removed = self.core().nib.neighbors.take_child(eui64);

        if let Some(nwk) = removed {
            self.cleanup_moved_child(eui64, nwk, new_parent);
        }
    }

    pub(super) fn maybe_age_neighbors(&self) {
        // Spec 3.6.4.4.4: link costs reset once `router_age_limit` link status frames
        // in a row are missed. Wait one extra period, so a frame that arrives a little
        // late is not counted as missed.
        let max_age =
            (u32::from(self.tunables.router_age_limit()) + 1) * self.tunables.link_status_period();

        // TODO: this function should be replaced by real timers
        let stale_neighbors = self.core().nib.neighbors.age(self.core_now(), max_age);

        for neighbor_nwk in stale_neighbors {
            self.invalidate_routes_via(neighbor_nwk);
        }
    }

    pub(super) fn handle_link_status(
        &self,
        nwk_frame: &NwkFrame,
        link_status_cmd: NwkLinkStatusCommand,
        hop: RxHopInfo,
    ) {
        tracing::debug!("Link status command frame: {link_status_cmd:?}");

        self.maybe_age_neighbors();

        let Some(source_ieee) = nwk_frame.nwk_header.source_ieee else {
            tracing::warn!("Link status command source EUI64 is missing");
            return;
        };

        let outcome = {
            let mut core = self.core();
            let network_address = core.nib.network_address;
            core.nib.neighbors.on_link_status(
                network_address,
                source_ieee,
                nwk_frame.nwk_header.source,
                hop.phy,
                hop.lqi,
                &link_status_cmd,
                self.core_now(),
                self.activity_params(),
            )
        };

        // The neighbor no longer answers at its old address, so routes through it
        // there would only fail on their next frame. Another neighbor at that address
        // (the one the router moved away from in a conflict) keeps its routes.
        if let Some(old_nwk) = outcome.replaced_address
            && !self.core().nib.neighbors.has_network_address(old_nwk)
        {
            self.invalidate_routes_via(old_nwk);
        }

        // Spec 3.6.4.4.2: when the outgoing cost collapses to zero the link is
        // considered broken, and routes through this neighbor with it
        if let Some(neighbor_nwk) = outcome.lost_link {
            self.invalidate_routes_via(neighbor_nwk);
        }

        // Sends held for the neighbor, or for a route through it, are resolved again
        if outcome.outgoing_cost_changed {
            self.send_timer_wake.notify_one();
        }

        if outcome.link_status_answer_due {
            self.request_early_link_status();
        } else if outcome.link_status_due {
            self.request_link_status_for_new_router();
        }

        self.link_status_received.notify_one();
    }

    /// Broadcast the link status notification on every PHY that is up, each listing
    /// the neighbors on that PHY. The returned handle tracks the last frame of the batch.
    pub fn send_link_status_broadcast(&self, empty: bool) -> Result<SendHandle, EnqueueError> {
        tracing::debug!("Sending periodic link status broadcast");

        let network_address = self.core().nib.network_address;
        if network_address == Nwk(0xFFFF) {
            tracing::debug!("Skipping, stack has not been initialized yet");
            return Err(EnqueueError::NotStarted);
        }

        self.maybe_age_neighbors();

        let handles = self
            .up_phys()
            .iter()
            .map(|phy| self.send_link_status_on(phy, network_address, empty))
            .collect::<Result<Vec<SendHandle>, EnqueueError>>()?;

        // The single sender drains in admission order, so the last frame's handoff
        // implies every PHY's batch was transmitted
        Ok(handles
            .into_iter()
            .last()
            .expect("the radio is always present"))
    }

    pub(super) fn send_link_status_on(
        &self,
        phy: PhyIndex,
        network_address: Nwk,
        empty: bool,
    ) -> Result<SendHandle, EnqueueError> {
        let mut link_statuses = if empty {
            Vec::new()
        } else {
            self.core().nib.neighbors.link_status_entries(phy)
        };

        // Link statuses are sorted in ascending order
        link_statuses.sort_by_key(|a| a.address.as_u16());

        let total = link_statuses.len();
        let build_frame = |start: usize, end: usize| {
            self.nwk_command_frame(
                network_address,
                BROADCAST_ALL_ROUTERS_AND_COORDINATOR,
                NwkCommand::LinkStatus(NwkLinkStatusCommand {
                    is_first_frame: start == 0,
                    is_last_frame: end == total,
                    link_statuses: link_statuses[start..end].to_vec(),
                }),
            )
            .with_radius(1)
        };
        // Measured with the auxiliary header the frame is sent with
        let aux_header = self.outgoing_aux_header(0);
        let fits = |start: usize, end: usize| {
            let mut frame = build_frame(start, end);
            frame.aux_header = Some(aux_header.clone());
            frame.fits()
        };
        let mut start = 0;

        loop {
            // Spec 3.4.8.3.2: the list is split only when it does not fit in one frame.
            // Each frame takes as many entries as fit, and consecutive frames repeat
            // one boundary entry (the last of frame N is the first of frame N+1), so a
            // receiver can stitch the advertised address range together. An empty list
            // still emits a single first+last frame.
            let mut end = total.min(start + 1);
            while end < total && fits(start, end + 1) {
                end += 1;
            }

            let link_status_frame = build_frame(start, end);

            // The last frame is the tracked one; earlier chunks are fire-and-forget.
            // They drain the single sender in admission order, so the last frame's
            // handoff implies the whole batch was transmitted.
            let is_last = end == total;

            // Spec 3.6.4.4.1: link statuses are one-hop broadcasts sent without
            // retries. Nobody relays a radius-1 frame, so the passive ack machinery
            // of the regular broadcast path could never complete for them anyway.
            let send = Broadcast {
                frame: link_status_frame,
                security: NwkSecurityMode::NetworkKey,
                // Housekeeping the mesh depends on: last to transmit, but never
                // refused by a host flood
                policy: TxPolicy {
                    priority: TxPriority::Background,
                    class: TrafficClass::Critical,
                },
            };

            let sent = self.send_oneshot_broadcast(send, PhySet::only(phy))?;
            if is_last {
                return Ok(sent);
            }

            // Repeat the boundary entry as the first of the next frame
            start = end - 1;
        }
    }

    pub(super) fn restart_link_status_period(&self) {
        let now = self.core_now();
        let jitter = self
            .tunables
            .link_status_jitter()
            .mul_f32(crate::rng::random_f32::<R>());

        let mut core = self.core();

        let period = if core.nib.fast_link_statuses > 0 {
            core.nib.fast_link_statuses -= 1;
            self.tunables.fast_link_status_period()
        } else {
            self.tunables.link_status_period()
        };

        core.nib
            .link_status_debouncer
            .fired(now, period.saturating_sub(jitter));
    }

    /// The network start sent the first link status and started the period.
    pub async fn periodic_link_status_broadcast_task(&self) {
        loop {
            let next = self.core().nib.link_status_debouncer.next();
            self.sleep_until_core(next).await;

            self.restart_link_status_period();

            // The link status broadcast has a radius of 1 so delivery does not wait for
            // a relay quorum.
            if let Ok(link_status) = self.send_link_status_broadcast(false) {
                let _ = link_status.delivered().await;
            }
        }
    }

    /// Send each gratuitous link status when it is due.
    pub async fn gratuitous_link_status_task(&self) {
        // The periodic link statuses keep their own schedule. If each gratuitous one
        // restarted the period, every router that answers the same empty link status
        // would send in step from then on, and their link statuses would collide.
        loop {
            let due = self.core().nib.gratuitous_link_status_at;
            let requested = core::pin::pin!(self.gratuitous_link_status_wake.notified());

            let Some(at) = due else {
                requested.await;
                continue;
            };

            let elapsed = core::pin::pin!(self.sleep_until_core(at));
            if let futures::future::Either::Right(((), _)) =
                futures::future::select(elapsed, requested).await
            {
                continue;
            }

            self.core().nib.gratuitous_link_status_at = None;

            if let Ok(link_status) = self.send_link_status_broadcast(false) {
                let _ = link_status.delivered().await;
            }
        }
    }

    /// Spec 3.6.1.11.1: tell the neighbors that we leave the network for good, with a
    /// one-hop broadcast leave (request 0, rejoin 0). Completes once it is on air.
    pub async fn announce_leave(&self) -> Result<(), LeaveAnnouncementError> {
        self.broadcast_leave(false, false).await
    }

    /// Spec 3.6.1.11.1: tell the neighbors that we leave the network, with a one-hop
    /// broadcast leave. Completes once it is on air.
    async fn broadcast_leave(
        &self,
        rejoin: bool,
        remove_children: bool,
    ) -> Result<(), LeaveAnnouncementError> {
        // Spec 3.4.4.2: a leave that is not a request goes to every device with its
        // receiver on, and is not relayed
        let network_address = self.core().nib.network_address;
        let frame = self
            .nwk_command_frame(
                network_address,
                BROADCAST_RX_ON_WHEN_IDLE,
                NwkCommand::Leave(NwkLeaveCommand {
                    rejoin,
                    request: false,
                    remove_children,
                }),
            )
            .with_radius(1);

        let sent = self.send_oneshot_broadcast(
            Broadcast {
                frame,
                security: NwkSecurityMode::NetworkKey,
                policy: TxPolicy {
                    priority: TxPriority::StackCritical,
                    class: TrafficClass::Critical,
                },
            },
            self.up_phys(),
        )?;
        sent.handed_off().await?;
        Ok(())
    }

    /// Spec 3.6.1.11.3: a device announces that it is leaving the network, or asks us
    /// to leave.
    pub(super) fn handle_leave(&self, nwk_frame: &NwkFrame, leave_cmd: NwkLeaveCommand) {
        let source = nwk_frame.nwk_header.source;

        if leave_cmd.request {
            // Spec 3.6.1.11.3.1: only a router accepts a leave request, and only a
            // unicast one
            if self.core().nib.device_type == NwkDeviceType::Coordinator
                || is_broadcast(nwk_frame.nwk_header.destination)
            {
                tracing::warn!("Ignoring leave request from {source:?}: {leave_cmd:?}");
                return;
            }

            tracing::info!("Asked to leave by {source:?}: {leave_cmd:?}");
            self.leave_on_request(leave_cmd.rejoin, leave_cmd.remove_children, None);
            return;
        }

        tracing::info!(
            "Device {source:?} is leaving the network (rejoin: {})",
            leave_cmd.rejoin
        );

        let source_ieee = nwk_frame
            .nwk_header
            .source_ieee
            .or_else(|| self.core().nib.address_map.eui64_for(source));

        if let Some(source_ieee) = source_ieee {
            let was_child = self.core().nib.neighbors.remove(source_ieee);

            // Spec 4.6.3.6.2: a child that leaves for good is reported to a remote
            // trust center
            if let Authorization::Remote(trust_center) = self.authorization()
                && was_child
                && !leave_cmd.rejoin
            {
                self.send_update_device(
                    trust_center,
                    source,
                    source_ieee,
                    ApsUpdateDeviceStatus::DeviceLeft,
                );
            }
        }

        // The address map entry and any negotiated link key are kept around so that the
        // device can rejoin later
        self.drop_indirect_transactions(source_ieee, source);
        self.forget_nwk_state(source);

        self.push_notification(ZigbeeNotification::DeviceLeft {
            nwk: source,
            ieee: source_ieee,
            reason: DeviceLeaveReason::Announced {
                rejoin: leave_cmd.rejoin,
            },
        });
    }

    /// Spec 3.6.1.11.1: leave the network on a validated request, once `reply` (the
    /// answer to the request, if any) is on air. With `rejoin` we keep the network and
    /// rejoin it from BDB 10.1 step 1. Otherwise the network is stopped and erased, as
    /// `leave_requested` tells the owner of the stack.
    pub(super) fn leave_on_request(
        &self,
        rejoin: bool,
        remove_children: bool,
        reply: Option<SendHandle>,
    ) {
        let stack = self
            .self_weak
            .upgrade()
            .expect("Unable to upgrade self reference");

        self.push_tasklet(async move {
            if let Some(reply) = reply {
                let _ = reply.handed_off().await;
            }
            if let Err(err) = stack.broadcast_leave(rejoin, remove_children).await {
                tracing::warn!("Failed to announce the leave: {err}");
            }

            if rejoin {
                tracing::info!("Asked to rejoin, keeping the network");
                stack.start_rejoin(false);
            } else {
                stack.leave_wake.notify_one();
            }
        });
    }

    /// Wait until a remote device made us leave the network for good. The owner of the
    /// stack then stops it and erases the network.
    pub async fn leave_requested(&self) {
        self.leave_wake.notified().await;
    }
}
