use super::{BroadcastAdmission, TrafficClass};
use crate::runtime::Runtime;
use crate::ziggurat_ieee_802154::{
    Ieee802154Address, Ieee802154AddressingMode, Ieee802154DataFrame, Ieee802154Frame,
    Ieee802154FrameControl, Ieee802154FrameHeader, Ieee802154FrameType, Ieee802154FrameVersion,
};
use alloc::vec::Vec;
use core::sync::atomic::Ordering as AtomicOrdering;
use core::time::Duration;
use ziggurat_ieee_802154::types::{Eui64, Key, Nwk};
use ziggurat_phy::{Phy, RadioPhy, TxResult};
use ziggurat_zigbee::Instant as CoreInstant;
use ziggurat_zigbee::nwk::commands::{
    NwkCommand, NwkCommandId, NwkEndDeviceTimeoutResponseStatus, NwkNetworkStatus,
    NwkNetworkStatusCommand,
};
use ziggurat_zigbee::nwk::frame::{
    BROADCAST_ALL_DEVICES, BROADCAST_ALL_ROUTERS_AND_COORDINATOR, BROADCAST_LOW_POWER_ROUTERS,
    Nsdu, NwkAuxHeader, NwkFrame, NwkFrameControl, NwkFrameType, NwkHeader, NwkPayload,
    NwkRouteDiscovery, NwkSecurityHeaderControlField, NwkSecurityHeaderKeyId, NwkSecurityLevel,
    OutgoingNwkFrame,
};
use ziggurat_zigbee::nwk::next_hop::{self, NextHop};
use ziggurat_zigbee::nwk::security::Authenticated;
use ziggurat_zigbee::sends::{Unicast as UnicastRecord, UnroutedUnicast};

use super::{
    AddrConflictSource, Broadcast, Confirm, CoreGuard, DeliveryError, EnqueueError,
    FailedNwkUnicast, Frame, MAX_DEPTH, Nib, NwkSecurityMode, PROTOCOL_VERSION, PersistedKey,
    PhyIndex, PhySet, RouteDirective, Schedule, SendHandle, SendId, SendMode, TxPolicy, TxPriority,
    Unicast, ZigbeeCore, ZigbeeStack,
};

impl<P: RadioPhy, S: Phy, R: Runtime> ZigbeeStack<P, S, R> {
    /// A device joined or rejoined as `nwk`: the address starts a new session. The
    /// mapping and the state it replaces change under one lock, so no send can be
    /// enqueued against the old session in between.
    pub(super) fn update_nwk_eui64_mapping(
        &self,
        nwk: Nwk,
        eui64: Eui64,
        authenticated: &Authenticated,
    ) {
        let mut core = self.core();

        // `nwk` belongs to another device, whose state must stay
        let network_address = core.nib.network_address;
        if core
            .nib
            .address_map
            .update_mapping(network_address, eui64, nwk, authenticated)
        {
            drop(core);
            self.handle_address_conflict(nwk, AddrConflictSource::Local);
            return;
        }

        self.forget_nwk_state_in(core, nwk);
    }

    /// The device at `nwk` left or joined again, or two devices claim the address, so
    /// what we know about it no longer holds. Held sends fail: they wait on a route
    /// request the device never heard, and forgetting the address drops that discovery.
    pub(super) fn forget_nwk_state(&self, nwk: Nwk) {
        self.forget_nwk_state_in(self.core(), nwk);
    }

    pub(super) fn forget_nwk_state_in(&self, mut core: CoreGuard<'_>, nwk: Nwk) {
        let network_address = core.nib.network_address;
        let removed_record = core.nib.routing.forget(
            network_address,
            nwk,
            self.core_now(),
            self.activity_params(),
        );
        core.sends.fail_unrouted(nwk);
        self.commit_sends(core);

        if removed_record {
            self.mark_dirty(PersistedKey::SourceRoute(nwk));
        }
    }

    /// Filter broadcast frames based on the NWK broadcast transaction table. Only a
    /// copy heard on the radio is a passive acknowledgment.
    pub fn filter_broadcast(&self, nwk_frame: &NwkFrame, sender_nwk: Nwk, phy: PhyIndex) -> bool {
        let now = self.core_now();

        // We cannot handle broadcasts until the network has been running for at least
        // the time it takes to deliver one broadcast (core time starts at zero).
        if !self.state.hack_ignore_broadcast_startup_wait_period
            && (CoreInstant::from_micros(0) + self.tunables.broadcast_delivery_time() > now)
        {
            tracing::debug!("Filtering broadcast, network started too recently.");
            return true;
        }

        // The passive ack contract is formed when the transaction is created: only
        // routers that were good neighbors at that point are expected to relay
        let mut core = self.core();
        let nib = &mut core.nib;
        let duplicate = nib.broadcasts.filter_received(
            nwk_frame.nwk_header.source,
            nwk_frame.nwk_header.sequence_number,
            (phy == PhyIndex::Radio).then_some(sender_nwk),
            || {
                nib.neighbors
                    .expected_broadcast_relayers(self.tunables.broadcast_relayer_max_link_cost())
            },
            now,
            self.tunables.broadcast_delivery_time(),
        );
        drop(core);

        if duplicate {
            // A duplicate is its sender's passive ack: wake the send timer so it
            // re-evaluates completeness and can settle a now-acknowledged broadcast early
            self.send_timer_wake.notify_one();
        }

        duplicate
    }

    /// Spec 3.6.4.5.1: broadcast a route request `attempts` times, the first after
    /// `initial_delay`, at the retry interval. Under a core lock the caller holds and
    /// commits.
    pub(super) fn broadcast_route_request(
        &self,
        core: &mut ZigbeeCore,
        nwk_frame: NwkFrame,
        phys: PhySet,
        attempts: u8,
        initial_delay: Duration,
    ) -> SendId {
        self.enqueue_broadcast_in(
            core,
            Frame::Nwk {
                nwk_frame,
                security: NwkSecurityMode::NetworkKey,
                phys,
            },
            TxPolicy {
                priority: TxPriority::UserNormal,
                class: TrafficClass::Critical,
            },
            Schedule::FixedInterval {
                interval: self.tunables.rreq_retry_interval(),
                copies_remaining: attempts,
                next_attempt: self.core_now() + initial_delay,
            },
        )
        .id()
    }

    /// A random retransmission jitter in `[0, max_broadcast_jitter)` (spec 3.6.6).
    pub(super) fn broadcast_jitter(&self) -> Duration {
        self.tunables
            .max_broadcast_jitter()
            .mul_f32(crate::rng::random_f32::<R>())
    }

    /// Whether the broadcast's passive ack quorum has been heard from the audience
    /// members that are still good neighbors.
    pub(super) fn passive_ack_quorum_heard(&self, nib: &Nib, key: (Nwk, u8)) -> bool {
        let max_link_cost = self.tunables.broadcast_relayer_max_link_cost();

        let acked = nib.broadcasts.passively_acked(
            key.0,
            key.1,
            |nwk| {
                nib.neighbors
                    .is_expected_broadcast_relayer(nwk, max_link_cost)
            },
            self.tunables.broadcast_passive_ack_quorum(),
        );

        if acked {
            tracing::debug!("Broadcast {key:?} passively acknowledged");
        }

        acked
    }

    /// Process a decrypted NWK frame. False when the frame must not reach the APS layer.
    #[must_use = "a filtered frame must not be delivered to the APS layer"]
    pub fn handle_decrypted_frame(
        &self,
        nwk_frame: &NwkFrame,
        authenticated: &Authenticated,
        sender_nwk: Nwk,
        phy: PhyIndex,
        lqi: u8,
        rssi: i8,
    ) -> bool {
        let network_address = self.core().nib.network_address;

        // Update the frame counter for the relaying device
        if let Some(aux_header) = &nwk_frame.aux_header
            && let Some(relaying_eui64) = aux_header.extended_source
        {
            let old_frame_counter = self
                .core()
                .nib
                .nwk_security
                .note_inbound_frame_counter(relaying_eui64, aux_header.frame_counter);

            tracing::debug!(
                "Incremented frame counter for {relaying_eui64:?} from {:?} to {}",
                old_frame_counter,
                aux_header.frame_counter
            );
        }

        // A frame the concentrator source-routed to us shows it has our route
        if nwk_frame.nwk_header.source_route.is_some() {
            self.core()
                .nib
                .routing
                .note_source_routed_frame(nwk_frame.nwk_header.source);
        }

        // Update the address cache. Hearing a device is not a join, so the address keeps
        // its session state.
        if let Some(src_eui64) = nwk_frame.nwk_header.source_ieee {
            let source = nwk_frame.nwk_header.source;
            let conflict = self.core().nib.address_map.update_mapping(
                network_address,
                src_eui64,
                source,
                authenticated,
            );

            if conflict {
                self.handle_address_conflict(source, AddrConflictSource::Local);
            }
        }

        // Spec 3.6.1.10.2: a frame addressed to our network address but a different
        // IEEE address means another device is using our address
        if nwk_frame.nwk_header.destination == network_address
            && let Some(destination_ieee) = nwk_frame.nwk_header.destination_ieee
            && destination_ieee != self.state.ieee_address
        {
            self.handle_address_conflict(network_address, AddrConflictSource::Local);
        }

        // Handle LQA calculation
        self.maybe_age_neighbors();
        self.maybe_recompute_lqa(sender_nwk, phy, lqi, rssi);

        // Spec 3.6.6: link status and route request broadcasts bypass the broadcast
        // transaction table; route requests have their own cost-comparing dedup logic
        // and relayed copies share the originator's sequence number
        let bypasses_transaction_table = matches!(
            &nwk_frame.payload,
            NwkPayload::Command(NwkCommand::RouteRequest(_) | NwkCommand::LinkStatus(_))
        );

        if nwk_frame.nwk_header.destination.as_u16()
            >= BROADCAST_ALL_ROUTERS_AND_COORDINATOR.as_u16()
            && !bypasses_transaction_table
        {
            if self.filter_broadcast(nwk_frame, sender_nwk, phy) {
                tracing::trace!("Filtering broadcast, stopping further processing");
                return false;
            }

            // Spec 3.6.1.10.2: a fresh broadcast claiming our address as its source
            // means another device is using our address. Our own broadcasts never
            // reach this point: the send path pre-fills the transaction table. The
            // frame is discarded instead of relayed (3.6.1.10).
            if nwk_frame.nwk_header.source == network_address {
                if CoreInstant::from_micros(0) + self.tunables.broadcast_delivery_time()
                    < self.core_now()
                {
                    self.handle_address_conflict(network_address, AddrConflictSource::Local);
                }
                return false;
            }

            // A fresh broadcast is relayed onward to the rest of the mesh
            self.maybe_relay_broadcast(nwk_frame, phy);
        }

        // Handle NWK commands
        if let NwkPayload::Command(command) = &nwk_frame.payload {
            match command {
                NwkCommand::LinkStatus(cmd) => {
                    self.handle_link_status(nwk_frame, cmd.clone(), phy, lqi);
                }
                NwkCommand::RouteReply(cmd) => self.handle_route_reply(nwk_frame, cmd.clone()),
                NwkCommand::RouteRecord(cmd) => {
                    tracing::trace!("Route record command frame received: {cmd:?}");
                    let source = nwk_frame.nwk_header.source;
                    let change = self
                        .core()
                        .nib
                        .routing
                        .store_route_record(source, cmd.relays.clone());

                    // The routes to the relays it implies are stored as their own
                    // entries, so a restore needs no order
                    if change.any {
                        for destination in
                            core::iter::once(source).chain(cmd.relays.iter().copied())
                        {
                            self.mark_dirty(PersistedKey::SourceRoute(destination));
                        }
                    }

                    // Sends held for the device, or for a relay on its path, can now be
                    // source routed
                    if change.any {
                        self.send_timer_wake.notify_one();
                    }
                }
                NwkCommand::RouteRequest(cmd) => {
                    self.handle_route_request(nwk_frame, cmd.clone(), sender_nwk, phy);
                }
                NwkCommand::RejoinRequest(cmd) => {
                    self.handle_rejoin_request(nwk_frame, cmd.clone(), Some(authenticated), lqi);
                }
                NwkCommand::RejoinResponse(cmd) => {
                    self.handle_rejoin_response(nwk_frame, cmd, true)
                }
                NwkCommand::Leave(cmd) => self.handle_leave(nwk_frame, cmd.clone()),
                NwkCommand::NetworkStatus(cmd) => {
                    self.handle_network_status(nwk_frame, cmd.clone())
                }
                NwkCommand::EndDeviceTimeoutRequest(cmd) => {
                    self.handle_end_device_timeout_request(nwk_frame, cmd.clone());
                }
                // Spec 3.6.10.2: a timeout request whose enumeration is out of range fails
                // to parse, but still gets a courtesy response naming the incorrect value
                NwkCommand::Unparsed(raw)
                    if raw.first().copied().map(NwkCommandId::try_from)
                        == Some(Ok(NwkCommandId::EndDeviceTimeoutRequest)) =>
                {
                    self.send_end_device_timeout_response(
                        nwk_frame.nwk_header.source,
                        NwkEndDeviceTimeoutResponseStatus::IncorrectValue,
                    );
                }
                NwkCommand::Unparsed(raw) => {
                    tracing::warn!("Ignoring unparseable NWK command: {raw:02x?}");
                }
                other => {
                    tracing::warn!("Unhandled NWK command: {:?}", other.command_id());
                }
            }
        }

        true
    }

    /// A NWK command frame originated by us, with stack-wide defaults: secured, route
    /// discovery suppressed, radius `2 * max_depth`, sequence number assigned on send,
    /// our EUI64 as the extended source. Deviations chain `with_*` overrides.
    pub(super) const fn nwk_command_frame(
        &self,
        source: Nwk,
        destination: Nwk,
        command: NwkCommand,
    ) -> NwkFrame {
        NwkFrame {
            nwk_header: NwkHeader {
                frame_control: NwkFrameControl {
                    frame_type: NwkFrameType::Command,
                    protocol_version: PROTOCOL_VERSION,
                    discover_route: NwkRouteDiscovery::Suppress,
                    multicast: false,
                    security: true,
                    source_route: false,
                    destination: false,
                    extended_source: true,
                    end_device_initiator: false,
                    reserved1: 0,
                },
                destination,
                source,
                radius: 2 * MAX_DEPTH,
                sequence_number: 0, // Rewritten on send
                destination_ieee: None,
                source_ieee: Some(self.state.ieee_address),
                multicast_control: None,
                source_route: None,
            },
            aux_header: None, // Applied at encryption time
            payload: NwkPayload::Command(command),
        }
    }

    /// A NWK data frame originated by us; same defaults as [`Self::nwk_command_frame`]
    /// except data frames carry no extended source.
    pub(super) const fn nwk_data_frame(
        &self,
        source: Nwk,
        destination: Nwk,
        payload: Nsdu,
    ) -> NwkFrame {
        NwkFrame {
            nwk_header: NwkHeader {
                frame_control: NwkFrameControl {
                    frame_type: NwkFrameType::Data,
                    protocol_version: PROTOCOL_VERSION,
                    discover_route: NwkRouteDiscovery::Suppress,
                    multicast: false,
                    security: true,
                    source_route: false,
                    destination: false,
                    extended_source: false,
                    end_device_initiator: false,
                    reserved1: 0,
                },
                destination,
                source,
                radius: 2 * MAX_DEPTH,
                sequence_number: 0, // Rewritten on send
                destination_ieee: None,
                source_ieee: None,
                multicast_control: None,
                source_route: None,
            },
            aux_header: None, // Applied at encryption time
            payload: NwkPayload::Opaque(payload),
        }
    }

    /// Send a unicast: assign its NWK sequence number, resolve a next hop, and enqueue
    /// it, held for a route discovery if none is known. Resolution and enqueueing share
    /// one core lock, so the next hop cannot change in between. `Err` means nothing was
    /// enqueued and no handle is returned. A caller that does not await the send drops
    /// the handle.
    // The guard is moved into `commit_sends`; the lint misreads the `?` return path
    #[allow(clippy::significant_drop_tightening)]
    pub(super) fn send_unicast(&self, send: Unicast) -> Result<SendHandle, EnqueueError> {
        let Unicast {
            frame: mut nwk_frame,
            security,
            mode,
            policy,
            confirm,
        } = send;
        debug_assert!(
            nwk_frame.nwk_header.destination.as_u16() < BROADCAST_LOW_POWER_ROUTERS.as_u16(),
            "send_unicast is unicast only; got broadcast {:?}",
            nwk_frame.nwk_header.destination
        );

        self.check_fits(&mut nwk_frame, security)?;

        let destination = nwk_frame.nwk_header.destination;
        let now = self.core_now();

        let mut core = self.core();
        let nib = &mut core.nib;
        nwk_frame.nwk_header.sequence_number = nib.next_sequence_number();

        let next_hop_policy = self.next_hop_policy(nib);
        let resolved = next_hop::resolve(
            &mut nib.routing,
            &nib.neighbors,
            &mut nwk_frame,
            &mode,
            next_hop_policy,
            now,
        );

        let handle = match resolved {
            NextHop::Resolved(next_hop) => {
                let poll_address = Self::poll_address(&core.nib, next_hop);
                self.enqueue_unicast_in(
                    &mut core,
                    Frame::nwk(nwk_frame, security),
                    policy,
                    confirm,
                    next_hop,
                    poll_address,
                )
            }
            NextHop::NeedDiscovery => self.hold_for_route(
                &mut core,
                Frame::nwk(nwk_frame, security),
                policy.priority,
                confirm,
                now,
            ),
            NextHop::Discard => {
                tracing::debug!(
                    "Dropping frame to {destination:?}: no route and discovery suppressed"
                );
                return Err(EnqueueError::RouteDiscoverySuppressed);
            }
        };

        self.commit_sends(core);
        Ok(handle)
    }

    /// Hold a unicast until a route to its destination is known. The routing table
    /// starts a discovery unless the frame can wait on one: a discovery of ours still
    /// underway, or one the timer pass starts.
    fn hold_for_route(
        &self,
        core: &mut ZigbeeCore,
        frame: Frame,
        priority: TxPriority,
        confirm: Confirm,
        now: CoreInstant,
    ) -> SendHandle {
        let Frame::Nwk { nwk_frame, .. } = &frame else {
            unreachable!("only NWK unicasts are routed")
        };
        let destination = nwk_frame.nwk_header.destination;

        tracing::debug!("Holding frame until a route to {destination:?} is known");
        let id = core.sends.enqueue_unrouted_unicast(
            UnroutedUnicast {
                frame,
                priority,
                confirm,
                destination,
            },
            now,
            &self.tunables,
        );

        let network_address = core.nib.network_address;
        let route_request_identifier = core.nib.routing.want_route(
            network_address,
            destination,
            now,
            self.tunables.route_discovery_time(),
            self.tunables.pending_route_discovery_attempts(),
            self.activity_params(),
        );
        if let Some(route_request_identifier) = route_request_identifier {
            self.broadcast_discovery_request(core, destination, route_request_identifier);
        }

        SendHandle::new(id, &self.send_watches)
    }

    pub(super) fn next_nwk_sequence_number(&self) -> u8 {
        self.core().nib.next_sequence_number()
    }

    /// Give the frame the auxiliary header for this attempt and return the key to
    /// encrypt it with, or `None` for a frame sent unsecured.
    pub(super) async fn secure_nwk_frame(
        &self,
        nwk_frame: &mut NwkFrame,
        security: NwkSecurityMode,
    ) -> Option<Key> {
        if security == NwkSecurityMode::NetworkKey {
            // The encryption frame counter always increments
            let frame_counter = self.next_nwk_frame_counter().await;
            nwk_frame.aux_header = Some(self.outgoing_aux_header(frame_counter));

            Some(self.core().nib.nwk_security.network_key())
        } else {
            None
        }
    }

    /// Refuse a frame that does not fit with no source route: no route can send it.
    /// Routing only picks a source route the frame still fits with.
    ///
    /// Each transmission gets a fresh auxiliary header, of the same length. It goes on
    /// now, so the frame is measured as it is sent.
    fn check_fits(
        &self,
        nwk_frame: &mut NwkFrame,
        security: NwkSecurityMode,
    ) -> Result<(), EnqueueError> {
        if security == NwkSecurityMode::NetworkKey {
            nwk_frame.aux_header = Some(self.outgoing_aux_header(0));
        }

        if nwk_frame.fits() {
            Ok(())
        } else {
            Err(EnqueueError::PayloadTooLong)
        }
    }

    /// The bytes a secured frame we originate leaves free for more payload. The first
    /// is the hard limit, with no source route. The second is the fill limit, on the
    /// route the frame would take now. See [`AsduWriter`].
    ///
    /// [`AsduWriter`]: ziggurat_zigbee::aps::asdu::AsduWriter
    pub(super) fn spare_room(&self, nwk_frame: &NwkFrame) -> (usize, usize) {
        let mut frame = nwk_frame.clone();
        frame.aux_header = Some(self.outgoing_aux_header(0));

        let now = self.core_now();
        let planned = {
            let core = self.core();
            next_hop::planned(
                &core.nib.routing,
                &core.nib.neighbors,
                &frame,
                self.next_hop_policy(&core.nib),
                now,
            )
        };

        (
            frame.spare_room().expect("the frame is built to fit"),
            planned
                .spare_room()
                .expect("routing picks only a source route the frame fits with"),
        )
    }

    /// The auxiliary header our frames are secured with. Its length does not depend on
    /// the frame counter, so a size check can pass any.
    pub(super) fn outgoing_aux_header(&self, frame_counter: u32) -> NwkAuxHeader {
        NwkAuxHeader {
            security_control: NwkSecurityHeaderControlField {
                security_level: NwkSecurityLevel::NoSecurity,
                key_id: NwkSecurityHeaderKeyId::NetworkKey,
                extended_nonce: true,
                require_verified_frame_counter: false,
            },
            frame_counter,
            extended_source: Some(self.state.ieee_address),
            key_sequence_number: self.core().nib.nwk_security.active_key_seq_number(),
        }
    }

    fn increment_tx_total(&self) {
        let tx_total = {
            let mut core = self.core();
            core.nib.tx_total = core.nib.tx_total.wrapping_add(1);
            core.nib.tx_total
        };

        // Handle `tx_total` wrapping
        if tx_total == 0x0000 {
            self.core().nib.neighbors.reset_transmit_failures();
        }
    }

    /// Wrap an encrypted NWK payload in a unicast 802.15.4 data frame. The sequence
    /// number is assigned at transmit time. `frame_pending` tells a polling device that
    /// more frames await it (802.15.4 spec 6.7.3).
    fn build_unicast_802154_data_frame<Payload>(
        &self,
        next_hop_address: Nwk,
        payload: Payload,
        frame_pending: bool,
    ) -> Ieee802154Frame<Payload> {
        let (pan_id, network_address) = {
            let core = self.core();
            (core.nib.pan_id, core.nib.network_address)
        };
        // Replaced when the frame is sent
        let ieee802154_sequence_number = self.mac_sequence_number.load(AtomicOrdering::Relaxed);
        Ieee802154Frame::Data(Ieee802154DataFrame {
            header: Ieee802154FrameHeader {
                frame_control: Ieee802154FrameControl {
                    frame_type: Ieee802154FrameType::Data,
                    security_enabled: false,
                    frame_pending,
                    ack_request: true,
                    pan_id_compression: true,
                    reserved1: false,
                    sequence_number_suppression: false,
                    information_elements_present: false,
                    dest_addr_mode: Ieee802154AddressingMode::Short,
                    frame_version: Ieee802154FrameVersion::Ieee2003,
                    src_addr_mode: Ieee802154AddressingMode::Short,
                },
                sequence_number: Some(ieee802154_sequence_number),
                dest_pan_id: Some(pan_id),
                dest_address: Some(Ieee802154Address::Nwk(next_hop_address)),
                src_pan_id: None,
                src_address: Some(Ieee802154Address::Nwk(network_address)),
            },
            payload,
            fcs: 0x0000, // It'll be replaced
        })
    }

    /// One transmit attempt for a unicast: assign the frame counter, encrypt, and send
    /// once. The send table decides what a failure means (a retry, or the verdict).
    pub(super) async fn transmit_unicast(
        &self,
        nwk_frame: &mut NwkFrame,
        next_hop_address: Nwk,
        security: NwkSecurityMode,
        frame_pending: bool,
    ) -> Result<(), DeliveryError> {
        // A device we have no link to is tried over the radio
        let phy = self
            .core()
            .nib
            .neighbors
            .link(next_hop_address)
            .map_or(PhyIndex::Radio, |link| link.phy);

        let key = self.secure_nwk_frame(nwk_frame, security).await;
        let mut ieee802154_frame = self.build_unicast_802154_data_frame(
            next_hop_address,
            OutgoingNwkFrame {
                frame: nwk_frame,
                key,
            },
            frame_pending,
        );

        // When forwarding packets to another node, update the counters for the neighbor
        {
            let mut core = self.core();
            let relaying_ieee = core.nib.address_map.eui64_for(next_hop_address);

            if let Some(relaying_ieee) = relaying_ieee {
                core.nib.neighbors.record_outbound_activity(
                    relaying_ieee,
                    self.core_now(),
                    self.tunables.link_status_period(),
                );
            }

            // And the routing table counters
            core.nib.routing.record_usage(
                nwk_frame.nwk_header.destination,
                self.core_now(),
                self.tunables.link_status_period(),
            );
        }

        self.increment_tx_total();

        let result = self
            .send_802154_frame(&mut ieee802154_frame, phy)
            .await
            .map(drop);

        if let Err(e) = &result {
            // Spec Table 3-75: an unacknowledged unicast is a transmit failure recorded
            // against the next hop. Counted per MCPS-DATA.request, like `nwkTxTotal`
            // above, so the two stay on the same denominator.
            if let DeliveryError::NwkNoAck { .. } = e {
                let mut core = self.core();
                if let Some(next_hop_eui64) = core.nib.address_map.eui64_for(next_hop_address) {
                    core.nib
                        .neighbors
                        .record_transmit_failure(next_hop_eui64, phy);
                }
            }

            tracing::warn!(
                "Failed to send unicast frame to {:?}: {e}",
                nwk_frame.nwk_header.destination
            );
        }

        // Our own route record was acked, on its first attempt or a retry
        let network_address = self.core().nib.network_address;
        if result.is_ok()
            && nwk_frame.nwk_header.source == network_address
            && matches!(
                nwk_frame.payload,
                NwkPayload::Command(NwkCommand::RouteRecord(_))
            )
        {
            self.core()
                .nib
                .routing
                .note_route_record_acked(nwk_frame.nwk_header.destination, next_hop_address);
        }

        result
    }

    /// A unicast exhausted its retries at the sender. The next hop is dead: invalidate
    /// routes through it. A frame we originated also drops any stored source route and
    /// pushes the MTORR scheduler; a frame we were relaying reports the failure back
    /// to its originator (spec 3.6.4.8.1).
    pub(super) fn handle_unicast_send_failure(&self, failed: FailedNwkUnicast, next_hop: Nwk) {
        let network_address = self.core().nib.network_address;
        if failed.source != network_address {
            self.handle_relay_failure(failed, next_hop);
            return;
        }

        let destination = failed.destination;
        self.invalidate_routes_via(next_hop);

        if self.core().nib.routing.remove_route_record(destination) {
            tracing::info!("Removed source route to {destination:?} after delivery failure");
            self.mark_dirty(PersistedKey::SourceRoute(destination));
        }

        // Expired indirect transactions to our own sleepy children are not routing
        // failures, so they do not push the MTORR scheduler.
        if self.sleepy_child_eui64(next_hop).is_none() {
            self.note_delivery_failure();
        }
    }

    /// Spec 3.6.6: a coordinator/router with rx-off end-device children must re-deliver
    /// every 0xFFFF broadcast to each of them as a MAC unicast, since a sleeping radio
    /// never hears the broadcast itself. The NWK source is skipped (it already has the
    /// frame). Each copy awaits its child's poll, or expires.
    fn maybe_fan_out_broadcast_to_sleepy_children(
        &self,
        core: &mut ZigbeeCore,
        nwk_frame: &NwkFrame,
        security: NwkSecurityMode,
        class: TrafficClass,
        copy_of: Option<SendId>,
    ) {
        if nwk_frame.nwk_header.destination != BROADCAST_ALL_DEVICES {
            return;
        }

        // The source already has the frame
        let sleepy_children = core
            .nib
            .neighbors
            .sleepy_children()
            .filter(|(_, child_nwk)| *child_nwk != nwk_frame.nwk_header.source);

        let policy = TxPolicy {
            priority: TxPriority::UserNormal,
            class,
        };

        for (child_eui64, child_nwk) in sleepy_children {
            let unicast = UnicastRecord {
                frame: Frame::nwk(nwk_frame.clone(), security),
                priority: policy.priority,
                confirm: Confirm::OnHandoff,
                next_hop: child_nwk,
                poll_address: Some(Ieee802154Address::Eui64(child_eui64)),
            };
            match copy_of {
                Some(broadcast) => core.sends.enqueue_broadcast_copy(
                    broadcast,
                    unicast,
                    self.core_now(),
                    &self.tunables,
                ),
                None => core
                    .sends
                    .enqueue_unicast(unicast, self.core_now(), &self.tunables),
            };
        }
    }

    /// Send a broadcast, retransmitted until its passive-ack quorum is heard or its
    /// attempts run out. `Err` rejects at admission and no handle is returned. A caller
    /// that does not await the send drops the handle.
    // The guard is moved into `commit_sends`; the lint misses the move
    #[allow(clippy::significant_drop_tightening)]
    pub(super) fn send_broadcast(&self, send: Broadcast) -> Result<SendHandle, EnqueueError> {
        let Broadcast {
            frame: mut nwk_frame,
            security,
            policy,
        } = send;
        self.check_fits(&mut nwk_frame, security)?;

        // Stack-critical broadcasts always pass; host- and forwarding-class broadcasts
        // yield to the reserves when the bucket is drained.
        let admission = self.broadcast_budget.lock().take(
            policy.class,
            self.core_now(),
            self.tunables.broadcast_budget_tokens(),
            self.tunables.broadcast_token_refill(),
            self.tunables.broadcast_critical_reserve(),
            self.tunables.broadcast_forwarding_reserve(),
        );

        if let BroadcastAdmission::Defer { retry_in } = admission {
            return Err(EnqueueError::RateLimited { retry_in });
        }

        nwk_frame.nwk_header.sequence_number = self.next_nwk_sequence_number();
        let key = (
            nwk_frame.nwk_header.source,
            nwk_frame.nwk_header.sequence_number,
        );

        // The passive ack contract is formed at transmission time: only routers that
        // are good neighbors right now are expected to relay
        let mut core = self.core();
        let audience = core
            .nib
            .neighbors
            .expected_broadcast_relayers(self.tunables.broadcast_relayer_max_link_cost());

        core.nib.broadcasts.record_transmission(
            key.0,
            key.1,
            audience,
            self.core_now(),
            self.tunables.broadcast_delivery_time(),
        );

        // The first copy is due now and the retries follow at the passive-ack interval:
        // a lost copy is not terminal, the schedule retransmits. The first copy on air
        // is the send's handoff; the end of the retransmissions is its delivery.
        let handle = self.enqueue_broadcast_in(
            &mut core,
            Frame::nwk(nwk_frame.clone(), security),
            policy,
            Schedule::PassiveAck {
                key,
                copies_remaining: self.tunables.max_broadcast_retries().saturating_add(1),
                next_attempt: self.core_now(),
            },
        );

        // Sleepy children never hear the over-the-air broadcast; queue a unicast copy
        // for each (spec 3.6.6)
        self.maybe_fan_out_broadcast_to_sleepy_children(
            &mut core,
            &nwk_frame,
            security,
            policy.class,
            Some(handle.id()),
        );
        self.commit_sends(core);
        Ok(handle)
    }

    /// Send a single-copy broadcast on `phys`: assign its sequence number and queue one
    /// copy for the sender. The transmit result is the verdict.
    pub(super) fn send_oneshot_broadcast(&self, send: Broadcast, phys: PhySet) -> Result<SendHandle, EnqueueError> {
        let Broadcast {
            frame: mut nwk_frame,
            security,
            policy,
        } = send;
        nwk_frame.nwk_header.sequence_number = self.next_nwk_sequence_number();

        let frame = Frame::Nwk {
            nwk_frame,
            security,
            phys,
        };
        Ok(self.enqueue_broadcast(frame, policy, Schedule::Once))
    }

    /// Whether we are on the network: not during a trip of our rejoin. Frames we
    /// originate meanwhile wait in the queue.
    pub(super) fn on_network(&self) -> bool {
        !self.away.load(AtomicOrdering::Acquire)
    }

    /// Encrypt and broadcast a single copy of a frame on every PHY in `phys`, then
    /// leave in `phys` only the PHYs that have yet to confirm it. A secondary PHY
    /// confirms it with [`TxResult::Acked`]; the radio is confirmed by its passive-ack
    /// quorum, which the send table tracks. The copy fails only if no PHY sent it.
    pub(super) async fn transmit_broadcast(
        &self,
        nwk_frame: &mut NwkFrame,
        security: NwkSecurityMode,
        phys: &mut PhySet,
    ) -> Result<(), DeliveryError> {
        let key = self.secure_nwk_frame(nwk_frame, security).await;

        let (pan_id, network_address) = {
            let core = self.core();
            (core.nib.pan_id, core.nib.network_address)
        };
        // Replaced when the frame is sent
        let ieee802154_sequence_number = self.mac_sequence_number.load(AtomicOrdering::Relaxed);

        let mut ieee802154_frame = Ieee802154Frame::Data(Ieee802154DataFrame {
            header: Ieee802154FrameHeader {
                frame_control: Ieee802154FrameControl {
                    frame_type: Ieee802154FrameType::Data,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: false,
                    pan_id_compression: true,
                    reserved1: false,
                    sequence_number_suppression: false,
                    information_elements_present: false,
                    dest_addr_mode: Ieee802154AddressingMode::Short,
                    frame_version: Ieee802154FrameVersion::Ieee2003,
                    src_addr_mode: Ieee802154AddressingMode::Short,
                },
                sequence_number: Some(ieee802154_sequence_number),
                dest_pan_id: Some(pan_id),
                // All broadcasts are sent to the 802.15.4 broadcast address, since the
                // distinction between Zigbee groups and broadcasts is at a higher layer
                dest_address: Some(Ieee802154Address::Nwk(Nwk(0xFFFF))),
                src_pan_id: None,
                src_address: Some(Ieee802154Address::Nwk(network_address)),
            },
            payload: OutgoingNwkFrame {
                frame: nwk_frame,
                key,
            },
            fcs: 0x0000, // It'll be replaced
        });

        self.increment_tx_total();

        let mut unconfirmed = PhySet::EMPTY;
        let mut sent = false;
        let mut first_error = None;

        for phy in self.phys().filter(|&phy| phys.contains(phy)) {
            match self.send_802154_frame(&mut ieee802154_frame, phy).await {
                Ok(TxResult::Acked) if phy != PhyIndex::Radio => sent = true,
                Ok(_) => {
                    sent = true;
                    unconfirmed.insert(phy);
                }
                Err(err) => {
                    unconfirmed.insert(phy);
                    first_error.get_or_insert(err);
                }
            }
        }

        *phys = unconfirmed;

        match first_error {
            Some(err) if !sent => Err(err),
            _ => Ok(()),
        }
    }

    /// Zigbee spec 3.6.4.3: relay a unicast frame addressed to another device.
    // The guard is moved into `commit_sends`; the lint misreads the early return
    #[allow(clippy::significant_drop_tightening)]
    pub(super) fn relay_unicast_nwk_frame(
        &self,
        mut nwk_frame: NwkFrame,
        sender_nwk: Nwk,
        phy: PhyIndex,
        lqi: u8,
        rssi: i8,
    ) {
        // Update the frame counter for the relaying device, exactly as for frames
        // addressed to us
        if let Some(aux_header) = &nwk_frame.aux_header
            && let Some(relaying_eui64) = aux_header.extended_source
        {
            self.core()
                .nib
                .nwk_security
                .note_inbound_frame_counter(relaying_eui64, aux_header.frame_counter);
        }

        // Transit frames are link quality measurements for the transmitting neighbor
        // just like frames addressed to us
        self.maybe_recompute_lqa(sender_nwk, phy, lqi, rssi);

        // Receiving a unicast from a neighbor counts as inbound activity
        self.core().nib.neighbors.record_inbound_activity(
            sender_nwk,
            self.core_now(),
            self.tunables.link_status_period(),
        );

        // Spec 3.6.2.2: the radius is decremented on receipt and a frame that reaches
        // zero is never retransmitted
        nwk_frame.nwk_header.radius = nwk_frame.nwk_header.radius.saturating_sub(1);
        if nwk_frame.nwk_header.radius == 0 {
            tracing::debug!("Not relaying frame, radius is exhausted");
            return;
        }

        // Spec 3.3.1.1.8: a frame from one of our end device children is relayed with
        // its End Device Initiator bit cleared
        self.core()
            .nib
            .neighbors
            .clear_end_device_initiator_for_relay(&mut nwk_frame.nwk_header);

        let destination = nwk_frame.nwk_header.destination;

        // Spec 3.6.4.5.5: each relay appends its network address to a transiting route
        // record command before forwarding it. Other command types (and frames we could
        // not decode) are relayed verbatim.
        if let NwkPayload::Command(command) = &mut nwk_frame.payload {
            match command {
                NwkCommand::RouteRecord(route_record) => {
                    route_record.relays.push(self.core().nib.network_address);

                    // Spec 3.6.4.5.5: with no room left in the frame for our address, the
                    // route record is discarded. How long a source route the concentrator
                    // will use is its own limit, not ours
                    if !nwk_frame.fits() {
                        tracing::warn!("Dropping transiting route record: the frame is full");
                        return;
                    }
                }
                // A relay SHALL append its address to a transiting route record; one we
                // could not parse cannot have it appended, so it is discarded rather than
                // forwarded with an incomplete relay list (spec 3.6.4.5.5).
                NwkCommand::Unparsed(raw)
                    if raw.first().copied() == Some(NwkCommandId::RouteRecord as u8) =>
                {
                    tracing::warn!("Dropping malformed transiting route record");
                    return;
                }
                _ => {}
            }
        }

        let now = self.core_now();
        let mut core = self.core();
        let nib = &mut core.nib;
        let policy = self.next_hop_policy(nib);
        let resolved = next_hop::resolve(
            &mut nib.routing,
            &nib.neighbors,
            &mut nwk_frame,
            &SendMode::Relay,
            policy,
            now,
        );

        let frame = Frame::nwk(nwk_frame, NwkSecurityMode::NetworkKey);
        match resolved {
            NextHop::Resolved(next_hop) => {
                tracing::debug!("Relaying frame to {destination:?} via {next_hop:?}");

                // The originator's sequence number is preserved. Any failure handling
                // (route invalidation, the network status back to the originator) follows
                // the send table's verdict; nothing is awaited here.
                let poll_address = Self::poll_address(&core.nib, next_hop);
                self.enqueue_unicast_in(
                    &mut core,
                    frame,
                    TxPolicy {
                        priority: TxPriority::UserNormal,
                        class: TrafficClass::Forwarding,
                    },
                    Confirm::OnHandoff,
                    next_hop,
                    poll_address,
                );
            }
            NextHop::NeedDiscovery => {
                self.hold_for_route(
                    &mut core,
                    frame,
                    TxPriority::UserNormal,
                    Confirm::OnHandoff,
                    now,
                );
            }
            NextHop::Discard => {
                tracing::debug!("Not relaying frame to {destination:?}, no route");
                return;
            }
        }

        self.commit_sends(core);
    }

    /// Zigbee spec 3.6.4.8.1: when relaying fails, the routes through the dead link are
    /// invalidated and the failure is reported: to the concentrator for a route it
    /// advertised, otherwise back to the frame's originator.
    fn handle_relay_failure(&self, failed: FailedNwkUnicast, next_hop: Nwk) {
        // A failure on a route a concentrator advertised is reported to the
        // concentrator, not to the frame's source
        let many_to_one = !failed.source_routed
            && self
                .core()
                .nib
                .routing
                .is_many_to_one_route(failed.destination);

        self.invalidate_routes_via(next_hop);

        if many_to_one {
            self.report_many_to_one_route_failure(&failed, next_hop);
            return;
        }

        let source = failed.source;

        let destination_ieee = self.core().nib.address_map.eui64_for(source);

        // Spec 3.6.4.8.1: failures while relaying along a source route are reported
        // as such, so the concentrator can drop the stored route
        let status_code = if failed.source_routed {
            NwkNetworkStatus::SourceRouteFailure
        } else {
            NwkNetworkStatus::LinkFailure
        };

        // The originator may be several hops away with no route cached; allow this
        // report to discover one.
        let network_address = self.core().nib.network_address;
        let network_status_frame = self
            .nwk_command_frame(
                network_address,
                source,
                NwkCommand::NetworkStatus(NwkNetworkStatusCommand {
                    status_code,
                    network_address: failed.destination,
                }),
            )
            .with_destination_ieee(destination_ieee)
            .with_discover_route(NwkRouteDiscovery::Enable);

        let send = Unicast {
            frame: network_status_frame,
            security: NwkSecurityMode::NetworkKey,
            mode: SendMode::Route(RouteDirective::StackDecides),
            policy: TxPolicy::STACK_CRITICAL,
            confirm: Confirm::OnHandoff,
        };
        if let Err(err) = self.send_unicast(send) {
            tracing::warn!("Failed to send network status report: {err}");
        }
    }

    /// Spec 3.6.4.8.1: tell a concentrator that the route it advertised broke at us, so
    /// it advertises again. Every router within its radius has a route to it, so the
    /// report goes to a random other router neighbor rather than the dead next hop.
    // The guard is moved into `commit_sends`; the lint misreads the early return
    #[allow(clippy::significant_drop_tightening)]
    fn report_many_to_one_route_failure(&self, failed: &FailedNwkUnicast, dead_next_hop: Nwk) {
        let concentrator = failed.destination;
        let mut core = self.core();

        let relays: Vec<Nwk> = core
            .nib
            .neighbors
            .live_router_links()
            .into_iter()
            .filter(|&relay| relay != dead_next_hop)
            .collect();

        if relays.is_empty() {
            tracing::debug!("No router neighbor to report a broken route to {concentrator:?}");
            return;
        }

        let relay = relays[usize::from(crate::rng::random_u16::<R>()) % relays.len()];

        tracing::info!(
            "Reporting a broken many-to-one route to {concentrator:?} through {relay:?}"
        );

        let frame = self
            .nwk_command_frame(
                core.nib.network_address,
                concentrator,
                NwkCommand::NetworkStatus(NwkNetworkStatusCommand {
                    status_code: NwkNetworkStatus::ManyToOneRouteFailure,
                    network_address: failed.source,
                }),
            )
            .with_sequence_number(core.nib.next_sequence_number());

        let poll_address = Self::poll_address(&core.nib, relay);
        self.enqueue_unicast_in(
            &mut core,
            Frame::nwk(frame, NwkSecurityMode::NetworkKey),
            TxPolicy::STACK_CRITICAL,
            Confirm::OnHandoff,
            relay,
            poll_address,
        );
        self.commit_sends(core);
    }

    /// Zigbee spec 3.6.6: re-broadcast a newly seen broadcast frame, preserving the
    /// originator's source address and sequence number. The first relay is jittered to
    /// decorrelate from the originator's wave; the broadcast-retransmit reactor then
    /// retransmits until the passive-ack quorum is heard or attempts run out.
    // The guard is moved into `commit_sends`; the lint misses the move
    #[allow(clippy::significant_drop_tightening)]
    fn maybe_relay_broadcast(&self, nwk_frame: &NwkFrame, arrival: PhyIndex) {
        // Broadcast NWK commands are not generically relayed: link status and leave
        // frames have a radius of 1, and route requests accumulate path cost in their
        // own relay logic
        if nwk_frame.nwk_header.frame_control.frame_type != NwkFrameType::Data {
            return;
        }

        // Our own broadcasts are relayed back to us by neighbors
        let network_address = self.core().nib.network_address;
        if nwk_frame.nwk_header.source == network_address {
            return;
        }

        let mut relayed_frame = nwk_frame.clone();

        // Spec 3.3.1.1.8: a broadcast from one of our end device children is relayed
        // with its End Device Initiator bit cleared, both over the air and in the
        // copies queued for sleepy children
        self.core()
            .nib
            .neighbors
            .clear_end_device_initiator_for_relay(&mut relayed_frame.nwk_header);

        // Spec 3.6.6: deliver another device's 0xFFFF broadcast to our own sleepy
        // children as MAC unicasts (a no-op for non-0xFFFF destinations).
        let mut core = self.core();
        self.maybe_fan_out_broadcast_to_sleepy_children(
            &mut core,
            &relayed_frame,
            NwkSecurityMode::NetworkKey,
            TrafficClass::Forwarding,
            None,
        );
        self.commit_sends(core);

        relayed_frame.nwk_header.radius = relayed_frame.nwk_header.radius.saturating_sub(1);
        if relayed_frame.nwk_header.radius == 0 {
            tracing::debug!("Not relaying broadcast, radius is exhausted");
            return;
        }

        let key = (
            relayed_frame.nwk_header.source,
            relayed_frame.nwk_header.sequence_number,
        );

        // The first relay waits out the jitter. The passive-ack contract was recorded
        // when we received the frame, so the timer's quorum check already covers
        // relayed broadcasts.
        self.enqueue_broadcast(
            Frame::Nwk {
                nwk_frame: relayed_frame,
                security: NwkSecurityMode::NetworkKey,
                phys: PhySet::relaying_from(arrival),
            },
            TxPolicy {
                priority: TxPriority::UserNormal,
                class: TrafficClass::Forwarding,
            },
            Schedule::PassiveAck {
                key,
                copies_remaining: self.tunables.max_broadcast_retries().saturating_add(1),
                next_attempt: self.core_now() + self.broadcast_jitter(),
            },
        );
    }
}
