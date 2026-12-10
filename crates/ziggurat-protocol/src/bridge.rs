//! The runtime-agnostic bridge between the wire payloads and a live `ZigbeeStack`.
//!
//! Reads (network info, table scans), the persisted state that `configure` and the
//! loads carry, and the mappings for `send_aps`, beacons, and notifications. Shared verbatim by the
//! embedded firmware and the host server so the two cannot drift.

use alloc::vec::Vec;
use core::time::Duration;

use ziggurat_driver::runtime::Runtime;
use ziggurat_driver::zigbee_stack::{
    ApsAck, DeliveryError, DeviceLeaveReason, EnqueueError, GpdId, GpdfTarget, HostRoute,
    NetworkBeacon, NwkDeviceType, Persisted, RouteDirective, SendHandle, TclkFlavor, TclkSeed,
    TrustCenter, TxPriority, ZigbeeNotification, ZigbeeStack,
};
use ziggurat_ieee_802154::types::{Eui64, Key, Nwk};
use ziggurat_phy::{RadioPhy, SecondaryPhy};
use ziggurat_zigbee::nwk::frame::NwkSecurityHeaderKeyId;
use ziggurat_zigbee::nwk::routing;
use ziggurat_zigbee::zdp::descriptors::ManufacturerCode;
use ziggurat_zigbee::zdp::{SimpleDescriptor, MAX_DESCRIPTOR_SIZE};

use crate::send_tracker::{ConfirmKind, SendTracker};

use crate::wire::*;

pub(crate) const fn node_role(role: NodeRole) -> NwkDeviceType {
    match role {
        NodeRole::Router => NwkDeviceType::Router,
        NodeRole::Coordinator => NwkDeviceType::Coordinator,
        NodeRole::EndDevice => NwkDeviceType::EndDevice,
    }
}

pub(crate) const fn tclk_seed(seed: Key, flavor: TclkFlavorId) -> TclkSeed {
    TclkSeed {
        seed,
        flavor: match flavor {
            TclkFlavorId::Ezsp => TclkFlavor::Ezsp,
            TclkFlavorId::ZStack => TclkFlavor::ZStack,
        },
    }
}

/// The persisted state a `configure` payload carries: what `SetRole` through
/// `SetApsFrameCounter`, `SetTrustCenterAddress`, `SetChannel`, `SetNwkUpdateId`,
/// `SetTxPower` and `SetConcentrator` store. The optional TCLK seed comes first: a
/// network is complete once every required entry is stored, so an interrupted write must
/// not lose the seed.
pub(crate) fn configure_state(payload: &ConfigurePayload) -> Vec<Persisted> {
    let state = &payload.state;
    let seed = state
        .has_tclk_seed
        .then(|| Persisted::TclkSeed(tclk_seed(state.tclk_seed.clone(), state.tclk_flavor)));
    let trust_center_address = match payload.role {
        // `Configure` carries no trust center address for a router
        NodeRole::Router | NodeRole::EndDevice => Eui64([0; 8]),
        NodeRole::Coordinator => state.ieee_address,
    };

    seed.into_iter()
        .chain([
            Persisted::DeviceType(node_role(payload.role)),
            Persisted::Depth(payload.depth),
            Persisted::PanId(state.pan_id),
            Persisted::ExtendedPanId(state.extended_pan_id),
            Persisted::NwkAddress(state.nwk_address),
            Persisted::IeeeAddress(state.ieee_address),
            Persisted::NetworkKey {
                key: state.network_key.clone(),
                seq: state.network_key_seq,
            },
            Persisted::TcLinkKey(state.tc_link_key.clone()),
            Persisted::TrustCenterAddress(trust_center_address),
            Persisted::Channel(state.channel),
            Persisted::UpdateId(state.nwk_update_id),
            Persisted::TxPower(state.tx_power),
            Persisted::Concentrator(payload.source_routing),
            Persisted::NwkFrameCounter(state.network_key_tx_counter),
            Persisted::ApsFrameCounter(state.aps_frame_counter),
        ])
        .collect()
}

pub fn network_info_payload<P: RadioPhy, S: SecondaryPhy, R: Runtime>(
    stack: &ZigbeeStack<P, S, R>,
    started: bool,
) -> NetworkInfoPayload {
    let stack_state = &stack.state;
    let core = stack_state.core.lock();
    let nwk_security = &core.nib.nwk_security;
    let aps_security = &core.aib.aps_security;

    // Only the trust center holds a TCLK seed
    let (has_tclk_seed, tclk_seed, tclk_flavor) = core
        .trust_center
        .as_ref()
        .and_then(TrustCenter::tclk_seed)
        .map_or((false, Key([0; 16]), TclkFlavorId::ZStack), |tclk| {
            (
                true,
                tclk.seed.clone(),
                match tclk.flavor {
                    TclkFlavor::ZStack => TclkFlavorId::ZStack,
                    TclkFlavor::Ezsp => TclkFlavorId::Ezsp,
                },
            )
        });

    NetworkInfoPayload {
        state: NetworkState {
            channel: core.nib.channel,
            nwk_update_id: core.nib.update_id,
            pan_id: core.nib.pan_id,
            extended_pan_id: core.nib.extended_pan_id,
            nwk_address: core.nib.network_address,
            ieee_address: stack_state.ieee_address,
            network_key: nwk_security.network_key(),
            network_key_seq: nwk_security.key_seq_number(),
            network_key_tx_counter: nwk_security.outgoing_frame_counter(),
            tc_link_key: aps_security.global_link_key().clone(),
            has_tclk_seed,
            tclk_seed,
            tclk_flavor,
            tx_power: stack.tx_power(),
            aps_frame_counter: aps_security.outgoing_frame_counter(),
        },
        key_count: aps_security.device_key_count() as u16,
        started,
        device_type: match core.nib.device_type {
            NwkDeviceType::Coordinator => NodeRole::Coordinator,
            NwkDeviceType::Router => NodeRole::Router,
            NwkDeviceType::EndDevice => NodeRole::EndDevice,
        },
        depth: core.nib.depth,
        trust_center_address: core.aib.trust_center_address,
        network_manager: core.nib.manager_address,
        channel_mask: core.aib.channel_mask,
        concentrator: core.nib.is_concentrator,
    }
}

#[allow(clippy::significant_drop_tightening)] // the snapshot is built under the lock
pub fn key_entries<P: RadioPhy, S: SecondaryPhy, R: Runtime>(
    stack: &ZigbeeStack<P, S, R>,
) -> Vec<KeyEntry> {
    let core = stack.state.core.lock();
    let aps = &core.aib.aps_security;
    let outgoing = aps.outgoing_frame_counter();
    aps.device_keys()
        .map(|(partner, entry)| KeyEntry {
            key: entry.key.clone(),
            tx_counter: outgoing,
            rx_counter: aps.incoming_frame_counter(partner).unwrap_or(0),
            seq: 0,
            partner_ieee: partner,
        })
        .collect()
}

pub fn child_entries<P: RadioPhy, S: SecondaryPhy, R: Runtime>(
    stack: &ZigbeeStack<P, S, R>,
) -> Vec<ChildEntry> {
    let core = stack.state.core.lock();
    core.nib
        .neighbors
        .entries()
        // Router children need no restore: their next link status recreates the entry
        .filter(|entry| entry.is_child() && entry.device_type == NwkDeviceType::EndDevice)
        .map(|entry| ChildEntry {
            ieee: entry.extended_address,
            nwk: entry.network_address,
            flags: ChildFlags {
                rx_on_when_idle: entry.rx_on_when_idle,
                device_type: ChildDeviceType::EndDevice,
            },
            timeout: entry.device_timeout.map_or(0, timeout_secs),
        })
        .collect()
}

/// A keepalive timeout on the wire, in seconds.
fn timeout_secs(timeout: Duration) -> u32 {
    u32::try_from(timeout.as_secs()).expect("a keepalive timeout fits in u32 seconds")
}

pub fn address_entries<P: RadioPhy, S: SecondaryPhy, R: Runtime>(
    stack: &ZigbeeStack<P, S, R>,
) -> Vec<AddressEntry> {
    let core = stack.state.core.lock();
    core.nib
        .address_map
        .entries(core.nib.network_address)
        .map(|(ieee, nwk)| AddressEntry { ieee, nwk })
        .collect()
}

pub fn route_entries<P: RadioPhy, S: SecondaryPhy, R: Runtime>(
    stack: &ZigbeeStack<P, S, R>,
) -> Vec<RouteEntry> {
    let core = stack.state.core.lock();
    core.nib
        .routing
        .entries()
        .filter(|entry| matches!(entry.status, routing::Status::Active))
        .map(|entry| RouteEntry {
            destination: entry.destination,
            next_hop: entry.next_hop_address,
            path_cost: entry.path_cost,
        })
        .collect()
}

/// The persisted state a `load_key_table` payload carries.
pub(crate) fn key_table_state(payload: LoadKeyTablePayload) -> Vec<Persisted> {
    payload
        .entries
        .into_iter()
        .map(|entry| Persisted::LinkKey {
            ieee: entry.partner_ieee,
            key: entry.key,
            rx_counter: entry.rx_counter,
        })
        .collect()
}

/// The persisted state a `load_children` payload carries.
pub(crate) fn children_state(payload: LoadChildrenPayload) -> Vec<Persisted> {
    payload.entries.into_iter().map(child_state).collect()
}

/// The persisted state a `deprecated_load_children` payload carries: children whose
/// keepalive timeouts are unknown.
pub(crate) fn deprecated_children_state(payload: DeprecatedLoadChildrenPayload) -> Vec<Persisted> {
    payload
        .entries
        .into_iter()
        .map(|entry| {
            child_state(ChildEntry {
                ieee: entry.ieee,
                nwk: entry.nwk,
                flags: entry.flags,
                timeout: 0,
            })
        })
        .collect()
}

fn child_state(entry: ChildEntry) -> Persisted {
    Persisted::Child {
        ieee: entry.ieee,
        nwk: entry.nwk,
        device_type: match entry.flags.device_type {
            ChildDeviceType::Router => NwkDeviceType::Router,
            // Unknown restores as an end device (the safe frame-pending default).
            ChildDeviceType::Unknown | ChildDeviceType::EndDevice => NwkDeviceType::EndDevice,
        },
        rx_on_when_idle: entry.flags.rx_on_when_idle,
        timeout: (entry.timeout != 0).then(|| Duration::from_secs(u64::from(entry.timeout))),
    }
}

/// The persisted state a `load_address_cache` payload carries.
pub(crate) fn address_cache_state(payload: LoadAddressCachePayload) -> Vec<Persisted> {
    payload
        .entries
        .into_iter()
        .map(|entry| Persisted::Address {
            ieee: entry.ieee,
            nwk: entry.nwk,
        })
        .collect()
}

/// The persisted state a `load_route_table` payload carries.
pub(crate) fn route_table_state(payload: LoadRouteTablePayload) -> Vec<Persisted> {
    payload
        .entries
        .into_iter()
        .map(|entry| Persisted::Route {
            destination: entry.destination,
            next_hop: entry.next_hop,
            path_cost: entry.path_cost,
        })
        .collect()
}

/// The persisted state a `load_source_routes` payload carries.
pub(crate) fn source_routes_state(payload: LoadSourceRoutesPayload) -> Vec<Persisted> {
    payload
        .entries
        .into_iter()
        .map(|entry| Persisted::SourceRoute {
            destination: entry.destination,
            relays: entry.relays,
        })
        .collect()
}

pub fn add_endpoint<P: RadioPhy, S: SecondaryPhy, R: Runtime>(
    stack: &ZigbeeStack<P, S, R>,
    payload: AddEndpointPayload,
) -> Result<(), Error> {
    if !(1..=254).contains(&payload.endpoint) {
        tracing::warn!("Rejecting endpoint {}", payload.endpoint);
        return Err(Status::InvalidRequest.into());
    }

    let descriptor = SimpleDescriptor {
        endpoint: payload.endpoint,
        profile_id: payload.profile_id,
        device_id: payload.device_id,
        device_version: payload.device_version,
        input_clusters: payload.input_clusters,
        output_clusters: payload.output_clusters,
    };

    if descriptor.length() > MAX_DESCRIPTOR_SIZE {
        tracing::warn!(
            "Rejecting endpoint {}: its descriptor takes {} bytes, more than {MAX_DESCRIPTOR_SIZE}",
            payload.endpoint,
            descriptor.length()
        );
        return Err(Status::InvalidRequest.into());
    }

    stack.state.core.lock().descriptors.add_endpoint(descriptor);
    Ok(())
}

pub fn set_manufacturer_codes<P: RadioPhy, S: SecondaryPhy, R: Runtime>(
    stack: &ZigbeeStack<P, S, R>,
    payload: SetManufacturerCodesPayload,
) -> Result<(), Error> {
    if payload.entries.iter().any(|entry| entry.prefix.len() > 8) {
        tracing::warn!("Rejecting a manufacturer code prefix longer than an EUI64");
        return Err(Status::InvalidRequest.into());
    }

    let codes = payload
        .entries
        .into_iter()
        .map(|entry| ManufacturerCode {
            prefix: entry.prefix,
            code: entry.code,
        })
        .collect();

    stack
        .state
        .core
        .lock()
        .descriptors
        .set_manufacturer_codes(codes);
    Ok(())
}

impl From<&NetworkBeacon> for BeaconPayload {
    fn from(beacon: &NetworkBeacon) -> Self {
        Self {
            channel: beacon.channel,
            source: beacon.source.unwrap_or(Nwk(0xFFFF)),
            pan_id: beacon.pan_id,
            extended_pan_id: beacon.extended_pan_id,
            permit_joining: beacon.permit_joining,
            router_capacity: beacon.router_capacity,
            end_device_capacity: beacon.end_device_capacity,
            stack_profile: beacon.stack_profile,
            protocol_version: beacon.protocol_version,
            device_depth: beacon.device_depth,
            update_id: beacon.update_id,
            lqi: beacon.lqi,
            rssi: beacon.rssi,
        }
    }
}

/// Hand a unicast send to the stack, returning a [`SendHandle`] and the
/// [`ConfirmKind`] that says which confirm frames it owes; the caller registers both
/// in its [`SendTracker`].
pub fn send_unicast<P: RadioPhy, S: SecondaryPhy, R: Runtime>(
    stack: &ZigbeeStack<P, S, R>,
    payload: SendUnicastPayload,
) -> Result<((SendHandle, ConfirmKind), SendUnicastResultPayload), Error> {
    let aps_security = (payload.flags.aps_encryption && payload.flags.has_eui64)
        .then_some(payload.destination_eui64);
    let aps_ack = if payload.flags.aps_ack {
        ApsAck::Request
    } else {
        ApsAck::None
    };
    let aps_counter = payload.flags.force_aps_seq.then_some(payload.aps_seq);
    let route = route_directive(payload.route, payload.next_hop, payload.relays)?;

    let confirm_kind = if payload.flags.aps_ack {
        ConfirmKind::UnicastApsAck
    } else {
        ConfirmKind::UnicastNoAck
    };

    stack
        .send_aps_unicast(
            payload.destination,
            payload.profile_id,
            payload.cluster_id,
            payload.src_ep,
            payload.dst_ep,
            aps_ack,
            aps_counter,
            payload.radius,
            payload.asdu,
            aps_security,
            payload.flags.sleepy_destination,
            TxPriority::from_host(payload.priority),
            route,
        )
        .map(|(handle, aps_seq)| ((handle, confirm_kind), SendUnicastResultPayload { aps_seq }))
        .map_err(|e| enqueue_error(&e))
}

/// Hand a broadcast send to the stack; its confirm frame follows the end of its
/// retransmissions.
pub fn send_broadcast<P: RadioPhy, S: SecondaryPhy, R: Runtime>(
    stack: &ZigbeeStack<P, S, R>,
    payload: SendBroadcastPayload,
) -> Result<(SendHandle, ConfirmKind), Error> {
    stack
        .send_aps_broadcast(
            payload.destination,
            payload.profile_id,
            payload.cluster_id,
            payload.src_ep,
            payload.dst_ep,
            payload.radius,
            payload.asdu,
            TxPriority::from_host(payload.priority),
        )
        .map(|handle| (handle, ConfirmKind::Broadcast))
        .map_err(|e| enqueue_error(&e))
}

/// Hand a GPDF to the stack, held until its GPD listens. Its confirm frame is a
/// `SendConfirm`: transmitted, or why not.
pub fn send_gpdf<P: RadioPhy, S: SecondaryPhy, R: Runtime>(
    stack: &ZigbeeStack<P, S, R>,
    payload: SendGpdfPayload,
) -> Result<(SendHandle, ConfirmKind), Error> {
    let target = match payload.target {
        GpdfTargetKind::SrcId => GpdfTarget::Gpd(GpdId::SrcId(payload.src_id.unwrap())),
        GpdfTargetKind::Ieee => GpdfTarget::Gpd(GpdId::Ieee {
            ieee: payload.gpd_ieee.unwrap(),
            endpoint: payload.endpoint.unwrap(),
        }),
        GpdfTargetKind::Maintenance => GpdfTarget::Maintenance,
    };

    stack
        .send_gpdf(
            target,
            payload.channel,
            payload.command_id,
            &payload.payload,
            Duration::from_millis(u64::from(payload.lifetime_ms)),
        )
        .map(|handle| (handle, ConfirmKind::UnicastNoAck))
        .map_err(|e| enqueue_error(&e))
}

/// Hand a groupcast send to the stack; it rides the broadcast machinery, so its confirm
/// frame likewise follows the end of its retransmissions.
pub fn send_groupcast<P: RadioPhy, S: SecondaryPhy, R: Runtime>(
    stack: &ZigbeeStack<P, S, R>,
    payload: SendGroupcastPayload,
) -> Result<(SendHandle, ConfirmKind), Error> {
    stack
        .send_aps_groupcast(
            payload.group_id,
            payload.profile_id,
            payload.cluster_id,
            payload.src_ep,
            payload.radius,
            payload.asdu,
            TxPriority::from_host(payload.priority),
        )
        .map(|handle| (handle, ConfirmKind::Broadcast))
        .map_err(|e| enqueue_error(&e))
}

/// Map a synchronous admission failure onto its wire `Error` frame.
fn enqueue_error(e: &EnqueueError) -> Error {
    match e {
        EnqueueError::RateLimited { retry_in } => Error::rate_limited(*retry_in),
        EnqueueError::NotStarted => Status::NotStarted.into(),
        EnqueueError::PayloadTooLong => Status::PayloadTooLong.into(),
        EnqueueError::SecurityUnavailable => Status::SecurityUnavailable.into(),
        EnqueueError::RouteDiscoverySuppressed => Status::NoRoute.into(),
    }
}

/// Build the driver's [`RouteDirective`] from the wire route control.
fn route_directive(
    control: RouteControl,
    next_hop: Option<Nwk>,
    relays: Option<SourceRouteRelays>,
) -> Result<RouteDirective, Error> {
    let host_source_route = |relays: SourceRouteRelays| -> Result<HostRoute, Error> {
        if relays.relays.is_empty() {
            tracing::warn!("Rejecting a host source route with no relays");
            Err(Status::InvalidRequest.into())
        } else {
            Ok(HostRoute::SourceRoute(relays.relays))
        }
    };

    Ok(match control {
        RouteControl::StackDecides => RouteDirective::StackDecides,
        RouteControl::HintNextHop => RouteDirective::Hint(HostRoute::NextHop(next_hop.unwrap())),
        RouteControl::ForceNextHop => RouteDirective::Force(HostRoute::NextHop(next_hop.unwrap())),
        RouteControl::HintSourceRoute => RouteDirective::Hint(host_source_route(relays.unwrap())?),
        RouteControl::ForceSourceRoute => {
            RouteDirective::Force(host_source_route(relays.unwrap())?)
        }
    })
}

/// Cancel an in-flight send by the `request_id` it was issued under.
///
/// The reply is true if the tracker held the send and the driver settled it with
/// `Cancelled`. A send in the radio at that moment is refused: its own result follows.
pub fn cancel_request<P: RadioPhy, S: SecondaryPhy, R: Runtime>(
    stack: &ZigbeeStack<P, S, R>,
    tracker: &mut SendTracker,
    payload: &CancelRequestPayload,
) -> CancelResultPayload {
    let cancelled = tracker
        .send_id(payload.request_id)
        .is_some_and(|send_id| stack.cancel_send(send_id));
    CancelResultPayload { cancelled }
}

/// Apply a `set_tunable` to the stack: the name is matched against the Rust field
/// names of `Tunables`, the raw value decoded per the field's type.
pub fn set_tunable<P: RadioPhy, S: SecondaryPhy, R: Runtime>(
    stack: &ZigbeeStack<P, S, R>,
    payload: &SetTunablePayload,
) -> Result<(), Error> {
    let name = core::str::from_utf8(&payload.name).map_err(|_| {
        tracing::warn!("Tunable name is not UTF-8");
        Error::Status(Status::InvalidRequest)
    })?;

    stack.set_tunable(name, payload.value).map_err(|e| {
        tracing::warn!("Rejecting set_tunable {name}: {e}");
        Error::Status(Status::InvalidRequest)
    })
}

/// Mirror a send's terminal result onto its wire status. Exhaustive on purpose: a new
/// `DeliveryError` variant must pick its `SendStatus` here to compile.
pub(crate) const fn send_status(result: &Result<(), DeliveryError>) -> SendStatus {
    match result {
        Ok(()) => SendStatus::Success,
        Err(err) => match err {
            DeliveryError::RouteDiscoveryTimeout => SendStatus::RouteDiscoveryTimeout,
            DeliveryError::NwkNoAck { .. } => SendStatus::NwkNoAck,
            DeliveryError::CcaFailure => SendStatus::CcaFailure,
            DeliveryError::TransmitFailed(_) => SendStatus::TransmitFailed,
            DeliveryError::FrameTooLong => SendStatus::FrameTooLong,
            DeliveryError::ApsAckTimeout => SendStatus::ApsAckTimeout,
            DeliveryError::HandoffTimeout => SendStatus::HandoffTimeout,
            DeliveryError::IndirectExpired { .. } => SendStatus::IndirectExpired,
            DeliveryError::Cancelled => SendStatus::Cancelled,
            DeliveryError::Radio(_) => SendStatus::RadioError,
            DeliveryError::GpdfExpired => SendStatus::GpdfExpired,
            DeliveryError::GpdfReplaced => SendStatus::GpdfReplaced,
            // A missed window is retried until the GPDF expires, so it is only ever
            // the verdict of an expired GPDF
            DeliveryError::GpdfWindowMissed => SendStatus::GpdfExpired,
        },
    }
}

/// Encode one unsolicited notification. `send_confirm`/`aps_ack_confirm` carry
/// their originating request id in the envelope.
pub fn notification_frame(update: &ZigbeeNotification) -> Option<Vec<u8>> {
    let notification = match update {
        ZigbeeNotification::ReceivedApsCommand {
            source,
            destination,
            group,
            profile_id,
            cluster_id,
            src_ep,
            dst_ep,
            lqi,
            rssi,
            aps_encrypted,
            data,
        } => Notification::ReceivedAps(ReceivedApsPayload {
            source: *source,
            destination: *destination,
            has_group: group.is_some(),
            aps_encrypted: *aps_encrypted,
            group: group.unwrap_or(0),
            profile_id: *profile_id,
            cluster_id: *cluster_id,
            src_ep: *src_ep,
            dst_ep: *dst_ep,
            lqi: *lqi,
            rssi: *rssi,
            data: data.clone(),
        }),
        ZigbeeNotification::DeviceJoined {
            nwk,
            ieee,
            parent,
            device_type,
            rx_on_when_idle,
        } => {
            let device_type = match device_type {
                Some(NwkDeviceType::Router) => ChildDeviceType::Router,
                Some(NwkDeviceType::EndDevice) => ChildDeviceType::EndDevice,
                // `None` (learned via a router's Update-Device) or the nonsensical
                // Coordinator both map to Unknown
                _ => ChildDeviceType::Unknown,
            };
            Notification::DeviceJoined(DeviceJoinedPayload {
                nwk: *nwk,
                ieee: *ieee,
                parent: *parent,
                flags: ChildFlags {
                    rx_on_when_idle: *rx_on_when_idle,
                    device_type,
                },
            })
        }
        ZigbeeNotification::DeviceLeft { nwk, ieee, reason } => {
            let (reason_code, rejoin, router, router_ieee) = match reason {
                DeviceLeaveReason::Announced { rejoin } => {
                    (LeaveReason::Announced, *rejoin, None, None)
                }
                DeviceLeaveReason::RouterReported {
                    router,
                    router_ieee,
                } => (
                    LeaveReason::RouterReported,
                    false,
                    Some(*router),
                    *router_ieee,
                ),
                DeviceLeaveReason::KeepaliveTimeout => {
                    (LeaveReason::KeepaliveTimeout, false, None, None)
                }
            };
            Notification::DeviceLeft(DeviceLeftPayload {
                nwk: *nwk,
                has_ieee: ieee.is_some(),
                rejoin,
                has_router_ieee: router_ieee.is_some(),
                ieee: ieee.unwrap_or(Eui64([0; 8])),
                reason: reason_code,
                router: router.unwrap_or(Nwk(0xFFFF)),
                router_ieee: router_ieee.unwrap_or(Eui64([0; 8])),
            })
        }
        ZigbeeNotification::ReceivedGpdf {
            mac_sequence_number,
            source_ieee,
            lqi,
            rssi,
            data,
        } => Notification::ReceivedGpdf(ReceivedGpdfPayload {
            mac_sequence_number: *mac_sequence_number,
            has_source_ieee: source_ieee.is_some(),
            source_ieee: source_ieee.unwrap_or(Eui64([0; 8])),
            lqi: *lqi,
            rssi: *rssi,
            data: data.clone(),
        }),
        ZigbeeNotification::FrameCounterUpdate { frame_counter } => {
            Notification::FrameCounter(FrameCounterPayload {
                frame_counter: *frame_counter,
            })
        }
        ZigbeeNotification::LinkKeyUpdate { ieee, key } => Notification::LinkKey(LinkKeyPayload {
            ieee: *ieee,
            key: key.clone(),
        }),
        ZigbeeNotification::RouteRecord {
            destination,
            relays,
        } => Notification::RouteRecord(RouteRecordPayload {
            destination: *destination,
            relays: relays.clone(),
        }),
        ZigbeeNotification::ApsFrameCounterUpdate { frame_counter } => {
            Notification::ApsFrameCounter(ApsFrameCounterPayload {
                frame_counter: *frame_counter,
            })
        }
        ZigbeeNotification::ChannelChanged { channel } => {
            Notification::ChannelChanged(ChannelChangedPayload { channel: *channel })
        }
        ZigbeeNotification::UpdateIdChanged { update_id } => {
            Notification::UpdateIdChanged(UpdateIdChangedPayload {
                nwk_update_id: *update_id,
            })
        }
        ZigbeeNotification::NetworkManagerChanged { manager } => {
            Notification::NetworkManagerChanged(NetworkManagerPayload {
                nwk_address: *manager,
            })
        }
        ZigbeeNotification::ChannelMaskChanged { channel_mask } => {
            Notification::ChannelMaskChanged(ChannelMaskPayload {
                channel_mask: *channel_mask,
            })
        }
        ZigbeeNotification::ChildChanged {
            ieee,
            nwk,
            device_type,
            rx_on_when_idle,
            timeout,
        } => Notification::ChildChanged(ChildEntry {
            ieee: *ieee,
            nwk: *nwk,
            flags: ChildFlags {
                rx_on_when_idle: *rx_on_when_idle,
                device_type: match device_type {
                    NwkDeviceType::Router => ChildDeviceType::Router,
                    NwkDeviceType::EndDevice => ChildDeviceType::EndDevice,
                    NwkDeviceType::Coordinator => ChildDeviceType::Unknown,
                },
            },
            timeout: timeout.map_or(0, timeout_secs),
        }),
        ZigbeeNotification::LinkKeyRemoved { ieee } => {
            Notification::LinkKeyRemoved(LinkKeyRemovedPayload { ieee: *ieee })
        }
        ZigbeeNotification::RouteRecordRemoved { destination } => {
            Notification::RouteRecordRemoved(RouteRecordRemovedPayload {
                destination: *destination,
            })
        }
        ZigbeeNotification::NwkAddressChanged { nwk_address } => {
            Notification::NwkAddressChanged(NwkAddressPayload {
                nwk_address: *nwk_address,
            })
        }
        ZigbeeNotification::PanIdChanged { pan_id } => {
            Notification::PanIdChanged(PanIdPayload { pan_id: *pan_id })
        }
        ZigbeeNotification::NetworkKeyChanged { key, seq } => {
            Notification::NetworkKeyChanged(NetworkKeyPayload {
                key: key.clone(),
                seq: *seq,
            })
        }
        ZigbeeNotification::DepthChanged { depth } => {
            Notification::DepthChanged(DepthPayload { depth: *depth })
        }
        ZigbeeNotification::ChildRemoved { ieee } => {
            Notification::ChildRemoved(ChildRemovedPayload { ieee: *ieee })
        }
        ZigbeeNotification::ApsDecryptionFailure {
            source,
            source_ieee,
            frame_counter,
            key_id,
        } => {
            let key_id = match key_id {
                NwkSecurityHeaderKeyId::DataKey => KeyId::Data,
                NwkSecurityHeaderKeyId::NetworkKey => KeyId::Network,
                NwkSecurityHeaderKeyId::KeyTransportKey => KeyId::KeyTransport,
                NwkSecurityHeaderKeyId::KeyLoadKey => KeyId::KeyLoad,
            };
            Notification::ApsDecryptFailure(ApsDecryptFailPayload {
                source: *source,
                source_ieee: *source_ieee,
                frame_counter: *frame_counter,
                key_id,
            })
        }
    };
    notification.frame()
}
