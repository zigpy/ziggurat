//! The runtime-agnostic bridge between the wire payloads and a live `ZigbeeStack`.
//!
//! Reads (network info, table scans), writes (load appliers), and the mappings for
//! `configure`, `send_aps`, beacons, and notifications. Shared verbatim by the
//! embedded firmware and the host server so the two cannot drift.

use alloc::vec::Vec;
use core::time::Duration;

use ziggurat_driver::runtime::Runtime;
use ziggurat_driver::zigbee_stack::aps_security::TclkFlavor;
use ziggurat_driver::zigbee_stack::{
    ApsAck, DeliveryError, DeviceLeaveReason, EnqueueError, GpdId, GpdfTarget, HostRoute,
    NetworkBeacon, NetworkConfig, NwkDeviceType, RouteDirective, SendHandle, TclkSeed, TxPriority,
    ZigbeeNotification, ZigbeeStack,
};
use ziggurat_ieee_802154::types::{Eui64, Key, Nwk};
use ziggurat_phy::RadioPhy;
use ziggurat_zigbee::nwk::frame::NwkSecurityHeaderKeyId;
use ziggurat_zigbee::nwk::neighbors::{ChildDescriptor, Relationship};
use ziggurat_zigbee::nwk::routing;
use ziggurat_zigbee::zdp::descriptors::ManufacturerCode;
use ziggurat_zigbee::zdp::{SimpleDescriptor, MAX_DESCRIPTOR_SIZE};

use crate::send_tracker::{ConfirmKind, SendTracker};

use crate::wire::*;

/// Child entries restored from a backup re-negotiate their real timeout at the
/// first keepalive; until then they age out after a conservative day.
const RESTORED_CHILD_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// Map a `configure` payload to the driver's `NetworkConfig`. The caller restores
/// the APS frame counter from `payload.state.aps_frame_counter` after construction.
pub fn network_config(payload: &ConfigurePayload) -> NetworkConfig {
    let state = &payload.state;
    NetworkConfig {
        role: match payload.role {
            NodeRole::Router => NwkDeviceType::Router,
            NodeRole::Coordinator => NwkDeviceType::Coordinator,
        },
        channel: state.channel,
        update_id: state.nwk_update_id,
        pan_id: state.pan_id,
        extended_pan_id: state.extended_pan_id,
        network_address: state.nwk_address,
        ieee_address: state.ieee_address,
        network_key: state.network_key.clone(),
        network_key_seq_number: state.network_key_seq,
        network_key_tx_counter: state.network_key_tx_counter,
        tc_link_key: state.tc_link_key.clone(),
        tclk_seed: state.has_tclk_seed.then(|| TclkSeed {
            seed: state.tclk_seed.clone(),
            flavor: match state.tclk_flavor {
                TclkFlavorId::Ezsp => TclkFlavor::Ezsp,
                TclkFlavorId::ZStack => TclkFlavor::ZStack,
            },
        }),
        tx_power: state.tx_power,
        concentrator: payload.source_routing,
        depth: payload.depth,
    }
}

/// Raise a `configure` payload's outgoing NWK and APS frame counters to the final ones
/// of the stack it replaces, wherever the new stack would encrypt under the same nonces.
///
/// A client reconfiguring a running stack (a restart of the client, not of the server)
/// sends the counters it read some time before: frames the old stack sent since then
/// already used the values in between. Reusing them would repeat CCM* nonces, and every
/// neighbour drops those frames as replays. A nonce is the source address and the frame
/// counter, under a key: the NWK counter is carried over when the IEEE address and the
/// network key stay the same, the APS counter (shared by every link key) when the IEEE
/// address does. Call it once the replaced stack has stopped, so its counters are final.
pub fn carry_frame_counters<P: RadioPhy, R: Runtime>(
    replaced: &ZigbeeStack<P, R>,
    state: &mut NetworkState,
) {
    let live = network_info_payload(replaced, false).state;

    if live.ieee_address != state.ieee_address {
        return;
    }

    if live.network_key == state.network_key
        && live.network_key_tx_counter > state.network_key_tx_counter
    {
        tracing::info!(
            "Carrying the NWK frame counter over from the replaced stack: {} -> {}",
            state.network_key_tx_counter,
            live.network_key_tx_counter
        );
        state.network_key_tx_counter = live.network_key_tx_counter;
    }

    if live.aps_frame_counter > state.aps_frame_counter {
        tracing::info!(
            "Carrying the APS frame counter over from the replaced stack: {} -> {}",
            state.aps_frame_counter,
            live.aps_frame_counter
        );
        state.aps_frame_counter = live.aps_frame_counter;
    }
}

pub fn network_info_payload<P: RadioPhy, R: Runtime>(
    stack: &ZigbeeStack<P, R>,
    started: bool,
) -> NetworkInfoPayload {
    let stack_state = &stack.state;
    let core = stack_state.core.lock();
    let nwk_security = &core.nib.nwk_security;
    let aps_security = &core.aib.aps_security;

    let (has_tclk_seed, tclk_seed, tclk_flavor) = stack.config.tclk_seed.as_ref().map_or(
        (false, Key([0; 16]), TclkFlavorId::ZStack),
        |tclk| {
            (
                true,
                tclk.seed.clone(),
                match tclk.flavor {
                    TclkFlavor::ZStack => TclkFlavorId::ZStack,
                    TclkFlavor::Ezsp => TclkFlavorId::Ezsp,
                },
            )
        },
    );

    NetworkInfoPayload {
        state: NetworkState {
            channel: core.mac.channel,
            nwk_update_id: core.nib.update_id,
            pan_id: core.mac.pan_id,
            extended_pan_id: stack_state.extended_pan_id,
            nwk_address: stack_state.network_address,
            ieee_address: stack_state.ieee_address,
            network_key: nwk_security.network_key(),
            network_key_seq: nwk_security.key_seq_number(),
            network_key_tx_counter: nwk_security.outgoing_frame_counter(),
            tc_link_key: stack.config.tc_link_key.clone(),
            has_tclk_seed,
            tclk_seed,
            tclk_flavor,
            tx_power: stack.config.tx_power,
            aps_frame_counter: aps_security.outgoing_frame_counter(),
        },
        key_count: aps_security.device_key_count() as u16,
        started,
    }
}

#[allow(clippy::significant_drop_tightening)] // the snapshot is built under the lock
pub fn key_entries<P: RadioPhy, R: Runtime>(stack: &ZigbeeStack<P, R>) -> Vec<KeyEntry> {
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

pub fn child_entries<P: RadioPhy, R: Runtime>(stack: &ZigbeeStack<P, R>) -> Vec<ChildEntry> {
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
        })
        .collect()
}

pub fn address_entries<P: RadioPhy, R: Runtime>(stack: &ZigbeeStack<P, R>) -> Vec<AddressEntry> {
    let core = stack.state.core.lock();
    core.nib
        .address_map
        .entries()
        .map(|(ieee, nwk)| AddressEntry { ieee, nwk })
        .collect()
}

pub fn route_entries<P: RadioPhy, R: Runtime>(stack: &ZigbeeStack<P, R>) -> Vec<RouteEntry> {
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

pub fn apply_key_table<P: RadioPhy, R: Runtime>(
    stack: &ZigbeeStack<P, R>,
    payload: LoadKeyTablePayload,
) {
    let mut core = stack.state.core.lock();
    for entry in payload.entries {
        core.aib
            .aps_security
            .restore_device_key(entry.partner_ieee, entry.key);
        if entry.rx_counter != 0 {
            core.aib
                .aps_security
                .restore_incoming_frame_counter(entry.partner_ieee, entry.rx_counter);
        }
    }
}

pub fn apply_children<P: RadioPhy, R: Runtime>(
    stack: &ZigbeeStack<P, R>,
    payload: LoadChildrenPayload,
) {
    let now = stack.core_now();
    let mut core = stack.state.core.lock();
    for entry in payload.entries {
        let device_type = match entry.flags.device_type {
            ChildDeviceType::Router => NwkDeviceType::Router,
            // Unknown restores as an end device (the safe frame-pending default).
            ChildDeviceType::Unknown | ChildDeviceType::EndDevice => NwkDeviceType::EndDevice,
        };
        core.nib.neighbors.restore_child(
            ChildDescriptor {
                eui64: entry.ieee,
                network_address: entry.nwk,
                device_type,
                rx_on_when_idle: entry.flags.rx_on_when_idle,
                device_timeout: (device_type == NwkDeviceType::EndDevice)
                    .then_some(RESTORED_CHILD_TIMEOUT),
                relationship: Relationship::Child,
            },
            now,
            stack.activity_params(),
        );
        core.nib.address_map.update_mapping(entry.ieee, entry.nwk);
    }
}

pub fn apply_address_cache<P: RadioPhy, R: Runtime>(
    stack: &ZigbeeStack<P, R>,
    payload: LoadAddressCachePayload,
) {
    let mut core = stack.state.core.lock();
    for entry in payload.entries {
        core.nib.address_map.update_mapping(entry.ieee, entry.nwk);
    }
}

pub fn apply_route_table<P: RadioPhy, R: Runtime>(
    stack: &ZigbeeStack<P, R>,
    payload: LoadRouteTablePayload,
) {
    let mut core = stack.state.core.lock();
    for entry in payload.entries {
        core.nib.routing.restore_route(
            entry.destination,
            entry.next_hop,
            entry.path_cost,
            stack.core_now(),
            stack.activity_params(),
        );
    }
}

pub fn apply_source_routes<P: RadioPhy, R: Runtime>(
    stack: &ZigbeeStack<P, R>,
    payload: LoadSourceRoutesPayload,
) {
    let mut core = stack.state.core.lock();
    for entry in payload.entries {
        core.nib
            .routing
            .store_route_record(entry.destination, entry.relays);
    }
}

pub fn add_endpoint<P: RadioPhy, R: Runtime>(
    stack: &ZigbeeStack<P, R>,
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

pub fn set_manufacturer_codes<P: RadioPhy, R: Runtime>(
    stack: &ZigbeeStack<P, R>,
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
pub fn send_unicast<P: RadioPhy, R: Runtime>(
    stack: &ZigbeeStack<P, R>,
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
pub fn send_broadcast<P: RadioPhy, R: Runtime>(
    stack: &ZigbeeStack<P, R>,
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
pub fn send_gpdf<P: RadioPhy, R: Runtime>(
    stack: &ZigbeeStack<P, R>,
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
pub fn send_groupcast<P: RadioPhy, R: Runtime>(
    stack: &ZigbeeStack<P, R>,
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
pub fn cancel_request<P: RadioPhy, R: Runtime>(
    stack: &ZigbeeStack<P, R>,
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
pub fn set_tunable<P: RadioPhy, R: Runtime>(
    stack: &ZigbeeStack<P, R>,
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
