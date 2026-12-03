use crate::runtime::Runtime;
use crate::sync::AsyncMutexGuard;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::AtomicU8;
use core::time::Duration;
use ziggurat_ieee_802154::types::{Eui64, Key, Nwk};
use ziggurat_phy::RadioPhy;
use ziggurat_zigbee::nwk::NwkDeviceType;
use ziggurat_zigbee::nwk::neighbors::{ChildDescriptor, Relationship};
use ziggurat_zigbee::zcl::application::Application;

use super::{NetworkParams, PersistHandle, PersistedKey, ShutDown, Tunables, ZigbeeStack};

/// The keepalive timeout of an end device child restored without one. It re-negotiates
/// its real timeout at its next keepalive; until then it ages out after a conservative
/// day.
const RESTORED_CHILD_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// A piece of state that outlives a restart.
#[derive(Debug)]
pub enum Persisted {
    Network(NetworkParams),
    /// `nwkLogicalChannel`
    Channel(u8),
    /// `nwkUpdateId`. A change of the network settings stores it after the settings it
    /// identifies: a restart between the two finds an older update ID, and the node
    /// adopts the network's newer one.
    UpdateId(u8),
    /// The radio's transmit power in dBm. It shapes the network's links, so it moves
    /// with the network. Without it the radio keeps its own default.
    TxPower(i8),
    /// Whether the node is a concentrator: it advertises many-to-one routes, and
    /// source-routes its frames.
    Concentrator(bool),
    /// `nwkManagerAddr`
    NetworkManager(Nwk),
    /// `apsChannelMaskList`
    ChannelMask(u32),
    NwkFrameCounter(u32),
    ApsFrameCounter(u32),
    LinkKey {
        ieee: Eui64,
        key: Key,
        rx_counter: u32,
    },
    Child {
        ieee: Eui64,
        nwk: Nwk,
        device_type: NwkDeviceType,
        rx_on_when_idle: bool,
        /// The keepalive timeout an end device negotiated. `None` if it is not known,
        /// e.g. for a child a client restored.
        timeout: Option<Duration>,
    },
    Address {
        ieee: Eui64,
        nwk: Nwk,
    },
    Route {
        destination: Nwk,
        next_hop: Nwk,
        path_cost: u8,
    },
    SourceRoute {
        destination: Nwk,
        relays: Vec<Nwk>,
    },
}

impl Persisted {
    /// Where this piece of state is stored.
    pub const fn key(&self) -> PersistedKey {
        match self {
            Self::Network(_) => PersistedKey::Network,
            Self::Channel(_) => PersistedKey::Channel,
            Self::UpdateId(_) => PersistedKey::UpdateId,
            Self::TxPower(_) => PersistedKey::TxPower,
            Self::Concentrator(_) => PersistedKey::Concentrator,
            Self::NetworkManager(_) => PersistedKey::NetworkManager,
            Self::ChannelMask(_) => PersistedKey::ChannelMask,
            Self::NwkFrameCounter(_) => PersistedKey::NwkFrameCounter,
            Self::ApsFrameCounter(_) => PersistedKey::ApsFrameCounter,
            Self::LinkKey { ieee, .. } => PersistedKey::LinkKey(*ieee),
            Self::Child { ieee, .. } => PersistedKey::Child(*ieee),
            Self::Address { ieee, .. } => PersistedKey::Address(*ieee),
            Self::Route { destination, .. } => PersistedKey::Route(*destination),
            Self::SourceRoute { destination, .. } => PersistedKey::SourceRoute(*destination),
        }
    }

    /// Whether `entries` hold a network a stack can run: its identity and its channel.
    pub fn hold_network(entries: &[Self]) -> bool {
        entries
            .iter()
            .any(|entry| matches!(entry, Self::Network(_)))
            && entries
                .iter()
                .any(|entry| matches!(entry, Self::Channel(_)))
    }
}

impl<P: RadioPhy, R: Runtime> ZigbeeStack<P, R> {
    /// Build the stack from its `Network` entry and restore every other entry, or
    /// `None` if the entries hold no network (see [`Persisted::hold_network`]). More
    /// than one `Network` entry panics.
    pub fn restored(
        radio: Arc<P>,
        persisted: Vec<Persisted>,
        application: Application,
        tunables: Tunables,
        spawner: R::Spawner,
        mac_sequence_number: Arc<AtomicU8>,
    ) -> Option<Arc<Self>> {
        if !Persisted::hold_network(&persisted) {
            return None;
        }

        let mut network = None;
        let mut rest = Vec::with_capacity(persisted.len());

        for entry in persisted {
            match entry {
                Persisted::Network(params) => {
                    assert!(
                        network.replace(params).is_none(),
                        "More than one persisted network"
                    );
                }
                Persisted::Channel(_)
                | Persisted::UpdateId(_)
                | Persisted::TxPower(_)
                | Persisted::Concentrator(_)
                | Persisted::NetworkManager(_)
                | Persisted::ChannelMask(_)
                | Persisted::NwkFrameCounter(_)
                | Persisted::ApsFrameCounter(_)
                | Persisted::LinkKey { .. }
                | Persisted::Child { .. }
                | Persisted::Address { .. }
                | Persisted::Route { .. }
                | Persisted::SourceRoute { .. } => rest.push(entry),
            }
        }

        let stack = Self::new(
            radio,
            network.expect("checked above"),
            application,
            tunables,
            spawner,
            mac_sequence_number,
        );
        for entry in rest {
            stack.restore(entry);
        }

        Some(stack)
    }

    /// Apply one piece of persisted state, before the network starts.
    fn restore(&self, persisted: Persisted) {
        let now = self.core_now();
        let activity = self.activity_params();
        let mut core = self.core();

        match persisted {
            // The stack was built from the identity, which does not change at run time
            Persisted::Network(_) => {}
            Persisted::Channel(channel) => core.nib.channel = channel,
            Persisted::UpdateId(update_id) => core.nib.update_id = update_id,
            Persisted::TxPower(dbm) => core.tx_power = Some(dbm),
            Persisted::Concentrator(enabled) => core.nib.is_concentrator = enabled,
            Persisted::NetworkManager(manager) => core.nib.manager_address = manager,
            Persisted::ChannelMask(channel_mask) => core.aib.channel_mask = channel_mask,
            Persisted::NwkFrameCounter(counter) => {
                core.nib
                    .nwk_security
                    .restore_outgoing_frame_counter(counter);
            }
            Persisted::ApsFrameCounter(counter) => {
                core.aib
                    .aps_security
                    .restore_outgoing_frame_counter(counter);
            }
            Persisted::LinkKey {
                ieee,
                key,
                rx_counter,
            } => {
                core.aib.aps_security.restore_device_key(ieee, key);
                if rx_counter != 0 {
                    core.aib
                        .aps_security
                        .restore_incoming_frame_counter(ieee, rx_counter);
                }
            }
            Persisted::Child {
                ieee,
                nwk,
                device_type,
                rx_on_when_idle,
                timeout,
            } => {
                core.nib.neighbors.restore_child(
                    ChildDescriptor {
                        eui64: ieee,
                        network_address: nwk,
                        device_type,
                        rx_on_when_idle,
                        device_timeout: (device_type == NwkDeviceType::EndDevice)
                            .then(|| timeout.unwrap_or(RESTORED_CHILD_TIMEOUT)),
                        relationship: Relationship::Child,
                    },
                    now,
                    activity,
                );
                core.nib.address_map.update_mapping(ieee, nwk);
            }
            Persisted::Address { ieee, nwk } => {
                core.nib.address_map.update_mapping(ieee, nwk);
            }
            Persisted::Route {
                destination,
                next_hop,
                path_cost,
            } => {
                core.nib
                    .routing
                    .restore_route(destination, next_hop, path_cost, now, activity);
            }
            Persisted::SourceRoute {
                destination,
                relays,
            } => {
                core.nib.routing.store_route_record(destination, relays);
            }
        }
    }

    /// Store `change`, in order, so that the caller can then apply it. Changes go one
    /// at a time: the caller holds the returned guard until it has applied the change.
    pub(super) async fn store_network_change(
        &self,
        change: impl IntoIterator<Item = Persisted> + Send,
    ) -> Result<AsyncMutexGuard<'_, ()>, ShutDown> {
        let guard = self.network_change.lock().await;

        let handles: Vec<PersistHandle> = change
            .into_iter()
            .map(|entry| self.persist(entry))
            .collect();
        for handle in handles {
            handle.stored().await?;
        }

        Ok(guard)
    }
}
