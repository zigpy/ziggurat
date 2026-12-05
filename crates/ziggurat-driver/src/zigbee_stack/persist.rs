use crate::runtime::Runtime;
use crate::sync::{AsyncMutexGuard, Mutex};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::AtomicU8;
use core::time::Duration;
use ziggurat_ieee_802154::types::{Eui64, Key, Nwk, PanId};
use ziggurat_phy::RadioPhy;
use ziggurat_zigbee::nwk::NwkDeviceType;
use ziggurat_zigbee::nwk::neighbors::{ChildDescriptor, Relationship};
use ziggurat_zigbee::zcl::application::Application;

use super::{
    NetworkParams, PersistHandle, PersistedKey, ShutDown, TclkSeed, Tunables, ZigbeeStack,
};

/// The keepalive timeout of an end device child restored without one. It re-negotiates
/// its real timeout at its next keepalive; until then it ages out after a conservative
/// day.
const RESTORED_CHILD_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// The entries a stack needs to run. The TCLK seed is optional, and so is the NWK frame
/// counter: it outlives networks, and a node that never sent has none.
const NETWORK_KEYS: [PersistedKey; 14] = [
    PersistedKey::DeviceType,
    PersistedKey::Depth,
    PersistedKey::PanId,
    PersistedKey::ExtendedPanId,
    PersistedKey::NwkAddress,
    PersistedKey::IeeeAddress,
    PersistedKey::NetworkKey,
    PersistedKey::TcLinkKey,
    PersistedKey::TrustCenterAddress,
    PersistedKey::Channel,
    PersistedKey::UpdateId,
    PersistedKey::TxPower,
    PersistedKey::Concentrator,
    PersistedKey::ApsFrameCounter,
];

/// A piece of state that outlives a restart.
#[derive(Debug)]
pub enum Persisted {
    /// The logical device type
    DeviceType(NwkDeviceType),
    /// A router's tree depth, see [`NetworkParams::depth`]
    Depth(u8),
    PanId(PanId),
    ExtendedPanId(Eui64),
    NwkAddress(Nwk),
    IeeeAddress(Eui64),
    NetworkKey {
        key: Key,
        seq: u8,
    },
    /// The trust center link key
    TcLinkKey(Key),
    /// The TCLK seed of the stack the network was taken over from. Without it, unique
    /// link keys are generated randomly.
    TclkSeed(TclkSeed),
    /// `apsTrustCenterAddress`: our own EUI64 when we are the trust center
    TrustCenterAddress(Eui64),
    /// `nwkLogicalChannel`
    Channel(u8),
    /// `nwkUpdateId`. A change of the network settings stores it after the settings it
    /// identifies: a restart between the two finds an older update ID, and the node
    /// adopts the network's newer one.
    UpdateId(u8),
    /// The radio's transmit power in dBm. It shapes the network's links, so it is
    /// backed up and restored with the network.
    TxPower(i8),
    /// Whether the node is a concentrator: it advertises many-to-one routes, and
    /// source-routes its frames.
    Concentrator(bool),
    /// `nwkManagerAddr`
    NetworkManager(Nwk),
    /// `apsChannelMaskList`
    ChannelMask(u32),
    /// The outgoing NWK frame counter. There is one for every network the node joins,
    /// so it is kept when the node leaves a network.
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
            Self::DeviceType(_) => PersistedKey::DeviceType,
            Self::Depth(_) => PersistedKey::Depth,
            Self::PanId(_) => PersistedKey::PanId,
            Self::ExtendedPanId(_) => PersistedKey::ExtendedPanId,
            Self::NwkAddress(_) => PersistedKey::NwkAddress,
            Self::IeeeAddress(_) => PersistedKey::IeeeAddress,
            Self::NetworkKey { .. } => PersistedKey::NetworkKey,
            Self::TcLinkKey(_) => PersistedKey::TcLinkKey,
            Self::TclkSeed(_) => PersistedKey::TclkSeed,
            Self::TrustCenterAddress(_) => PersistedKey::TrustCenterAddress,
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

    /// Whether `entries` hold a network a stack can run: every entry it needs.
    pub fn hold_network(entries: &[Self]) -> bool {
        NETWORK_KEYS
            .iter()
            .all(|key| entries.iter().any(|entry| entry.key() == *key))
    }
}

impl<P: RadioPhy, R: Runtime> ZigbeeStack<P, R> {
    /// Build the stack from the network's identity and restore every other entry, or
    /// `None` if the entries hold no network (see [`Persisted::hold_network`]). Of two
    /// entries with the same key, the later one counts.
    pub fn restored(
        radio: Arc<P>,
        persisted: Vec<Persisted>,
        application: Application,
        tunables: Tunables,
        spawner: R::Spawner,
        mac_sequence_number: Arc<AtomicU8>,
        tx_power: Arc<Mutex<i8>>,
    ) -> Option<Arc<Self>> {
        if !Persisted::hold_network(&persisted) {
            return None;
        }

        let mut device_type = None;
        let mut depth = None;
        let mut pan_id = None;
        let mut extended_pan_id = None;
        let mut network_address = None;
        let mut ieee_address = None;
        let mut network_key = None;
        let mut tc_link_key = None;
        let mut tclk_seed = None;
        let mut trust_center_address = None;
        let mut rest = Vec::with_capacity(persisted.len());

        for entry in persisted {
            match entry {
                Persisted::DeviceType(value) => device_type = Some(value),
                Persisted::Depth(value) => depth = Some(value),
                Persisted::PanId(value) => pan_id = Some(value),
                Persisted::ExtendedPanId(value) => extended_pan_id = Some(value),
                Persisted::NwkAddress(value) => network_address = Some(value),
                Persisted::IeeeAddress(value) => ieee_address = Some(value),
                Persisted::NetworkKey { key, seq } => network_key = Some((key, seq)),
                Persisted::TcLinkKey(value) => tc_link_key = Some(value),
                Persisted::TclkSeed(value) => tclk_seed = Some(value),
                Persisted::TrustCenterAddress(value) => trust_center_address = Some(value),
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

        let (network_key, network_key_seq_number) = network_key?;
        let network = NetworkParams {
            device_type: device_type?,
            pan_id: pan_id?,
            extended_pan_id: extended_pan_id?,
            network_address: network_address?,
            ieee_address: ieee_address?,
            network_key,
            network_key_seq_number,
            tc_link_key: tc_link_key?,
            trust_center_address: trust_center_address?,
            tclk_seed,
            depth: depth?,
        };

        let stack = Self::new(
            radio,
            network,
            application,
            tunables,
            spawner,
            mac_sequence_number,
            tx_power,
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
            Persisted::DeviceType(_)
            | Persisted::Depth(_)
            | Persisted::PanId(_)
            | Persisted::ExtendedPanId(_)
            | Persisted::NwkAddress(_)
            | Persisted::IeeeAddress(_)
            | Persisted::NetworkKey { .. }
            | Persisted::TcLinkKey(_)
            | Persisted::TclkSeed(_)
            | Persisted::TrustCenterAddress(_) => {}
            Persisted::Channel(channel) => core.nib.channel = channel,
            Persisted::UpdateId(update_id) => core.nib.update_id = update_id,
            // `Ziggurat` holds it, and took it from the same entries
            Persisted::TxPower(_) => {}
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
                let network_address = core.nib.network_address;
                core.nib
                    .address_map
                    .update_mapping(network_address, ieee, nwk);
            }
            Persisted::Address { ieee, nwk } => {
                let network_address = core.nib.network_address;
                core.nib
                    .address_map
                    .update_mapping(network_address, ieee, nwk);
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
                core.nib.routing.restore_route_record(destination, relays);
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
