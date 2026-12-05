//! The NVRAM of a node without durable storage. A client keeps the network's state for
//! it: the client writes the state in before the stack starts, and is told about every
//! change once it runs.

use alloc::vec::Vec;

use crate::zigbee_stack::{Nvram, Persisted, PersistedKey, ZigbeeNotification};
use crate::ziggurat::Notifier;

pub struct VirtualNvram {
    notifier: Notifier,
    /// What a client wrote since the last erase, until `load` hands it to a stack.
    /// `None` while a stack holds it: every change then goes to the clients.
    staged: Option<Vec<Persisted>>,
}

impl VirtualNvram {
    pub const fn new(notifier: Notifier) -> Self {
        Self {
            notifier,
            staged: Some(Vec::new()),
        }
    }
}

impl Nvram for VirtualNvram {
    async fn commit(&mut self, persisted: Persisted) {
        match &mut self.staged {
            Some(staged) => {
                staged.retain(|staged| staged.key() != persisted.key());
                staged.push(persisted);
            }
            None => {
                if let Some(notification) = commit_notification(&persisted) {
                    self.notifier.notify(notification);
                }
            }
        }
    }

    async fn write(&mut self, persisted: Persisted) {
        match &mut self.staged {
            Some(staged) => {
                staged.retain(|staged| staged.key() != persisted.key());
                staged.push(persisted);
            }
            None => {
                if let Some(notification) = write_notification(&persisted) {
                    self.notifier.notify(notification);
                }
            }
        }
    }

    async fn load(&mut self) -> Vec<Persisted> {
        let staged = self.staged.take().unwrap_or_default();
        if Persisted::hold_network(&staged) {
            return staged;
        }

        // No stack is built without a network: keep what a client wrote so far
        self.staged = Some(staged);
        Vec::new()
    }

    async fn erase(&mut self, key: PersistedKey) {
        match &mut self.staged {
            Some(staged) => staged.retain(|persisted| persisted.key() != key),
            None => {
                if let Some(notification) = erase_notification(key) {
                    self.notifier.notify(notification);
                }
            }
        }
    }

    async fn erase_network(&mut self) {
        // Once a stack loaded it, the clients hold the frame counter
        let mut staged = self.staged.take().unwrap_or_default();
        staged.retain(|persisted| persisted.key() == PersistedKey::NwkFrameCounter);
        self.staged = Some(staged);
    }

    async fn erase_all(&mut self) {
        self.staged = Some(Vec::new());
    }

    // The clients hold the stopped network and write it in again before the next start
    fn released(&mut self) {
        self.staged = Some(Vec::new());
    }
}

/// What to tell the clients once `persisted` is committed.
fn commit_notification(persisted: &Persisted) -> Option<ZigbeeNotification> {
    match persisted {
        Persisted::Channel(channel) => {
            Some(ZigbeeNotification::ChannelChanged { channel: *channel })
        }
        Persisted::UpdateId(update_id) => Some(ZigbeeNotification::UpdateIdChanged {
            update_id: *update_id,
        }),
        Persisted::NwkFrameCounter(frame_counter) => Some(ZigbeeNotification::FrameCounterUpdate {
            frame_counter: *frame_counter,
        }),
        Persisted::ApsFrameCounter(frame_counter) => {
            Some(ZigbeeNotification::ApsFrameCounterUpdate {
                frame_counter: *frame_counter,
            })
        }
        Persisted::LinkKey { ieee, key, .. } => Some(ZigbeeNotification::LinkKeyUpdate {
            ieee: *ieee,
            key: key.clone(),
        }),
        Persisted::NetworkManager(manager) => {
            Some(ZigbeeNotification::NetworkManagerChanged { manager: *manager })
        }
        Persisted::ChannelMask(channel_mask) => Some(ZigbeeNotification::ChannelMaskChanged {
            channel_mask: *channel_mask,
        }),
        // A rejoin changes these
        Persisted::NwkAddress(nwk_address) => Some(ZigbeeNotification::NwkAddressChanged {
            nwk_address: *nwk_address,
        }),
        Persisted::PanId(pan_id) => Some(ZigbeeNotification::PanIdChanged { pan_id: *pan_id }),
        Persisted::NetworkKey { key, seq } => Some(ZigbeeNotification::NetworkKeyChanged {
            key: key.clone(),
            seq: *seq,
        }),
        Persisted::Depth(depth) => Some(ZigbeeNotification::DepthChanged { depth: *depth }),
        // The client cannot restore these: they do not change at run time. The client
        // sets the transmit power and the concentrator itself.
        Persisted::DeviceType(_)
        | Persisted::ExtendedPanId(_)
        | Persisted::IeeeAddress(_)
        | Persisted::TcLinkKey(_)
        | Persisted::TclkSeed(_)
        | Persisted::TrustCenterAddress(_)
        | Persisted::TxPower(_)
        | Persisted::Concentrator(_)
        | Persisted::Child { .. }
        | Persisted::Address { .. }
        | Persisted::Route { .. }
        | Persisted::SourceRoute { .. } => None,
    }
}

/// What to tell the clients once the current value of a non-critical key is written.
fn write_notification(persisted: &Persisted) -> Option<ZigbeeNotification> {
    match persisted {
        Persisted::SourceRoute {
            destination,
            relays,
        } => Some(ZigbeeNotification::RouteRecord {
            destination: *destination,
            relays: relays.clone(),
        }),
        Persisted::Child {
            ieee,
            nwk,
            device_type,
            rx_on_when_idle,
            timeout,
        } => Some(ZigbeeNotification::ChildChanged {
            ieee: *ieee,
            nwk: *nwk,
            device_type: *device_type,
            rx_on_when_idle: *rx_on_when_idle,
            timeout: *timeout,
        }),
        Persisted::DeviceType(_)
        | Persisted::Depth(_)
        | Persisted::PanId(_)
        | Persisted::ExtendedPanId(_)
        | Persisted::NwkAddress(_)
        | Persisted::IeeeAddress(_)
        | Persisted::NetworkKey { .. }
        | Persisted::TcLinkKey(_)
        | Persisted::TclkSeed(_)
        | Persisted::TrustCenterAddress(_)
        | Persisted::Channel(_)
        | Persisted::UpdateId(_)
        | Persisted::TxPower(_)
        | Persisted::Concentrator(_)
        | Persisted::NetworkManager(_)
        | Persisted::ChannelMask(_)
        | Persisted::NwkFrameCounter(_)
        | Persisted::ApsFrameCounter(_)
        | Persisted::LinkKey { .. }
        | Persisted::Address { .. }
        | Persisted::Route { .. } => None,
    }
}

/// What to tell the clients once a non-critical key is erased.
fn erase_notification(key: PersistedKey) -> Option<ZigbeeNotification> {
    match key {
        PersistedKey::LinkKey(ieee) => Some(ZigbeeNotification::LinkKeyRemoved { ieee }),
        PersistedKey::SourceRoute(destination) => {
            Some(ZigbeeNotification::RouteRecordRemoved { destination })
        }
        PersistedKey::Child(ieee) => Some(ZigbeeNotification::ChildRemoved { ieee }),
        PersistedKey::Address(_) | PersistedKey::Route(_) => {
            unreachable!("{key:?} is rebuilt after a restart, never stored")
        }
        PersistedKey::DeviceType
        | PersistedKey::Depth
        | PersistedKey::PanId
        | PersistedKey::ExtendedPanId
        | PersistedKey::NwkAddress
        | PersistedKey::IeeeAddress
        | PersistedKey::NetworkKey
        | PersistedKey::TcLinkKey
        | PersistedKey::TclkSeed
        | PersistedKey::TrustCenterAddress
        | PersistedKey::Channel
        | PersistedKey::UpdateId
        | PersistedKey::TxPower
        | PersistedKey::Concentrator
        | PersistedKey::NetworkManager
        | PersistedKey::ChannelMask
        | PersistedKey::NwkFrameCounter
        | PersistedKey::ApsFrameCounter => unreachable!("{key:?} is never erased on its own"),
    }
}
