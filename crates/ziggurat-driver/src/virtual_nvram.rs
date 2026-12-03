//! The NVRAM of a node without durable storage. A client keeps the network's state for
//! it: the client writes the state in before the stack starts, and is told about every
//! change once it runs.

use alloc::vec::Vec;

use crate::zigbee_stack::{Nvram, Persisted, PersistedKey, ZigbeeNotification};
use crate::ziggurat::Notifier;

pub struct VirtualNvram {
    notifier: Notifier,
    /// What a client wrote since the last `erase_all`, until `load` hands it to a stack.
    /// `None` once a stack loaded it: from then on, every change goes to the clients.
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
            Some(staged) => staged.push(persisted),
            None => {
                if let Some(notification) = commit_notification(&persisted) {
                    self.notifier.notify(notification);
                }
            }
        }
    }

    async fn write(&mut self, _key: PersistedKey, persisted: Option<Persisted>) {
        match &mut self.staged {
            Some(staged) => staged.extend(persisted),
            None => {
                if let Some(notification) = write_notification(persisted.as_ref()) {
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
        // Once a stack runs, the clients learn of removals from the stack itself
        let Some(staged) = &mut self.staged else {
            return;
        };
        match key {
            PersistedKey::SourceRoute(destination) => staged.retain(|persisted| {
                !matches!(persisted, Persisted::SourceRoute { destination: stored, .. } if *stored == destination)
            }),
        }
    }

    async fn erase_all(&mut self) {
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
        // The client cannot restore these: the identity does not change at run time,
        // and a coordinator is its own network manager after a restart. The client sets
        // the transmit power itself.
        Persisted::Network(_)
        | Persisted::TxPower(_)
        | Persisted::NetworkManager(_)
        | Persisted::ChannelMask(_)
        | Persisted::Child { .. }
        | Persisted::Address { .. }
        | Persisted::Route { .. }
        | Persisted::SourceRoute { .. } => None,
    }
}

/// What to tell the clients once the current value of a non-critical key is written.
fn write_notification(persisted: Option<&Persisted>) -> Option<ZigbeeNotification> {
    match persisted {
        Some(Persisted::SourceRoute {
            destination,
            relays,
        }) => Some(ZigbeeNotification::RouteRecord {
            destination: *destination,
            relays: relays.clone(),
        }),
        // A removed source route is not sent to the client
        None
        | Some(
            Persisted::Network(_)
            | Persisted::Channel(_)
            | Persisted::UpdateId(_)
            | Persisted::TxPower(_)
            | Persisted::NetworkManager(_)
            | Persisted::ChannelMask(_)
            | Persisted::NwkFrameCounter(_)
            | Persisted::ApsFrameCounter(_)
            | Persisted::LinkKey { .. }
            | Persisted::Child { .. }
            | Persisted::Address { .. }
            | Persisted::Route { .. },
        ) => None,
    }
}
