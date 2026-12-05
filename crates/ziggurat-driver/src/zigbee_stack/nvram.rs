//! Hands persisted state to an [`Nvram`]: critical state through a queue, non-critical
//! keys through a dirty set.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::{Future, poll_fn};
use core::task::{Poll, Waker};

use thiserror::Error;
use ziggurat_ieee_802154::types::{Eui64, Nwk};
use ziggurat_phy::RadioPhy;
use ziggurat_zigbee::flat_map::FlatMap;
use ziggurat_zigbee::nwk::NwkDeviceType;
use ziggurat_zigbee::nwk::routing;

use crate::runtime::{Runtime, Spawn};
use crate::sync::{Mutex, Notify};

use super::{Persisted, ZigbeeCore, ZigbeeStack};

/// Non-volatile storage of persisted state.
// A new network is stored into an erased NVRAM. A `load` that lacks an entry the network
// needs (see `Persisted::hold_network`) builds no stack, so a network whose storing was
// cut off never runs.
pub trait Nvram: Send {
    /// Make the state durable before returning. The caller holds off the action that
    /// depends on it until then.
    fn commit(&mut self, persisted: Persisted) -> impl Future<Output = ()> + Send;

    /// Store non-critical state. A later write or erase of the same key may replace it,
    /// and a loss is acceptable.
    fn write(&mut self, persisted: Persisted) -> impl Future<Output = ()> + Send;

    /// Every piece of state the NVRAM holds, in any order.
    fn load(&mut self) -> impl Future<Output = Vec<Persisted>> + Send;

    /// Remove the piece of state under `key`.
    fn erase(&mut self, key: PersistedKey) -> impl Future<Output = ()> + Send;

    /// Remove the network, durably before returning: everything but the outgoing NWK
    /// frame counter. One counter serves every network the node joins, and it outlives
    /// leaving them (spec 4.3.4).
    fn erase_network(&mut self) -> impl Future<Output = ()> + Send;

    /// Remove everything the NVRAM holds, durably before returning.
    fn erase_all(&mut self) -> impl Future<Output = ()> + Send;

    /// A stack hands the NVRAM back as it shuts down. A durable NVRAM needs nothing here.
    fn released(&mut self) {}
}

/// Which piece of state: a single value, or a table row with the identity of the row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistedKey {
    DeviceType,
    Depth,
    PanId,
    ExtendedPanId,
    NwkAddress,
    IeeeAddress,
    NetworkKey,
    TcLinkKey,
    TclkSeed,
    TrustCenterAddress,
    Channel,
    UpdateId,
    TxPower,
    Concentrator,
    NetworkManager,
    ChannelMask,
    NwkFrameCounter,
    ApsFrameCounter,
    LinkKey(Eui64),
    Child(Eui64),
    Address(Eui64),
    Route(Nwk),
    SourceRoute(Nwk),
}

/// The stack shut down before the work was done or the NVRAM stored the state.
#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
#[error("the stack shut down")]
pub struct ShutDown;

/// Critical state waiting to be stored, with the handle that waits for it.
#[derive(Debug)]
struct Pending {
    persisted: Persisted,
    ticket: u32,
}

#[derive(Debug, Default)]
struct OutboxState {
    /// Oldest first.
    critical: VecDeque<Pending>,
    /// Keys whose current value is not stored yet, oldest first.
    dirty: VecDeque<PersistedKey>,
    /// The handles whose state is not stored yet, and who to wake once it is.
    waiting: FlatMap<u32, Option<Waker>>,
    next_ticket: u32,
    /// From `spawn_nvram` until `run_nvram` returns.
    running: bool,
    /// Set by `shutdown`: `run_nvram` returns once nothing is queued.
    closing: bool,
}

impl OutboxState {
    /// Nothing queued from now on is stored.
    const fn stopped(&self) -> bool {
        self.closing && !self.running
    }
}

/// Persisted state waiting for [`ZigbeeStack::run_nvram`].
#[derive(Debug, Default)]
pub(super) struct Outbox {
    state: Mutex<OutboxState>,
    wake: Notify,
    stopped: Notify,
}

enum Work {
    Commit(Pending),
    Write(PersistedKey),
    Wait,
    Stop,
}

impl Outbox {
    fn push(&self, persisted: Persisted) -> u32 {
        let mut state = self.state.lock();
        let ticket = state.next_ticket;
        state.next_ticket = ticket.wrapping_add(1);
        state.waiting.insert(ticket, None);
        state.critical.push_back(Pending { persisted, ticket });
        drop(state);

        self.wake.notify_one();
        ticket
    }

    pub(super) fn mark_dirty(&self, key: PersistedKey) {
        let mut state = self.state.lock();
        if !state.dirty.contains(&key) {
            state.dirty.push_back(key);
        }
        drop(state);

        self.wake.notify_one();
    }

    /// Critical state first, then dirty keys.
    fn take_work(&self) -> Work {
        let mut state = self.state.lock();
        if let Some(pending) = state.critical.pop_front() {
            return Work::Commit(pending);
        }
        if let Some(key) = state.dirty.pop_front() {
            return Work::Write(key);
        }
        if !state.closing {
            return Work::Wait;
        }
        state.running = false;
        Work::Stop
    }

    /// Let `run_nvram` store everything queued, then wait for it to return.
    pub(super) async fn close(&self) {
        let running = {
            let mut state = self.state.lock();
            state.closing = true;
            state.running
        };

        if running {
            self.wake.notify_one();
            self.stopped.notified().await;
        }
    }

    fn stored(&self, ticket: u32) {
        let waker = self.state.lock().waiting.remove(&ticket).flatten();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// Waits for persisted state to reach the NVRAM. Dropping it does not withdraw the state.
pub struct PersistHandle {
    outbox: Arc<Outbox>,
    ticket: u32,
}

impl PersistHandle {
    /// Completes once the NVRAM has the state, or once the stack shut down without it.
    pub async fn stored(&self) -> Result<(), ShutDown> {
        poll_fn(|cx| {
            let mut state = self.outbox.state.lock();
            let stopped = state.stopped();
            match state.waiting.get_mut(&self.ticket) {
                Some(_) if stopped => Poll::Ready(Err(ShutDown)),
                Some(waker) => {
                    *waker = Some(cx.waker().clone());
                    Poll::Pending
                }
                None => Poll::Ready(Ok(())),
            }
        })
        .await
    }
}

impl Drop for PersistHandle {
    fn drop(&mut self) {
        self.outbox.state.lock().waiting.remove(&self.ticket);
    }
}

impl<P: RadioPhy, R: Runtime> ZigbeeStack<P, R> {
    /// Queue critical state for the NVRAM.
    pub fn persist(&self, persisted: Persisted) -> PersistHandle {
        let ticket = self.outbox.push(persisted);

        PersistHandle {
            outbox: self.outbox.clone(),
            ticket,
        }
    }

    /// Queue a non-critical key for the NVRAM. Its current value is read when it is written.
    pub fn mark_dirty(&self, key: PersistedKey) {
        self.outbox.mark_dirty(key);
    }

    /// The current value of a table row, `None` if it is gone.
    fn persisted_value(&self, key: PersistedKey) -> Option<Persisted> {
        row_value(&self.core(), key)
    }

    /// Spawn the task that hands queued state to `nvram`. `shutdown` stops it last, once
    /// everything queued is stored, and the NVRAM goes to `give_back` before `shutdown`
    /// returns.
    pub fn spawn_nvram<N: Nvram + 'static>(
        &self,
        mut nvram: N,
        give_back: impl FnOnce(N) + Send + 'static,
    ) {
        self.outbox.state.lock().running = true;

        let arc_self = self
            .self_weak
            .upgrade()
            .expect("Unable to upgrade self reference");
        self.spawner.spawn(Box::pin(async move {
            arc_self.run_nvram(&mut nvram).await;
            give_back(nvram);
            arc_self.outbox.stopped.notify_one();
        }));
    }

    /// Hand queued state to `nvram`.
    async fn run_nvram(&self, nvram: &mut impl Nvram) {
        loop {
            let work = self.outbox.take_work();
            match work {
                Work::Commit(Pending { persisted, ticket }) => {
                    nvram.commit(persisted).await;
                    self.outbox.stored(ticket);
                }
                Work::Write(key) => match self.persisted_value(key) {
                    Some(persisted) => nvram.write(persisted).await,
                    None => nvram.erase(key).await,
                },
                Work::Wait => self.outbox.wake.notified().await,
                Work::Stop => return,
            }
        }
    }
}

/// The value of the table row under `key` in `core`, `None` if it is gone.
fn row_value(core: &ZigbeeCore, key: PersistedKey) -> Option<Persisted> {
    match key {
        PersistedKey::LinkKey(ieee) => {
            let aps = &core.aib.aps_security;
            let unkeyed = ZigbeeCore::unkeyed_link_key(core.trust_center.as_ref(), ieee);
            Some(Persisted::LinkKey {
                ieee,
                key: aps.stored_link_key(ieee, unkeyed)?,
                rx_counter: aps.incoming_frame_counter(ieee).unwrap_or(0),
            })
        }
        PersistedKey::Child(ieee) => {
            // Router children need no restore: their next link status recreates them
            let entry = core.nib.neighbors.entries().find(|entry| {
                entry.extended_address == ieee
                    && entry.is_child()
                    && entry.device_type == NwkDeviceType::EndDevice
            })?;
            Some(Persisted::Child {
                ieee,
                nwk: entry.network_address,
                device_type: entry.device_type,
                rx_on_when_idle: entry.rx_on_when_idle,
                timeout: entry.device_timeout,
            })
        }
        PersistedKey::Address(ieee) => {
            let (_, nwk) = core
                .nib
                .address_map
                .entries(core.nib.network_address)
                .find(|(entry_ieee, _)| *entry_ieee == ieee)?;
            Some(Persisted::Address { ieee, nwk })
        }
        PersistedKey::Route(destination) => {
            let entry = core.nib.routing.entries().find(|entry| {
                entry.destination == destination && matches!(entry.status, routing::Status::Active)
            })?;
            Some(Persisted::Route {
                destination,
                next_hop: entry.next_hop_address,
                path_cost: entry.path_cost,
            })
        }
        PersistedKey::SourceRoute(destination) => {
            let relays = core.nib.routing.route_record(destination)?.to_vec();
            Some(Persisted::SourceRoute {
                destination,
                relays,
            })
        }
        // Single values are committed with their value, never marked dirty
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
        | PersistedKey::ApsFrameCounter => unreachable!("{key:?} is never marked dirty"),
    }
}
