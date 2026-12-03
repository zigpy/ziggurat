//! Hands persisted state to an [`Nvram`]: critical state through a queue, non-critical
//! keys through a dirty set.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::{Future, poll_fn};
use core::task::{Poll, Waker};

use thiserror::Error;
use ziggurat_ieee_802154::types::Nwk;
use ziggurat_phy::RadioPhy;
use ziggurat_zigbee::flat_map::FlatMap;

use crate::runtime::{Runtime, Spawn};
use crate::sync::{Mutex, Notify};

use super::{Persisted, ZigbeeNotification, ZigbeeStack};

/// Non-volatile storage of persisted state.
// A new network is stored into an erased NVRAM with `Network` last, so a `load` that
// finds `Network` finds the rest of that network's state too.
pub trait Nvram: Send {
    /// Make the state durable before returning. The caller holds off the action that
    /// depends on it until then.
    fn commit(&mut self, persisted: Persisted) -> impl Future<Output = ()> + Send;

    /// The current value of a non-critical key, or `None` if it was deleted.
    fn write(
        &mut self,
        key: PersistedKey,
        persisted: Option<Persisted>,
    ) -> impl Future<Output = ()> + Send;

    /// Every piece of state the NVRAM holds, in any order.
    fn load(&mut self) -> impl Future<Output = Vec<Persisted>> + Send;

    /// Remove everything the NVRAM holds, durably before returning.
    fn erase(&mut self) -> impl Future<Output = ()> + Send;
}

/// Which piece of state: the key of a non-critical write, or of a deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistedKey {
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

    fn mark_dirty(&self, key: PersistedKey) {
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

    /// The current value of a non-critical key, `None` if it is gone.
    fn persisted_value(&self, key: PersistedKey) -> Option<Persisted> {
        match key {
            PersistedKey::SourceRoute(destination) => {
                let relays = self.core().nib.routing.route_record(destination)?.to_vec();
                Some(Persisted::SourceRoute {
                    destination,
                    relays,
                })
            }
        }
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

    /// Hand queued state to `nvram`, and tell the client about it once stored.
    async fn run_nvram(&self, nvram: &mut impl Nvram) {
        loop {
            let work = self.outbox.take_work();
            match work {
                Work::Commit(Pending { persisted, ticket }) => {
                    let notification = commit_notification(&persisted);
                    nvram.commit(persisted).await;
                    if let Some(notification) = notification {
                        self.push_notification(notification);
                    }
                    self.outbox.stored(ticket);
                }
                Work::Write(key) => {
                    let persisted = self.persisted_value(key);
                    let notification = write_notification(persisted.as_ref());
                    nvram.write(key, persisted).await;
                    if let Some(notification) = notification {
                        self.push_notification(notification);
                    }
                }
                Work::Wait => self.outbox.wake.notified().await,
                Work::Stop => return,
            }
        }
    }
}

/// What to tell the client once `persisted` is committed.
fn commit_notification(persisted: &Persisted) -> Option<ZigbeeNotification> {
    match persisted {
        Persisted::Channel { channel, update_id } => Some(ZigbeeNotification::ChannelChanged {
            channel: *channel,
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
        | Persisted::NetworkManager { .. }
        | Persisted::Child { .. }
        | Persisted::Address { .. }
        | Persisted::Route { .. }
        | Persisted::SourceRoute { .. } => None,
    }
}

/// What to tell the client once the current value of a non-critical key is written.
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
            | Persisted::Channel { .. }
            | Persisted::TxPower(_)
            | Persisted::NetworkManager { .. }
            | Persisted::NwkFrameCounter(_)
            | Persisted::ApsFrameCounter(_)
            | Persisted::LinkKey { .. }
            | Persisted::Child { .. }
            | Persisted::Address { .. }
            | Persisted::Route { .. },
        ) => None,
    }
}

/// Keeps nothing: the client persists state from the notifications and pushes it back
/// through commands.
impl Nvram for () {
    async fn commit(&mut self, _persisted: Persisted) {}

    async fn write(&mut self, _key: PersistedKey, _persisted: Option<Persisted>) {}

    async fn load(&mut self) -> Vec<Persisted> {
        Vec::new()
    }

    async fn erase(&mut self) {}
}
