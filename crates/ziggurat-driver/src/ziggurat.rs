//! [`Ziggurat`]: one per radio, it outlives clients and stacks. It turns a network's
//! state into a running stack and back, and runs the radio operations that need no
//! network.

use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::time::Duration;

use thiserror::Error;
use ziggurat_ieee_802154::types::{Eui64, Nwk, PanId};
use ziggurat_phy::{RadioConfig, RadioError, RadioPhy};
use ziggurat_zigbee::zcl::application::Application;

use crate::runtime::Runtime;
use crate::sync::{AsyncMutex, Mutex, Notify};
use crate::zigbee_stack::{
    Nvram, Persisted, StackError, Tunables, ZigbeeNotification, ZigbeeStack,
};

/// How many network events a subscriber can fall behind before it loses the oldest.
const SUBSCRIPTION_DEPTH: usize = 64;

/// The stack on the radio, if any.
pub enum StackState<P: RadioPhy, R: Runtime> {
    Empty,
    /// Built but not started: the window for loading state into it.
    Configured(Arc<ZigbeeStack<P, R>>),
    Running(Arc<ZigbeeStack<P, R>>),
}

impl<P: RadioPhy, R: Runtime> Clone for StackState<P, R> {
    fn clone(&self) -> Self {
        match self {
            Self::Empty => Self::Empty,
            Self::Configured(stack) => Self::Configured(stack.clone()),
            Self::Running(stack) => Self::Running(stack.clone()),
        }
    }
}

#[derive(Error, Debug)]
pub enum StartError {
    #[error("no network is configured")]
    NotConfigured,
    #[error("the network already runs")]
    AlreadyStarted,
    #[error(transparent)]
    Stack(#[from] StackError),
}

pub struct Ziggurat<P: RadioPhy, R: Runtime, N: Nvram> {
    radio: Arc<P>,
    /// Here while no stack runs. A stack holds it from its build to its shutdown, so
    /// nothing writes it behind the stack's back.
    nvram: Arc<Mutex<Option<N>>>,
    /// Each stack gets a clone.
    spawner: R::Spawner,
    /// The ZCL endpoints the stack serves, fixed at build time.
    application: fn() -> Application,
    /// Orders lifecycle changes: each runs to its end before the next begins.
    lifecycle: AsyncMutex<()>,
    state: Mutex<StackState<P, R>>,
    /// Every stack's network events, for every subscriber.
    bus: Arc<Bus>,
}

impl<P: RadioPhy, R: Runtime<Spawner: Clone>, N: Nvram + 'static> Ziggurat<P, R, N> {
    /// `nvram` builds the NVRAM. An NVRAM that tells the clients what it stores does so
    /// through the `Notifier` it is given.
    pub fn new(
        radio: Arc<P>,
        spawner: R::Spawner,
        application: fn() -> Application,
        nvram: impl FnOnce(Notifier) -> N,
    ) -> Self {
        let bus = Arc::new(Bus::default());
        let nvram = nvram(Notifier(bus.clone()));

        Self {
            radio,
            nvram: Arc::new(Mutex::new(Some(nvram))),
            spawner,
            application,
            lifecycle: AsyncMutex::new(()),
            state: Mutex::new(StackState::Empty),
            bus,
        }
    }

    /// The network events of every stack from now on.
    pub fn notifications(&self) -> Subscription {
        self.bus.subscribe()
    }

    pub fn state(&self) -> StackState<P, R> {
        self.state.lock().clone()
    }

    /// At startup, start the network stored in the NVRAM, if there is one. The NVRAM does
    /// not store the concentrator setting, so the caller chooses it.
    pub async fn boot(&self, concentrator: bool) -> Result<(), StartError> {
        let mut nvram = self.take_nvram();
        let persisted = nvram.load().await;

        let built = {
            let _lifecycle = self.lifecycle.lock().await;
            self.build(persisted, concentrator, nvram)
        };
        match built {
            Some(_) => self.start().await.map(|_| ()),
            None => Ok(()),
        }
    }

    /// Replace any network with the one `persisted` describes, configured but not
    /// started: `persisted` replaces what the NVRAM holds, and the stack is built from
    /// it. `None` if `persisted` holds no network.
    pub async fn configure(
        &self,
        persisted: Vec<Persisted>,
        concentrator: bool,
    ) -> Option<Arc<ZigbeeStack<P, R>>> {
        let _lifecycle = self.lifecycle.lock().await;
        self.shut_down_stack().await;

        let mut nvram = self.take_nvram();
        // The state of the previous network must not load with the new one
        nvram.erase().await;
        for entry in persisted {
            nvram.commit(entry).await;
        }
        let persisted = nvram.load().await;

        self.build(persisted, concentrator, nvram)
    }

    /// Build the stack that `persisted` describes, keep its state in `nvram`, and hold it
    /// as configured. `None` if `persisted` holds no network.
    fn build(
        &self,
        persisted: Vec<Persisted>,
        concentrator: bool,
        nvram: N,
    ) -> Option<Arc<ZigbeeStack<P, R>>> {
        let Some(stack) = ZigbeeStack::restored(
            self.radio.clone(),
            persisted,
            (self.application)(),
            Tunables::default(),
            self.spawner.clone(),
        ) else {
            *self.nvram.lock() = Some(nvram);
            return None;
        };
        stack.set_concentrator(concentrator);

        // Starting the network transmits, which waits for a stored frame counter reservation
        let slot = self.nvram.clone();
        stack.spawn_nvram(nvram, move |nvram| *slot.lock() = Some(nvram));

        // The stack sends state before the network starts
        let bus = self.bus.clone();
        stack.spawn_notifier(move |notification| bus.publish(notification));
        *self.state.lock() = StackState::Configured(stack.clone());

        Some(stack)
    }

    /// Start the configured network and its receive loop.
    pub async fn start(&self) -> Result<Arc<ZigbeeStack<P, R>>, StartError> {
        let _lifecycle = self.lifecycle.lock().await;
        let stack = match self.state() {
            StackState::Configured(stack) => stack,
            StackState::Empty => return Err(StartError::NotConfigured),
            StackState::Running(_) => return Err(StartError::AlreadyStarted),
        };

        stack.start_network().await?;
        stack
            .spawn_tracked(|arc_self| async move {
                arc_self.run().await;
            })
            .map_err(StackError::from)?;
        *self.state.lock() = StackState::Running(stack.clone());

        Ok(stack)
    }

    /// Stop any network completely, then clear the radio's frame-pending table.
    pub async fn shutdown(&self) -> Result<(), RadioError> {
        let _lifecycle = self.lifecycle.lock().await;
        self.shut_down_stack().await;

        self.radio.set_frame_pending_table(&[], &[]).await
    }

    /// The NVRAM, while no stack holds it.
    fn take_nvram(&self) -> N {
        self.nvram
            .lock()
            .take()
            .expect("a stack gives the NVRAM back when it shuts down")
    }

    async fn shut_down_stack(&self) {
        let previous = core::mem::replace(&mut *self.state.lock(), StackState::Empty);
        match previous {
            StackState::Configured(stack) | StackState::Running(stack) => stack.shutdown().await,
            StackState::Empty => {}
        }
    }

    /// The radio's factory-programmed EUI-64.
    pub async fn hw_eui64(&self) -> Result<Eui64, RadioError> {
        self.radio.hw_eui64().await
    }

    /// Reset the radio. A running stack reprograms it.
    pub async fn reset_radio(&self) -> Result<(), RadioError> {
        self.radio.reset().await
    }

    /// The peak RSSI on `channel` over `duration`.
    pub async fn energy_scan(&self, channel: u8, duration: Duration) -> Result<i8, RadioError> {
        self.radio.energy_detect(channel, duration).await
    }

    /// Program the radio to capture on `channel`, and open a stream of every received
    /// frame. Dropping the stream ends the capture.
    pub async fn capture(&self, channel: u8) -> Result<P::RxStream, RadioError> {
        let frames = self.radio.subscribe_rx();
        self.set_capture_channel(channel).await?;

        Ok(frames)
    }

    /// Program the radio to capture on `channel`.
    pub async fn set_capture_channel(&self, channel: u8) -> Result<(), RadioError> {
        self.radio.reconfigure(&capture_config(channel)).await
    }
}

/// Radio programming for promiscuous capture: receive every frame on `channel`, no
/// PAN/address filtering, no network required. Dummy addresses since nothing is
/// addressed to us.
const fn capture_config(channel: u8) -> RadioConfig {
    RadioConfig {
        channel,
        short_address: Nwk(0xFFFF),
        extended_address: Eui64([0; 8]),
        pan_id: PanId(0xFFFF),
        promiscuous: true,
        rx_on_when_idle: true,
        frame_pending_short: Vec::new(),
        frame_pending_extended: Vec::new(),
    }
}

/// Hands network events to every subscriber, for an NVRAM that tells the clients what
/// it stores.
#[derive(Clone)]
pub struct Notifier(Arc<Bus>);

impl Notifier {
    pub fn notify(&self, notification: ZigbeeNotification) {
        self.0.publish(notification);
    }
}

/// The subscribers to network events.
#[derive(Default)]
struct Bus {
    subscribers: Mutex<Vec<Weak<Subscriber>>>,
}

impl Bus {
    fn subscribe(&self) -> Subscription {
        let subscriber = Arc::new(Subscriber::default());
        let mut subscribers = self.subscribers.lock();
        subscribers.retain(|subscriber| subscriber.strong_count() > 0);
        subscribers.push(Arc::downgrade(&subscriber));
        drop(subscribers);

        Subscription(subscriber)
    }

    /// Hand `notification` to every subscriber. A dropped subscription is pruned here
    /// and in `subscribe`.
    fn publish(&self, notification: ZigbeeNotification) {
        let subscribers: Vec<Arc<Subscriber>> = {
            let mut subscribers = self.subscribers.lock();
            subscribers.retain(|subscriber| subscriber.strong_count() > 0);
            subscribers.iter().filter_map(Weak::upgrade).collect()
        };

        for subscriber in subscribers {
            subscriber.push(notification.clone());
        }
    }
}

#[derive(Default)]
struct Subscriber {
    queue: Mutex<SubscriberQueue>,
    ready: Notify,
}

#[derive(Default)]
struct SubscriberQueue {
    /// Oldest first.
    events: VecDeque<ZigbeeNotification>,
    /// Events dropped since the subscriber last took one.
    dropped: usize,
}

impl Subscriber {
    /// Queue an event, dropping the oldest one when the queue is full: Ziggurat never
    /// waits for a subscriber.
    fn push(&self, notification: ZigbeeNotification) {
        let mut queue = self.queue.lock();
        if queue.events.len() >= SUBSCRIPTION_DEPTH {
            queue.events.pop_front();
            queue.dropped += 1;
        }
        queue.events.push_back(notification);
        drop(queue);

        self.ready.notify_one();
    }
}

/// A stream of network events. Dropping it unsubscribes.
pub struct Subscription(Arc<Subscriber>);

impl Subscription {
    /// The next network event, waiting for one.
    pub async fn recv(&mut self) -> ZigbeeNotification {
        loop {
            let next = {
                let mut queue = self.0.queue.lock();
                queue
                    .events
                    .pop_front()
                    .map(|event| (event, core::mem::take(&mut queue.dropped)))
            };

            // Logged once per burst, when the subscriber catches up
            if let Some((event, dropped)) = next {
                if dropped > 0 {
                    tracing::warn!("A subscriber fell behind and lost {dropped} network events");
                }
                return event;
            }

            self.0.ready.notified().await;
        }
    }
}
