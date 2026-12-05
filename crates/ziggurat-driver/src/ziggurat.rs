//! [`Ziggurat`]: one per radio, it outlives clients and stacks. It turns a network's
//! state into a running stack and back, and runs the radio operations that need no
//! network.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::AtomicU8;
use core::time::Duration;

use thiserror::Error;
use ziggurat_ieee_802154::types::{Eui64, Nwk, PanId};
use ziggurat_nwk_join::{SteeringConfig, SteeringError};
use ziggurat_phy::{RadioConfig, RadioError, RadioPhy};
use ziggurat_zigbee::constants::MIN_COMMISSIONING_TIME;
use ziggurat_zigbee::zcl::application::Application;

use crate::runtime::{Runtime, Spawn};
use crate::sync::{AsyncMutex, Mutex, Notify};
use crate::zigbee_stack::{
    KeyExchangeError, Nvram, Persisted, ShutDown, StackError, Tunables, ZigbeeNotification,
    ZigbeeStack,
};

/// How many network events a subscriber can fall behind before it loses the oldest.
const SUBSCRIPTION_DEPTH: usize = 64;

/// The transmit power in dBm of a radio no network set one for.
const DEFAULT_TX_POWER: i8 = 8;

#[derive(Error, Debug)]
pub enum StartError {
    /// The NVRAM lacks an entry the network needs.
    #[error("the NVRAM holds no network")]
    NoNetwork,
    #[error("a network already runs")]
    AlreadyStarted,
    #[error(transparent)]
    Stack(#[from] StackError),
}

#[derive(Error, Debug)]
pub enum SteerError {
    #[error(transparent)]
    Busy(#[from] Busy),
    #[error(transparent)]
    Radio(#[from] RadioError),
    #[error("steering gave up: {0:?}")]
    Steering(SteeringError),
    /// The network was joined and stored, but did not start.
    #[error(transparent)]
    Start(#[from] StartError),
    /// The network started, but the trust center link key exchange failed, so the
    /// network was left again.
    #[error(transparent)]
    KeyExchange(#[from] KeyExchangeError),
}

/// The NVRAM is the running stack's: only an empty `Ziggurat` changes it.
#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
#[error("a network runs")]
pub struct Busy;

#[derive(Error, Debug)]
pub enum CaptureError {
    #[error("a network runs")]
    NetworkRunning,
    #[error(transparent)]
    Radio(#[from] RadioError),
}

pub struct Ziggurat<P: RadioPhy, R: Runtime, N: Nvram> {
    /// Ourselves, for the tasks that act on a stack's behalf
    this: Weak<Self>,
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
    /// The running stack, if any.
    stack: Mutex<Option<Arc<ZigbeeStack<P, R>>>>,
    // The 802.15.4 MAC sequence number (macDSN) belongs to the MAC, so there is one
    // per radio: every stack, scan and join sending on this radio takes from it, and
    // a replaced stack continues it instead of restarting at 0. It starts random, as
    // the MAC standard asks.
    mac_sequence_number: Arc<AtomicU8>,
    // The transmit power is a network setting, but the radio uses it with or without a
    // stack: scans and joins send too. So it is held here, and a stack programs it again
    // after a radio reset.
    tx_power: Arc<Mutex<i8>>,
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
    ) -> Arc<Self> {
        let bus = Arc::new(Bus::default());
        let nvram = nvram(Notifier(bus.clone()));
        let mut mac_sequence_number = [0];
        R::fill_random(&mut mac_sequence_number);

        Arc::new_cyclic(|this| Self {
            this: this.clone(),
            radio,
            nvram: Arc::new(Mutex::new(Some(nvram))),
            spawner,
            application,
            lifecycle: AsyncMutex::new(()),
            stack: Mutex::new(None),
            mac_sequence_number: Arc::new(AtomicU8::new(mac_sequence_number[0])),
            tx_power: Arc::new(Mutex::new(DEFAULT_TX_POWER)),
            bus,
        })
    }

    /// The network events of every stack from now on.
    pub fn notifications(&self) -> Subscription {
        self.bus.subscribe()
    }

    /// The running stack, if any.
    pub fn stack(&self) -> Option<Arc<ZigbeeStack<P, R>>> {
        self.stack.lock().clone()
    }

    /// Store one piece of the network's state in the NVRAM, for the next `start`.
    pub async fn write(&self, persisted: Persisted) -> Result<(), Busy> {
        let _lifecycle = self.lifecycle.lock().await;
        if self.stack().is_some() {
            return Err(Busy);
        }

        self.commit(persisted).await;
        Ok(())
    }

    /// Move the running network to `channel`, the coordinator's half of a channel
    /// migration, or store it for the next `start`.
    pub async fn set_channel(&self, channel: u8) -> Result<(), StackError> {
        let _lifecycle = self.lifecycle.lock().await;
        match self.stack() {
            Some(stack) => stack.set_channel(channel).await,
            None => {
                self.commit(Persisted::Channel(channel)).await;
                Ok(())
            }
        }
    }

    /// Change the running network's `nwkUpdateId`, or store it for the next `start`.
    pub async fn set_nwk_update_id(&self, update_id: u8) -> Result<(), ShutDown> {
        let _lifecycle = self.lifecycle.lock().await;
        match self.stack() {
            Some(stack) => stack.set_nwk_update_id(update_id).await,
            None => {
                self.commit(Persisted::UpdateId(update_id)).await;
                Ok(())
            }
        }
    }

    /// Set the radio's transmit power, and store it once the radio took it.
    pub async fn set_tx_power(&self, dbm: i8) -> Result<(), RadioError> {
        let _lifecycle = self.lifecycle.lock().await;
        match self.stack() {
            Some(stack) => stack.set_tx_power(dbm).await,
            None => {
                self.radio.set_tx_power(dbm).await?;
                *self.tx_power.lock() = dbm;
                self.commit(Persisted::TxPower(dbm)).await;
                Ok(())
            }
        }
    }

    /// Make the running network a concentrator or stop it being one, or store the
    /// setting for the next `start`.
    pub async fn set_concentrator(&self, enabled: bool) {
        let _lifecycle = self.lifecycle.lock().await;
        match self.stack() {
            Some(stack) => stack.set_concentrator(enabled),
            None => self.commit(Persisted::Concentrator(enabled)).await,
        }
    }

    /// Build a stack from what the NVRAM holds, hand it the NVRAM, and start its network.
    pub async fn start(&self) -> Result<Arc<ZigbeeStack<P, R>>, StartError> {
        let _lifecycle = self.lifecycle.lock().await;
        self.start_locked().await
    }

    /// [`start`](Self::start), with the lifecycle lock held by the caller.
    async fn start_locked(&self) -> Result<Arc<ZigbeeStack<P, R>>, StartError> {
        if self.stack().is_some() {
            return Err(StartError::AlreadyStarted);
        }

        let mut nvram = self.take_nvram();
        let persisted = nvram.load().await;
        let stored_tx_power = persisted.iter().rev().find_map(|entry| match entry {
            Persisted::TxPower(dbm) => Some(*dbm),
            _ => None,
        });
        if let Some(dbm) = stored_tx_power {
            *self.tx_power.lock() = dbm;
        }

        let Some(stack) = ZigbeeStack::restored(
            self.radio.clone(),
            persisted,
            (self.application)(),
            Tunables::default(),
            self.spawner.clone(),
            self.mac_sequence_number.clone(),
            self.tx_power.clone(),
        ) else {
            *self.nvram.lock() = Some(nvram);
            // With no stack to program it, the power is programmed here
            let tx_power = *self.tx_power.lock();
            self.radio
                .set_tx_power(tx_power)
                .await
                .map_err(StackError::from)?;
            return Err(StartError::NoNetwork);
        };

        // Starting the network transmits, which waits for a stored frame counter reservation
        let slot = self.nvram.clone();
        stack.spawn_nvram(nvram, move |mut nvram| {
            nvram.released();
            *slot.lock() = Some(nvram);
        });
        let bus = self.bus.clone();
        stack.spawn_notifier(move |notification| bus.publish(notification));

        let started = match stack.start_network().await {
            Ok(()) => stack
                .spawn_tracked(|arc_self| async move {
                    arc_self.run().await;
                })
                .and_then(|()| self.watch_leave_requests(&stack))
                .map_err(StackError::from),
            Err(e) => Err(e),
        };
        if let Err(e) = started {
            // Gives the NVRAM back
            stack.shutdown().await;
            return Err(e.into());
        }
        *self.stack.lock() = Some(stack.clone());

        Ok(stack)
    }

    /// When a remote device makes `stack` leave the network, stop it and erase the
    /// network. The leave stops the watching task's own stack, so it runs on its own.
    fn watch_leave_requests(&self, stack: &Arc<ZigbeeStack<P, R>>) -> Result<(), ShutDown> {
        let this = self.this.clone();
        let spawner = self.spawner.clone();

        stack.spawn_tracked(move |stack| async move {
            stack.leave_requested().await;
            spawner.spawn(Box::pin(async move {
                if let Some(this) = this.upgrade() {
                    this.leave_on_request(&stack).await;
                }
            }));
        })
    }

    /// Stop `stack` and erase its network, unless another lifecycle change replaced it
    /// first. It already told its neighbors.
    async fn leave_on_request(&self, stack: &Arc<ZigbeeStack<P, R>>) {
        let _lifecycle = self.lifecycle.lock().await;
        if !self
            .stack()
            .is_some_and(|current| Arc::ptr_eq(&current, stack))
        {
            return;
        }

        tracing::info!("Leaving the network on request");
        if let Err(e) = self.stop_and_erase(false).await {
            tracing::warn!("Failed to clear the frame-pending table: {e}");
        }
    }

    /// Stop any network completely, then clear the radio's frame-pending table. The
    /// NVRAM keeps the network: a node with durable storage starts it again at boot.
    pub async fn shutdown(&self) -> Result<(), RadioError> {
        let _lifecycle = self.lifecycle.lock().await;
        self.stop_stack().await
    }

    /// Leave any network: tell the neighbors, then stop it and erase it from the NVRAM.
    /// The NWK frame counter is kept for the next network (spec 4.3.4).
    pub async fn leave(&self) -> Result<(), RadioError> {
        let _lifecycle = self.lifecycle.lock().await;
        if let Some(stack) = self.stack()
            && let Err(e) = stack.announce_leave().await
        {
            // The network is erased all the same: the neighbors age us out
            tracing::warn!("Failed to announce the leave: {e}");
        }

        self.stop_and_erase(false).await
    }

    /// Stop any network without telling the neighbors, and erase all of the NVRAM, the
    /// NWK frame counter too, so that no later `start` finds the network. Spec 4.3.4
    /// allows this full erase only as a separate user action.
    pub async fn factory_reset(&self) -> Result<(), RadioError> {
        let _lifecycle = self.lifecycle.lock().await;
        self.stop_and_erase(true).await
    }

    /// Stop any network and erase it from the NVRAM, with the NWK frame counter when
    /// `frame_counter` is set.
    async fn stop_and_erase(&self, frame_counter: bool) -> Result<(), RadioError> {
        let stopped = self.stop_stack().await;

        let mut nvram = self.take_nvram();
        if frame_counter {
            nvram.erase_all().await;
        } else {
            nvram.erase_network().await;
        }
        *self.nvram.lock() = Some(nvram);

        // The power was erased with the network
        *self.tx_power.lock() = DEFAULT_TX_POWER;
        stopped?;
        self.radio.set_tx_power(DEFAULT_TX_POWER).await
    }

    /// Stop any network completely, then clear the radio's frame-pending table.
    async fn stop_stack(&self) -> Result<(), RadioError> {
        let stack = self.stack.lock().take();
        if let Some(stack) = stack {
            stack.shutdown().await;
        }

        self.radio.set_frame_pending_table(&[], &[]).await
    }

    /// Store `persisted` in the NVRAM. No stack runs.
    async fn commit(&self, persisted: Persisted) {
        let mut nvram = self.take_nvram();
        nvram.commit(persisted).await;
        *self.nvram.lock() = Some(nvram);
    }

    /// The NVRAM, while no stack holds it.
    fn take_nvram(&self) -> N {
        self.nvram
            .lock()
            .take()
            .expect("a stack gives the NVRAM back when it shuts down")
    }

    /// Scan for networks, join one as a router, store it in the NVRAM, and start it. No
    /// stack may run meanwhile: steering programs the radio itself.
    pub async fn steer(
        &self,
        config: SteeringConfig,
    ) -> Result<Arc<ZigbeeStack<P, R>>, SteerError> {
        let _lifecycle = self.lifecycle.lock().await;
        if self.stack().is_some() {
            return Err(Busy.into());
        }

        let ieee_address = config.ieee_address;
        let tc_link_key = config.tc_link_key.clone();
        let joined = crate::steering::steer::<P, R>(
            &self.radio,
            &self.mac_sequence_number,
            config,
            &Tunables::default(),
        )
        .await?
        .map_err(SteerError::Steering)?;

        let tx_power = *self.tx_power.lock();
        for entry in crate::steering::persisted(&joined, ieee_address, tc_link_key, tx_power) {
            self.commit(entry).await;
        }

        let stack = self.start_locked().await?;

        // BDB 9.8 step 9: a node whose key exchange failed leaves the network again
        if let Err(e) = stack
            .exchange_trust_center_link_key(joined.trust_center)
            .await
        {
            tracing::warn!("Leaving the joined network: {e}");
            if let Err(e) = stack.announce_leave().await {
                tracing::warn!("Failed to announce the leave: {e}");
            }
            self.stop_and_erase(false).await?;
            return Err(e.into());
        }

        // BDB 9.8 steps 12 and 13: open the network, for joins that follow ours
        if let Err(e) = stack.open_network(MIN_COMMISSIONING_TIME) {
            tracing::warn!("Failed to open the network: {e}");
        }

        Ok(stack)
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
    pub async fn capture(&self, channel: u8) -> Result<P::RxStream, CaptureError> {
        let frames = self.radio.subscribe_rx();
        self.set_capture_channel(channel).await?;

        Ok(frames)
    }

    /// Program the radio to capture on `channel`. Refused while a network runs, since it
    /// would overwrite the network's radio settings.
    pub async fn set_capture_channel(&self, channel: u8) -> Result<(), CaptureError> {
        let _lifecycle = self.lifecycle.lock().await;
        if self.stack().is_some() {
            return Err(CaptureError::NetworkRunning);
        }

        self.radio.reconfigure(&capture_config(channel)).await?;
        Ok(())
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
