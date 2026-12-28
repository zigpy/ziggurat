//! [`Ziggurat`]: one per radio, it outlives clients and stacks. It turns a network's
//! state into a running stack and back, and runs the radio operations that need no
//! network.

use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::future::pending;
use core::pin::pin;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use core::time::Duration;

use futures::future::{Either, select};
use thiserror::Error;
use ziggurat_ieee_802154::types::{Eui64, Nwk, PanId};
use ziggurat_nwk_join::{SteeringConfig, SteeringError};
use ziggurat_phy::{RadioConfig, RadioError, RadioPhy};
use ziggurat_zigbee::constants::MIN_COMMISSIONING_TIME;
use ziggurat_zigbee::zcl::application::Application;

use crate::runtime::Runtime;
use crate::sync::{Mutex, Notify};
use crate::zigbee_stack::{
    KeyExchangeError, Nvram, Persisted, ShutDown, StackError, Tunables, ZigbeeNotification,
    ZigbeeStack,
};

/// How many network events a subscriber can fall behind before it loses the oldest.
const SUBSCRIPTION_DEPTH: usize = 64;

/// The transmit power in dBm of a radio no network set one for.
const DEFAULT_TX_POWER: i8 = 8;

/// The channel of a radio on no network.
const OFF_NETWORK_CHANNEL: u8 = 11;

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
    radio: Arc<P>,
    /// Here while no stack runs. A stack holds it from its build to its shutdown, so
    /// nothing writes it behind the stack's back.
    nvram: Arc<Mutex<Option<N>>>,
    /// Each stack gets a clone.
    spawner: R::Spawner,
    /// The ZCL endpoints the stack serves, fixed at build time.
    application: fn() -> Application,
    /// The commands for [`run`](Self::run), which carries out each to its end before
    /// the next begins.
    commands: Arc<CommandQueue<P, R>>,
    /// The running stack, if any. Only `run` changes it.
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
    /// The radio may have a network's addresses, and ACK frames to them. Set at first
    /// too: an RCP keeps those an earlier process gave it. Only `run` changes it.
    radio_on_network: AtomicBool,
    /// Every stack's network events, for every subscriber.
    bus: Arc<Bus>,
}

impl<P: RadioPhy, R: Runtime<Spawner: Clone>, N: Nvram + 'static> Ziggurat<P, R, N> {
    /// `nvram` builds the NVRAM. An NVRAM that tells the clients what it stores does so
    /// through the `Notifier` it is given. Nothing that changes the network is carried
    /// out until the platform spawns [`run`](Self::run).
    pub fn new(
        radio: Arc<P>,
        spawner: R::Spawner,
        application: fn() -> Application,
        nvram: impl FnOnce(Notifier) -> N,
    ) -> Self {
        let bus = Arc::new(Bus::default());
        let nvram = nvram(Notifier(bus.clone()));
        let mut mac_sequence_number = [0];
        R::fill_random(&mut mac_sequence_number);

        Self {
            radio,
            nvram: Arc::new(Mutex::new(Some(nvram))),
            spawner,
            application,
            commands: Arc::new(CommandQueue::default()),
            stack: Mutex::new(None),
            mac_sequence_number: Arc::new(AtomicU8::new(mac_sequence_number[0])),
            tx_power: Arc::new(Mutex::new(DEFAULT_TX_POWER)),
            radio_on_network: AtomicBool::new(true),
            bus,
        }
    }

    /// The network events of every stack from now on.
    pub fn notifications(&self) -> Subscription {
        self.bus.subscribe()
    }

    /// The running stack, if any.
    pub fn stack(&self) -> Option<Arc<ZigbeeStack<P, R>>> {
        self.stack.lock().clone()
    }

    /// Queue a command for `run`, and wait for its reply.
    async fn request<T>(&self, command: impl FnOnce(Reply<T>) -> Command<P, R>) -> T {
        let reply = Reply::new();
        self.commands.push(command(reply.clone()));
        reply.recv().await
    }

    /// Store one piece of the network's state in the NVRAM, for the next `start`.
    pub async fn write(&self, persisted: Persisted) -> Result<(), Busy> {
        self.request(|reply| Command::Write(persisted, reply)).await
    }

    /// Move the running network to `channel`, the coordinator's half of a channel
    /// migration, or store it for the next `start`.
    pub async fn set_channel(&self, channel: u8) -> Result<(), StackError> {
        self.request(|reply| Command::SetChannel(channel, reply))
            .await
    }

    /// Change the running network's `nwkUpdateId`, or store it for the next `start`.
    pub async fn set_nwk_update_id(&self, update_id: u8) -> Result<(), ShutDown> {
        self.request(|reply| Command::SetNwkUpdateId(update_id, reply))
            .await
    }

    /// Set the radio's transmit power, and store it once the radio took it.
    pub async fn set_tx_power(&self, dbm: i8) -> Result<(), RadioError> {
        self.request(|reply| Command::SetTxPower(dbm, reply)).await
    }

    /// Make the running network a concentrator or stop it being one, or store the
    /// setting for the next `start`.
    pub async fn set_concentrator(&self, enabled: bool) {
        self.request(|reply| Command::SetConcentrator(enabled, reply))
            .await;
    }

    /// Build a stack from what the NVRAM holds, hand it the NVRAM, and start its network.
    pub async fn start(&self) -> Result<Arc<ZigbeeStack<P, R>>, StartError> {
        self.request(Command::Start).await
    }

    /// Stop any network completely, and take the radio off it. The NVRAM keeps the
    /// network: a node with durable storage starts it again at boot.
    pub async fn shutdown(&self) -> Result<(), RadioError> {
        self.request(Command::Shutdown).await
    }

    /// Leave any network: tell the neighbors, then stop it and erase it from the NVRAM.
    /// The NWK frame counter is kept for the next network (spec 4.3.4).
    pub async fn leave(&self) -> Result<(), RadioError> {
        self.request(Command::Leave).await
    }

    /// Stop any network without telling the neighbors, and erase all of the NVRAM, the
    /// NWK frame counter too, so that no later `start` finds the network. Spec 4.3.4
    /// allows this full erase only as a separate user action.
    pub async fn factory_reset(&self) -> Result<(), RadioError> {
        self.request(Command::FactoryReset).await
    }

    /// Scan for networks, join one as a router, store it in the NVRAM, and start it. No
    /// stack may run meanwhile: steering programs the radio itself.
    pub async fn steer(
        &self,
        config: SteeringConfig,
    ) -> Result<Arc<ZigbeeStack<P, R>>, SteerError> {
        self.request(|reply| Command::Steer(config, reply)).await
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
        self.request(|reply| Command::SetCaptureChannel(channel, reply))
            .await
    }

    /// Carry out the commands in the order they came, each to its end before the next
    /// begins, and stop and erase the network when a remote device makes the running
    /// stack leave it. The platform spawns it once; it never returns.
    pub async fn run(&self) {
        loop {
            let stack = self.stack();
            let leave_requested = async {
                match &stack {
                    Some(stack) => stack.leave_requested().await,
                    None => pending().await,
                }
            };
            let command = match select(pin!(self.commands.recv()), pin!(leave_requested)).await {
                Either::Left((command, _)) => command,
                Either::Right(((), _)) => {
                    // The stack already told its neighbors
                    tracing::info!("Leaving the network on request");
                    if let Err(e) = self.stop_and_erase(false).await {
                        tracing::warn!("Failed to program the radio after the stop: {e}");
                    }
                    continue;
                }
            };

            match command {
                Command::Write(persisted, reply) => {
                    let result = if self.stack().is_some() {
                        Err(Busy)
                    } else {
                        self.commit(persisted).await;
                        Ok(())
                    };
                    reply.send(result);
                }
                Command::SetChannel(channel, reply) => {
                    let result = match self.stack() {
                        Some(stack) => stack.set_channel(channel).await,
                        None => {
                            self.commit(Persisted::Channel(channel)).await;
                            Ok(())
                        }
                    };
                    reply.send(result);
                }
                Command::SetNwkUpdateId(update_id, reply) => {
                    let result = match self.stack() {
                        Some(stack) => stack.set_nwk_update_id(update_id).await,
                        None => {
                            self.commit(Persisted::UpdateId(update_id)).await;
                            Ok(())
                        }
                    };
                    reply.send(result);
                }
                Command::SetTxPower(dbm, reply) => reply.send(self.program_tx_power(dbm).await),
                Command::SetConcentrator(enabled, reply) => {
                    match self.stack() {
                        Some(stack) => stack.set_concentrator(enabled),
                        None => self.commit(Persisted::Concentrator(enabled)).await,
                    }
                    reply.send(());
                }
                Command::Start(reply) => reply.send(self.start_stack().await),
                Command::Shutdown(reply) => reply.send(self.stop_stack().await),
                Command::Leave(reply) => {
                    if let Some(stack) = self.stack()
                        && let Err(e) = stack.announce_leave().await
                    {
                        // The network is erased all the same: the neighbors age us out
                        tracing::warn!("Failed to announce the leave: {e}");
                    }
                    reply.send(self.stop_and_erase(false).await);
                }
                Command::FactoryReset(reply) => reply.send(self.stop_and_erase(true).await),
                Command::Steer(config, reply) => reply.send(self.join_as_router(config).await),
                Command::SetCaptureChannel(channel, reply) => {
                    let result = if self.stack().is_some() {
                        Err(CaptureError::NetworkRunning)
                    } else {
                        self.program_off_network(&off_network_config(channel, true))
                            .await
                            .map_err(CaptureError::from)
                    };
                    reply.send(result);
                }
            }
        }
    }

    /// Set the transmit power of the running stack, or program the radio and store the
    /// power once the radio took it.
    async fn program_tx_power(&self, dbm: i8) -> Result<(), RadioError> {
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

    /// Store `persisted` in the NVRAM. No stack runs.
    async fn commit(&self, persisted: Persisted) {
        let mut nvram = self.take_nvram();
        nvram.commit(persisted).await;
        *self.nvram.lock() = Some(nvram);
    }

    /// Erase the network from the NVRAM, keeping the NWK frame counter. No stack runs.
    async fn erase_network(&self) {
        let mut nvram = self.take_nvram();
        nvram.erase_network().await;
        *self.nvram.lock() = Some(nvram);
    }

    /// Build a stack from what the NVRAM holds, hand it the NVRAM, and start its network.
    async fn start_stack(&self) -> Result<Arc<ZigbeeStack<P, R>>, StartError> {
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

        self.radio_on_network.store(true, Ordering::Relaxed);
        let started = match stack.start_network().await {
            Ok(()) => stack
                .spawn_tracked(|arc_self| async move {
                    arc_self.run().await;
                })
                .map_err(StackError::from),
            Err(e) => Err(e),
        };
        if let Err(e) = started {
            // Gives the NVRAM back
            stack.shutdown().await;
            self.abandon_network().await;
            return Err(e.into());
        }
        *self.stack.lock() = Some(stack.clone());

        Ok(stack)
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

    /// Stop any network completely, and take the radio off it.
    async fn stop_stack(&self) -> Result<(), RadioError> {
        let stack = self.stack.lock().take();
        if let Some(stack) = stack {
            stack.shutdown().await;
        }

        self.take_radio_off_network().await
    }

    /// Give the radio the addresses of no device. It ACKs frames to its addresses by
    /// itself: with a network's still set, the neighbors and children there would take us
    /// for alive.
    async fn take_radio_off_network(&self) -> Result<(), RadioError> {
        if !self.radio_on_network.load(Ordering::Relaxed) {
            // The radio may be capturing, so its other settings stay
            return self.radio.set_frame_pending_table(&[], &[]).await;
        }

        self.program_off_network(&off_network_config(OFF_NETWORK_CHANNEL, false))
            .await
    }

    /// Program the radio with a `config` that has no network's addresses.
    async fn program_off_network(&self, config: &RadioConfig) -> Result<(), RadioError> {
        self.radio.reconfigure(config).await?;
        self.radio_on_network.store(false, Ordering::Relaxed);
        Ok(())
    }

    /// Take the radio off a network that did not start or was not joined. If that fails,
    /// the next stop tries again.
    async fn abandon_network(&self) {
        if let Err(e) = self.take_radio_off_network().await {
            tracing::warn!("Failed to take the radio off the network: {e}");
        }
    }

    /// The NVRAM, while no stack holds it.
    fn take_nvram(&self) -> N {
        self.nvram
            .lock()
            .take()
            .expect("a stack gives the NVRAM back when it shuts down")
    }

    /// Scan for networks, join one as a router, store it in the NVRAM, and start it.
    async fn join_as_router(
        &self,
        config: SteeringConfig,
    ) -> Result<Arc<ZigbeeStack<P, R>>, SteerError> {
        if self.stack().is_some() {
            return Err(Busy.into());
        }

        // Nothing of an earlier network may carry over into the one we join
        self.erase_network().await;

        let ieee_address = config.ieee_address;
        let tc_link_key = config.tc_link_key.clone();
        self.radio_on_network.store(true, Ordering::Relaxed);
        let steered = crate::steering::steer::<P, R>(
            &self.radio,
            &self.mac_sequence_number,
            config,
            &Tunables::default(),
        )
        .await;
        if !matches!(steered, Ok(Ok(_))) {
            // An attempt that got an address had programmed it
            self.abandon_network().await;
        }
        let joined = steered?.map_err(SteerError::Steering)?;

        let tx_power = *self.tx_power.lock();
        for entry in crate::steering::persisted(&joined, ieee_address, tc_link_key, tx_power) {
            self.commit(entry).await;
        }

        let stack = match self.start_stack().await {
            Ok(stack) => stack,
            Err(e) => {
                // Without its parent and key exchange, the network must not start later
                self.erase_network().await;
                self.abandon_network().await;
                return Err(e.into());
            }
        };
        stack.add_parent(joined.parent_ieee, joined.parent, joined.parent_lqi);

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
}

/// Radio programming without a network, on `channel`: the addresses are those of no
/// device, so the radio ACKs nothing. A capture is `promiscuous`, to receive every frame.
const fn off_network_config(channel: u8, promiscuous: bool) -> RadioConfig {
    RadioConfig {
        channel,
        short_address: Nwk(0xFFFF),
        extended_address: Eui64([0; 8]),
        pan_id: PanId(0xFFFF),
        promiscuous,
        rx_on_when_idle: true,
        frame_pending_short: Vec::new(),
        frame_pending_extended: Vec::new(),
    }
}

/// A request to [`Ziggurat::run`], with the slot its result goes into.
enum Command<P: RadioPhy, R: Runtime> {
    Write(Persisted, Reply<Result<(), Busy>>),
    SetChannel(u8, Reply<Result<(), StackError>>),
    SetNwkUpdateId(u8, Reply<Result<(), ShutDown>>),
    SetTxPower(i8, Reply<Result<(), RadioError>>),
    SetConcentrator(bool, Reply<()>),
    Start(Reply<Result<Arc<ZigbeeStack<P, R>>, StartError>>),
    Shutdown(Reply<Result<(), RadioError>>),
    Leave(Reply<Result<(), RadioError>>),
    FactoryReset(Reply<Result<(), RadioError>>),
    Steer(
        SteeringConfig,
        Reply<Result<Arc<ZigbeeStack<P, R>>, SteerError>>,
    ),
    SetCaptureChannel(u8, Reply<Result<(), CaptureError>>),
}

/// The commands for [`Ziggurat::run`], oldest first.
struct CommandQueue<P: RadioPhy, R: Runtime> {
    commands: Mutex<VecDeque<Command<P, R>>>,
    /// Only `run` waits on it.
    ready: Notify,
}

impl<P: RadioPhy, R: Runtime> Default for CommandQueue<P, R> {
    fn default() -> Self {
        Self {
            commands: Mutex::new(VecDeque::new()),
            ready: Notify::new(),
        }
    }
}

impl<P: RadioPhy, R: Runtime> CommandQueue<P, R> {
    fn push(&self, command: Command<P, R>) {
        self.commands.lock().push_back(command);
        self.ready.notify_one();
    }

    async fn recv(&self) -> Command<P, R> {
        loop {
            let command = self.commands.lock().pop_front();
            if let Some(command) = command {
                return command;
            }

            self.ready.notified().await;
        }
    }
}

/// The result of one command, from `run` to the caller that waits for it. A caller that
/// stops waiting does not stop the command.
struct Reply<T>(Arc<ReplySlot<T>>);

struct ReplySlot<T> {
    result: Mutex<Option<T>>,
    ready: Notify,
}

impl<T> Clone for Reply<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> Reply<T> {
    fn new() -> Self {
        Self(Arc::new(ReplySlot {
            result: Mutex::new(None),
            ready: Notify::new(),
        }))
    }

    fn send(&self, result: T) {
        *self.0.result.lock() = Some(result);
        self.0.ready.notify_one();
    }

    async fn recv(&self) -> T {
        loop {
            let result = self.0.result.lock().take();
            if let Some(result) = result {
                return result;
            }

            self.0.ready.notified().await;
        }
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
