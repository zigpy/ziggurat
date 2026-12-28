//! A simulated 802.15.4 radio on the [`Medium`], with an RCP's sub-MAC behavior.
//!
//! [`Medium`]: crate::medium::Medium

// The medium keeps the radio's state and decides what it receives and ACKs. This is the
// async half: it serializes transmits, waits out backoffs and ACKs, and hands received
// frames to the driver.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use rand::RngExt;
use ziggurat_ieee_802154::Ieee802154Frame;
use ziggurat_ieee_802154::types::{Eui64, Nwk};
use ziggurat_phy::{
    ExclusiveRadio, RadioConfig, RadioError, RadioPhy, Receiver, ResetEvent, RxFrame, TxFrame,
    TxResult,
};
use ziggurat_runtime::runtime::Runtime;
use ziggurat_runtime::sync::{AsyncMutex, AsyncMutexGuard, Mutex, Notify};

use crate::executor::{self, SimInstant, SimRuntime};
use crate::medium::SFD_END;
use crate::medium_driver::MediumDriver;
use crate::topology::NodeId;

/// 802.15.4 `macMinBe` and `macMaxBe`: the range of the CSMA-CA backoff exponent
const MIN_BACKOFF_EXPONENT: u8 = 3;
const MAX_BACKOFF_EXPONENT: u8 = 5;

/// `aUnitBackoffPeriod`: 20 symbols of 16 µs
const UNIT_BACKOFF_PERIOD: Duration = Duration::from_micros(320);

/// `macAckWaitDuration`: 54 symbols from the end of a frame to the end of its ACK
const ACK_WAIT: Duration = Duration::from_micros(864);

/// A queue one task drains.
struct Queue<T> {
    items: Mutex<VecDeque<T>>,
    wake: Notify,
}

impl<T> Queue<T> {
    const fn new() -> Self {
        Self {
            items: Mutex::new(VecDeque::new()),
            wake: Notify::new(),
        }
    }

    fn push(&self, item: T) {
        self.items.lock().push_back(item);
        self.wake.notify_one();
    }

    async fn pop(&self) -> T {
        loop {
            let item = self.items.lock().pop_front();
            if let Some(item) = item {
                return item;
            }

            self.wake.notified().await;
        }
    }
}

/// The open streams of one kind of event, each receiving every event.
pub(crate) struct Subscribers<T> {
    queues: Mutex<Vec<Weak<Queue<T>>>>,
}

impl<T: Clone> Subscribers<T> {
    const fn new() -> Self {
        Self {
            queues: Mutex::new(Vec::new()),
        }
    }

    fn subscribe(&self) -> Arc<Queue<T>> {
        let queue = Arc::new(Queue::new());
        self.queues.lock().push(Arc::downgrade(&queue));
        queue
    }

    /// Hand `item` to every open stream, forgetting the dropped ones.
    pub(crate) fn push(&self, item: &T) {
        let queues: Vec<Arc<Queue<T>>> = {
            let mut queues = self.queues.lock();
            queues.retain(|queue| queue.strong_count() > 0);
            queues.iter().filter_map(Weak::upgrade).collect()
        };

        for queue in queues {
            queue.push(item.clone());
        }
    }
}

/// What the medium hands a radio.
pub(crate) struct Port {
    pub rx: Subscribers<RxFrame>,
    /// Woken when the ACK to a transmit arrives
    pub ack: Notify,
}

pub struct SimRadio {
    medium: Arc<MediumDriver>,
    id: NodeId,
    eui64: Eui64,
    port: Arc<Port>,
    resets: Subscribers<ResetEvent>,
    /// How many of the next configurations fail
    failing_configurations: AtomicUsize,
    /// One transmit or energy scan at a time
    busy: AsyncMutex<()>,
    exclusive: AsyncMutex<()>,
}

/// A transmit or energy scan under way, ended in the medium when dropped, cancelled or not.
struct Operation<'a> {
    radio: &'a SimRadio,
}

impl Drop for Operation<'_> {
    fn drop(&mut self) {
        self.radio
            .medium
            .medium(|medium| medium.end_operation(executor::now(), self.radio.id));
    }
}

impl SimRadio {
    /// A radio named `name` on `medium`, with `eui64` as its hardware EUI-64.
    pub fn new(medium: &Arc<MediumDriver>, name: &str, eui64: Eui64) -> Arc<Self> {
        let port = Arc::new(Port {
            rx: Subscribers::new(),
            ack: Notify::new(),
        });
        let id = medium.attach(name, port.clone());

        Arc::new(Self {
            medium: medium.clone(),
            id,
            eui64,
            port,
            resets: Subscribers::new(),
            failing_configurations: AtomicUsize::new(0),
            busy: AsyncMutex::new(()),
            exclusive: AsyncMutex::new(()),
        })
    }

    pub const fn id(&self) -> NodeId {
        self.id
    }

    /// Stop receiving and acknowledging frames until the radio is configured again.
    pub fn power_off(&self) {
        self.medium
            .medium(|medium| medium.reset(executor::now(), self.id));
    }

    /// Let the next `count` configurations fail, as when the radio does not answer.
    pub fn fail_configurations(&self, count: usize) {
        self.failing_configurations.store(count, Ordering::Relaxed);
    }

    /// How many of the next configurations still fail.
    pub fn failing_configurations(&self) -> usize {
        self.failing_configurations.load(Ordering::Relaxed)
    }

    fn start_operation(&self, channel: u8) -> Operation<'_> {
        self.medium
            .medium(|medium| medium.start_operation(executor::now(), self.id, channel));
        Operation { radio: self }
    }

    /// Unslotted CSMA-CA: whether the channel was clear within `max_backoffs` backoffs.
    async fn csma_ca(&self, channel: u8, max_backoffs: u8) -> bool {
        let mut exponent = MIN_BACKOFF_EXPONENT;

        for _ in 0..=max_backoffs {
            let periods = executor::rng(|rng| rng.random_range(0..1u32 << exponent));
            executor::sleep(UNIT_BACKOFF_PERIOD * periods).await;
            self.wait_for_ack_end().await;

            if self
                .medium
                .medium(|medium| medium.clear_channel(executor::now(), self.id, channel))
            {
                return true;
            }

            exponent = (exponent + 1).min(MAX_BACKOFF_EXPONENT);
        }

        false
    }

    /// Wait until no ACK of ours is pending or on air. The frame that follows must start
    /// without a later await, so that no new ACK slips in before it.
    async fn wait_for_ack_end(&self) {
        loop {
            let end = self.medium.medium(|medium| medium.ack_end(self.id));
            if executor::now() >= end {
                return;
            }

            executor::sleep_until(end).await;
        }
    }

    async fn wait_for_ack(&self) {
        loop {
            if self.medium.medium(|medium| medium.acked(self.id)) {
                return;
            }

            self.port.ack.notified().await;
        }
    }

    async fn transmit_inner(&self, frame: TxFrame) -> Result<TxResult, RadioError> {
        let _busy = self.busy.lock().await;

        // A timed frame is late, or starts so that its SFD ends at the set time
        if let Some(at) = frame.tx_at {
            let sfd = SimInstant(at.base_us + u64::from(at.delay_us));
            let start = SimInstant(sfd.as_micros().saturating_sub(SFD_END.as_micros() as u64));
            executor::sleep_until(start).await;
        }

        let ack_sequence = Ieee802154Frame::from_bytes_without_fcs(&frame.psdu)
            .ok()
            .filter(|parsed| parsed.header().frame_control.ack_request)
            .and_then(|parsed| parsed.header().sequence_number);

        let channel = frame
            .channel
            .unwrap_or_else(|| self.medium.medium(|medium| medium.channel(self.id)));
        let _operation = self.start_operation(channel);

        let mut retries_left = frame.max_frame_retries;

        let result = loop {
            if frame.csma_ca {
                if !self.csma_ca(channel, frame.max_csma_backoffs).await {
                    break TxResult::ChannelAccessFailure;
                }
            } else {
                self.wait_for_ack_end().await;
            }

            let end = self
                .medium
                .transmit(self.id, channel, frame.psdu.clone(), ack_sequence);

            if ack_sequence.is_none() {
                executor::sleep_until(end).await;
                break TxResult::Acked;
            }

            if SimRuntime::timeout_at(end + ACK_WAIT, self.wait_for_ack())
                .await
                .is_ok()
            {
                break TxResult::Acked;
            }

            if retries_left == 0 {
                break TxResult::NoAck;
            }

            retries_left -= 1;
        };

        Ok(result)
    }
}

pub struct SimRx(Arc<Queue<RxFrame>>);

impl Receiver<RxFrame> for SimRx {
    async fn recv(&mut self) -> Option<RxFrame> {
        Some(self.0.pop().await)
    }
}

pub struct SimResets(Arc<Queue<ResetEvent>>);

impl Receiver<ResetEvent> for SimResets {
    async fn recv(&mut self) -> Option<ResetEvent> {
        Some(self.0.pop().await)
    }
}

pub struct SimExclusive<'a> {
    radio: &'a SimRadio,
    _guard: AsyncMutexGuard<'a, ()>,
}

impl ExclusiveRadio for SimExclusive<'_> {
    async fn set_channel(&self, channel: u8) -> Result<(), RadioError> {
        let radio = self.radio;
        radio
            .medium
            .medium(|medium| medium.set_channel(executor::now(), radio.id, channel));
        Ok(())
    }

    async fn transmit(&self, frame: TxFrame) -> Result<TxResult, RadioError> {
        self.radio.transmit_inner(frame).await
    }

    async fn set_promiscuous(&self, promiscuous: bool) -> Result<(), RadioError> {
        let radio = self.radio;
        radio
            .medium
            .medium(|medium| medium.set_promiscuous(radio.id, promiscuous));
        Ok(())
    }
}

impl RadioPhy for SimRadio {
    type Exclusive<'a> = SimExclusive<'a>;
    type RxStream = SimRx;
    type ResetStream = SimResets;

    async fn reset(&self) -> Result<(), RadioError> {
        self.medium
            .medium(|medium| medium.reset(executor::now(), self.id));
        self.resets.push(&ResetEvent {
            reason: "simulated reset".to_string(),
        });
        Ok(())
    }

    async fn reconfigure(&self, config: &RadioConfig) -> Result<(), RadioError> {
        let fails = self
            .failing_configurations
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                count.checked_sub(1)
            })
            .is_ok();
        if fails {
            return Err(RadioError::Timeout);
        }

        self.medium
            .medium(|medium| medium.configure(executor::now(), self.id, config));
        Ok(())
    }

    async fn hw_eui64(&self) -> Result<Eui64, RadioError> {
        Ok(self.eui64)
    }

    async fn set_tx_power(&self, dbm: i8) -> Result<(), RadioError> {
        self.medium
            .medium(|medium| medium.set_tx_power(self.id, dbm));
        Ok(())
    }

    async fn set_frame_pending_table(
        &self,
        short: &[Nwk],
        extended: &[Eui64],
    ) -> Result<(), RadioError> {
        self.medium
            .medium(|medium| medium.set_frame_pending_table(self.id, short, extended));
        Ok(())
    }

    async fn transmit(&self, frame: TxFrame) -> Result<TxResult, RadioError> {
        // Wait behind an exclusive holder, such as a scan
        let _exclusive = self.exclusive.lock().await;
        self.transmit_inner(frame).await
    }

    async fn energy_detect(&self, channel: u8, duration: Duration) -> Result<i8, RadioError> {
        // Like a transmit, wait behind an exclusive holder
        let _exclusive = self.exclusive.lock().await;
        let _busy = self.busy.lock().await;

        let _operation = self.start_operation(channel);
        executor::sleep(duration).await;

        Ok(self
            .medium
            .medium(|medium| medium.energy(executor::now(), self.id, channel, duration)))
    }

    async fn lock(&self) -> SimExclusive<'_> {
        SimExclusive {
            radio: self,
            _guard: self.exclusive.lock().await,
        }
    }

    fn subscribe_rx(&self) -> SimRx {
        SimRx(self.port.rx.subscribe())
    }

    fn subscribe_reset(&self) -> SimResets {
        SimResets(self.resets.subscribe())
    }
}
