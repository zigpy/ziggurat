//! A simulated 802.15.4 radio on the [`Medium`], with an RCP's sub-MAC behavior.

use std::collections::VecDeque;
use std::sync::{Arc, Weak};
use std::time::Duration;

use rand::RngExt;
use ziggurat_ieee_802154::types::{Eui64, Nwk, PanId};
use ziggurat_ieee_802154::{
    Ieee802154AckFrame, Ieee802154Address, Ieee802154AddressingMode, Ieee802154CommandId,
    Ieee802154Frame, Ieee802154FrameControl, Ieee802154FrameHeader, Ieee802154FrameType,
    Ieee802154FrameVersion, Psdu,
};
use ziggurat_phy::{
    ExclusiveRadio, RadioConfig, RadioError, RadioPhy, Receiver, ResetEvent, RxFrame, TxFrame,
    TxResult,
};
use ziggurat_runtime::runtime::Runtime;
use ziggurat_runtime::sync::{AsyncMutex, AsyncMutexGuard, Mutex, Notify};

use crate::executor::{self, SimInstant, SimRuntime};
use crate::medium::{Medium, SFD_END};
use crate::topology::NodeId;

const BROADCAST_PAN_ID: u16 = 0xFFFF;
const BROADCAST_ADDRESS: u16 = 0xFFFF;

/// 802.15.4 `macMinBe` and `macMaxBe`: the range of the CSMA-CA backoff exponent
const MIN_BACKOFF_EXPONENT: u8 = 3;
const MAX_BACKOFF_EXPONENT: u8 = 5;

/// `aUnitBackoffPeriod`: 20 symbols of 16 µs
const UNIT_BACKOFF_PERIOD: Duration = Duration::from_micros(320);

/// `aTurnaroundTime`: 12 symbols from the end of a frame to its ACK
const TURNAROUND: Duration = Duration::from_micros(192);

/// `macAckWaitDuration`: 54 symbols from the end of a frame to the end of its ACK
const ACK_WAIT: Duration = Duration::from_micros(864);

/// CCA energy detect threshold
const CCA_THRESHOLD_DBM: f64 = -75.0;

/// What the driver programs, reset to the defaults by a radio reset.
#[derive(Debug)]
struct RadioState {
    configured: bool,
    channel: u8,
    tx_power: i8,
    pan_id: PanId,
    short_address: Nwk,
    extended_address: Eui64,
    promiscuous: bool,
    rx_on_when_idle: bool,
    frame_pending_short: Vec<Nwk>,
    frame_pending_extended: Vec<Eui64>,
    /// The channel of a transmit under way, where its ACK arrives
    tx_channel: Option<u8>,
    /// The sequence number the ACK must carry
    awaiting_ack: Option<u8>,
    acked: bool,
}

impl Default for RadioState {
    fn default() -> Self {
        Self {
            configured: false,
            channel: 11,
            tx_power: 0,
            pan_id: PanId(BROADCAST_PAN_ID),
            short_address: Nwk(0xFFFE),
            extended_address: Eui64([0; 8]),
            promiscuous: false,
            rx_on_when_idle: true,
            frame_pending_short: Vec::new(),
            frame_pending_extended: Vec::new(),
            tx_channel: None,
            awaiting_ack: None,
            acked: false,
        }
    }
}

impl RadioState {
    /// The 802.15.4 receive filter, for a radio that is not promiscuous.
    fn accepts(&self, header: &Ieee802154FrameHeader) -> bool {
        match (header.dest_pan_id, header.dest_address) {
            (Some(dest_pan_id), Some(dest_address)) => {
                let pan_matches = dest_pan_id.0 == BROADCAST_PAN_ID || dest_pan_id == self.pan_id;
                let address_matches = match dest_address {
                    Ieee802154Address::Nwk(nwk) => {
                        nwk.0 == BROADCAST_ADDRESS || nwk == self.short_address
                    }
                    Ieee802154Address::Eui64(eui64) => eui64 == self.extended_address,
                };

                pan_matches && address_matches
            }
            // Without a destination, a frame is for the coordinator of its source PAN.
            // A beacon also reaches a radio on no PAN, which is how scans hear networks.
            _ => {
                header.src_pan_id == Some(self.pan_id)
                    || (header.frame_control.frame_type == Ieee802154FrameType::Beacon
                        && self.pan_id.0 == BROADCAST_PAN_ID)
            }
        }
    }

    fn is_addressed_to_us(&self, header: &Ieee802154FrameHeader) -> bool {
        match header.dest_address {
            Some(Ieee802154Address::Nwk(nwk)) => {
                nwk.0 != BROADCAST_ADDRESS && nwk == self.short_address
            }
            Some(Ieee802154Address::Eui64(eui64)) => eui64 == self.extended_address,
            None => false,
        }
    }

    /// The frame pending bit of the ACK to a data request from a poller in the tables.
    fn frame_pending(&self, frame: &Ieee802154Frame<&[u8]>) -> bool {
        let Ieee802154Frame::Command(command) = frame else {
            return false;
        };

        if command.command_payload.command_id() != Some(Ieee802154CommandId::DataRequest) {
            return false;
        }

        match command.header.src_address {
            Some(Ieee802154Address::Nwk(nwk)) => self.frame_pending_short.contains(&nwk),
            Some(Ieee802154Address::Eui64(eui64)) => self.frame_pending_extended.contains(&eui64),
            None => false,
        }
    }
}

fn ack(sequence: u8, frame_pending: bool) -> Psdu {
    let frame: Ieee802154Frame = Ieee802154Frame::Ack(Ieee802154AckFrame {
        header: Ieee802154FrameHeader {
            frame_control: Ieee802154FrameControl {
                frame_type: Ieee802154FrameType::Ack,
                security_enabled: false,
                frame_pending,
                ack_request: false,
                pan_id_compression: false,
                reserved1: false,
                sequence_number_suppression: false,
                information_elements_present: false,
                dest_addr_mode: Ieee802154AddressingMode::None,
                frame_version: Ieee802154FrameVersion::Ieee2003,
                src_addr_mode: Ieee802154AddressingMode::None,
            },
            sequence_number: Some(sequence),
            dest_pan_id: None,
            dest_address: None,
            src_pan_id: None,
            src_address: None,
        },
        fcs: 0,
    });

    frame.to_bytes_without_fcs()
}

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
struct Subscribers<T> {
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
    fn push(&self, item: &T) {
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

/// The part of a radio the medium delivers frames to.
pub(crate) struct Node {
    pub name: String,
    pub id: NodeId,
    eui64: Eui64,
    state: Mutex<RadioState>,
    rx: Subscribers<RxFrame>,
    resets: Subscribers<ResetEvent>,
    ack_wake: Notify,
}

impl Node {
    /// A frame reached this radio intact, its SFD ending at `sfd`.
    pub(crate) fn receive(
        &self,
        medium: &Arc<Medium>,
        psdu: &Psdu,
        channel: u8,
        rssi: i8,
        lqi: u8,
        sfd: SimInstant,
    ) {
        let mut state = self.state.lock();

        if !state.configured || channel != state.tx_channel.unwrap_or(state.channel) {
            return;
        }

        if !state.rx_on_when_idle && state.tx_channel.is_none() {
            return;
        }

        let Ok(frame) = Ieee802154Frame::from_bytes_without_fcs(psdu) else {
            return;
        };
        let header = frame.header();

        if header.frame_control.frame_type == Ieee802154FrameType::Ack {
            if state.awaiting_ack.is_some() && state.awaiting_ack == header.sequence_number {
                state.awaiting_ack = None;
                state.acked = true;
                self.ack_wake.notify_one();
            }

            if !state.promiscuous {
                return;
            }
        }

        if !state.promiscuous && !state.accepts(header) {
            return;
        }

        let mut acked_frame_pending = false;

        if header.frame_control.ack_request
            && state.is_addressed_to_us(header)
            && let Some(sequence) = header.sequence_number
        {
            acked_frame_pending = state.frame_pending(&frame);
            let ack = ack(sequence, acked_frame_pending);
            let medium = medium.clone();
            let (id, tx_power) = (self.id, state.tx_power);

            executor::spawn(async move {
                executor::sleep(TURNAROUND).await;
                medium.transmit(id, channel, ack, tx_power);
            });
        }

        drop(state);

        self.rx.push(&RxFrame {
            psdu: psdu.clone(),
            channel,
            rssi,
            lqi,
            timestamp_us: sfd.as_micros(),
            acked_frame_pending,
        });
    }
}

pub struct SimRadio {
    medium: Arc<Medium>,
    node: Arc<Node>,
    /// One transmit or energy scan at a time
    busy: AsyncMutex<()>,
    exclusive: AsyncMutex<()>,
}

impl SimRadio {
    /// A radio named `name` on `medium`, with `eui64` as its hardware EUI-64.
    pub fn new(medium: &Arc<Medium>, name: &str, eui64: Eui64) -> Arc<Self> {
        let node = medium.attach(|id| {
            Arc::new(Node {
                name: name.to_string(),
                id,
                eui64,
                state: Mutex::new(RadioState::default()),
                rx: Subscribers::new(),
                resets: Subscribers::new(),
                ack_wake: Notify::new(),
            })
        });

        Arc::new(Self {
            medium: medium.clone(),
            node,
            busy: AsyncMutex::new(()),
            exclusive: AsyncMutex::new(()),
        })
    }

    pub fn id(&self) -> NodeId {
        self.node.id
    }

    /// Stop receiving and acknowledging frames until the radio is configured again.
    pub fn power_off(&self) {
        *self.node.state.lock() = RadioState::default();
    }

    /// Unslotted CSMA-CA: whether the channel was clear within `max_backoffs` backoffs.
    async fn csma_ca(&self, channel: u8, max_backoffs: u8) -> bool {
        let mut exponent = MIN_BACKOFF_EXPONENT;

        for _ in 0..=max_backoffs {
            let periods = executor::rng(|rng| rng.random_range(0..1u32 << exponent));
            executor::sleep(UNIT_BACKOFF_PERIOD * periods).await;

            if self
                .medium
                .clear_channel(self.node.id, channel, CCA_THRESHOLD_DBM)
            {
                return true;
            }

            exponent = (exponent + 1).min(MAX_BACKOFF_EXPONENT);
        }

        false
    }

    async fn wait_for_ack(&self) {
        loop {
            if self.node.state.lock().acked {
                return;
            }

            self.node.ack_wake.notified().await;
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

        let (channel, tx_power) = {
            let mut state = self.node.state.lock();
            let channel = frame.channel.unwrap_or(state.channel);
            state.tx_channel = Some(channel);
            (channel, state.tx_power)
        };

        let mut retries_left = frame.max_frame_retries;

        let result = loop {
            if frame.csma_ca && !self.csma_ca(channel, frame.max_csma_backoffs).await {
                break TxResult::ChannelAccessFailure;
            }

            {
                let mut state = self.node.state.lock();
                state.awaiting_ack = ack_sequence;
                state.acked = false;
            }

            let end = self
                .medium
                .transmit(self.node.id, channel, frame.psdu.clone(), tx_power);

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

        {
            let mut state = self.node.state.lock();
            state.tx_channel = None;
            state.awaiting_ack = None;
        }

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
        self.radio.node.state.lock().channel = channel;
        Ok(())
    }

    async fn transmit(&self, frame: TxFrame) -> Result<TxResult, RadioError> {
        self.radio.transmit_inner(frame).await
    }

    async fn set_promiscuous(&self, promiscuous: bool) -> Result<(), RadioError> {
        self.radio.node.state.lock().promiscuous = promiscuous;
        Ok(())
    }
}

impl RadioPhy for SimRadio {
    type Exclusive<'a> = SimExclusive<'a>;
    type RxStream = SimRx;
    type ResetStream = SimResets;

    async fn reset(&self) -> Result<(), RadioError> {
        *self.node.state.lock() = RadioState::default();
        self.node.resets.push(&ResetEvent {
            reason: "simulated reset".to_string(),
        });
        Ok(())
    }

    async fn reconfigure(&self, config: &RadioConfig) -> Result<(), RadioError> {
        let mut state = self.node.state.lock();
        state.configured = true;
        state.channel = config.channel;
        state.short_address = config.short_address;
        state.extended_address = config.extended_address;
        state.pan_id = config.pan_id;
        state.promiscuous = config.promiscuous;
        state.rx_on_when_idle = config.rx_on_when_idle;
        state
            .frame_pending_short
            .clone_from(&config.frame_pending_short);
        state
            .frame_pending_extended
            .clone_from(&config.frame_pending_extended);
        drop(state);
        Ok(())
    }

    async fn hw_eui64(&self) -> Result<Eui64, RadioError> {
        Ok(self.node.eui64)
    }

    async fn set_tx_power(&self, dbm: i8) -> Result<(), RadioError> {
        self.node.state.lock().tx_power = dbm;
        Ok(())
    }

    async fn set_frame_pending_table(
        &self,
        short: &[Nwk],
        extended: &[Eui64],
    ) -> Result<(), RadioError> {
        let mut state = self.node.state.lock();
        state.frame_pending_short = short.to_vec();
        state.frame_pending_extended = extended.to_vec();
        drop(state);
        Ok(())
    }

    async fn transmit(&self, frame: TxFrame) -> Result<TxResult, RadioError> {
        // Wait behind an exclusive holder, such as a scan
        let _exclusive = self.exclusive.lock().await;
        self.transmit_inner(frame).await
    }

    async fn energy_detect(&self, channel: u8, duration: Duration) -> Result<i8, RadioError> {
        let _busy = self.busy.lock().await;

        self.node.state.lock().tx_channel = Some(channel);
        executor::sleep(duration).await;
        self.node.state.lock().tx_channel = None;

        Ok(self.medium.energy(self.node.id, channel, duration))
    }

    async fn lock(&self) -> SimExclusive<'_> {
        SimExclusive {
            radio: self,
            _guard: self.exclusive.lock().await,
        }
    }

    fn subscribe_rx(&self) -> SimRx {
        SimRx(self.node.rx.subscribe())
    }

    fn subscribe_reset(&self) -> SimResets {
        SimResets(self.node.resets.subscribe())
    }
}
