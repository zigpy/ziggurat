//! [`RadioPhy`] implemented over OpenThread's link-raw API, for Ziggurat embedded inside
//! an OpenThread RCP firmware.
//!
//! The radio itself is owned by OpenThread: TX/RX/filtering go through the `otLinkRaw*`
//! surface of the otInstance handed to Ziggurat. This crate stays FFI-free — the
//! outbound operations enter through [`LinkOps`] (implemented by `ziggurat-ot` over the
//! C glue's import vtable, or by a simulator in host tests), and the inbound completions
//! arrive via [`deliver_rx`] / [`deliver_tx_result`] / [`deliver_energy_result`], called
//! from the firmware's link-raw callbacks. All callbacks run in OpenThread's main-loop
//! context, never from an ISR.
//!
//! FCS normalization (OT frames include the 2-byte FCS, ziggurat PSDUs never do) is the
//! glue's job: PSDUs on both sides of this crate exclude the FCS.
//!
//! There is no software retry loop: `max_frame_retries` is handed to the OT sub-MAC, which owns CSMA, retries, and ACK timing, so [`deliver_tx_result`]
//! reports the terminal outcome.

#![no_std]

extern crate alloc;

use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use core::time::Duration;

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::pubsub::{PubSubChannel, Subscriber, WaitResult};
use embassy_sync::signal::Signal;
use ziggurat_ieee_802154::Psdu;
use ziggurat_ieee_802154::types::{Eui64, Nwk};
use ziggurat_phy::{
    ExclusiveRadio, RadioConfig, RadioError, RadioPhy, Receiver, ResetEvent, RxFrame, TxAt,
    TxFrame, TxResult,
};
use ziggurat_runtime::sync::{AsyncMutex, AsyncMutexGuard};

const RX_DEPTH: usize = 16;

/// The most streams open at once, per stream kind: the stack, and a capture or a scan.
const SUBSCRIBERS: usize = 4;

/// The outbound radio operations, implemented over `otLinkRaw*` by the firmware glue
/// (or a simulator in host tests). Each call is a synchronous submit; completions come
/// back through the `deliver_*` functions.
pub trait LinkOps: Send + Sync {
    /// Apply the complete radio programming: addresses, PAN, channel,
    /// promiscuous mode, PAN-coordinator filtering (short address 0x0000), and enable
    /// receive. The frame-pending table is delivered separately via
    /// [`set_frame_pending_table`](Self::set_frame_pending_table).
    fn configure(&self, config: &RadioConfig) -> Result<(), RadioError>;

    /// Retune the receiver.
    fn set_channel(&self, channel: u8) -> Result<(), RadioError>;

    fn set_promiscuous(&self, promiscuous: bool) -> Result<(), RadioError>;

    fn set_tx_power(&self, dbm: i8) -> Result<(), RadioError>;

    /// The radio's factory-programmed EUI-64.
    fn hw_eui64(&self) -> Eui64;

    /// Replace the source-match (frame-pending) table.
    fn set_frame_pending_table(&self, short: &[Nwk], extended: &[Eui64]) -> Result<(), RadioError>;

    /// Submit one frame (PSDU without FCS). Completion arrives via
    /// [`deliver_tx_result`]; only one transmit is in flight at a time. The receiver
    /// returns to `rx_channel` afterwards.
    #[allow(clippy::too_many_arguments)]
    fn transmit(
        &self,
        psdu: &[u8],
        channel: u8,
        rx_channel: u8,
        csma_ca: bool,
        max_frame_retries: u8,
        max_csma_backoffs: u8,
        tx_at: Option<TxAt>,
    ) -> Result<(), RadioError>;

    /// Start an energy scan. Completion arrives via [`deliver_energy_result`].
    fn energy_scan(&self, channel: u8, duration: Duration) -> Result<(), RadioError>;
}

// Every subscriber reads every item. A subscriber that falls `RX_DEPTH` frames behind
// loses the oldest ones.
type RxChannel = PubSubChannel<CriticalSectionRawMutex, RxFrame, RX_DEPTH, SUBSCRIBERS, 0>;
type ResetChannel = PubSubChannel<CriticalSectionRawMutex, ResetEvent, 1, SUBSCRIBERS, 0>;

static RX_CHANNEL: RxChannel = PubSubChannel::new();
static RESET_CHANNEL: ResetChannel = PubSubChannel::new();
static TX_COMPLETE: Signal<CriticalSectionRawMutex, TxResult> = Signal::new();
static ENERGY_COMPLETE: Signal<CriticalSectionRawMutex, i8> = Signal::new();

/// The channel the receiver is currently tuned to, for stamping [`RxFrame::channel`]
/// and resolving per-frame channel overrides.
static CURRENT_CHANNEL: AtomicU8 = AtomicU8::new(0);
/// Diagnostics: total received frames, and frames a subscriber lost by falling behind.
static RX_TOTAL: AtomicUsize = AtomicUsize::new(0);
static RX_DROPPED: AtomicUsize = AtomicUsize::new(0);

pub fn rx_total() -> usize {
    RX_TOTAL.load(Ordering::Relaxed)
}
pub fn rx_dropped() -> usize {
    RX_DROPPED.load(Ordering::Relaxed)
}

/// A frame was received (PSDU without FCS). Called from the link-raw receive-done path.
pub fn deliver_rx(
    psdu: &[u8],
    channel: u8,
    rssi: i8,
    lqi: u8,
    timestamp_us: u64,
    acked_frame_pending: bool,
) {
    let frame = RxFrame {
        psdu: Psdu::from_slice(psdu).expect("a received frame fits in a PSDU"),
        channel,
        rssi,
        lqi,
        timestamp_us,
        acked_frame_pending,
    };
    RX_TOTAL.fetch_add(1, Ordering::Relaxed);
    RX_CHANNEL.immediate_publisher().publish_immediate(frame);
}

/// The in-flight transmit finished. Called from the link-raw transmit-done path.
pub fn deliver_tx_result(result: TxResult) {
    TX_COMPLETE.signal(result);
}

/// The energy scan finished with this peak RSSI. Called from the energy-scan-done path.
pub fn deliver_energy_result(max_rssi_dbm: i8) {
    ENERGY_COMPLETE.signal(max_rssi_dbm);
}

/// Serializes access to the shared radio and tracks the last applied configuration.
struct RadioState {
    config: Option<RadioConfig>,
    /// The operation submitted last, until its completion is taken. Its caller may have
    /// stopped waiting for it.
    pending: Option<Operation>,
}

/// An operation OpenThread completes later.
enum Operation {
    Transmit,
    EnergyScan,
}

impl RadioState {
    /// Wait out an operation whose caller stopped waiting. To be called before anything
    /// that sends, scans or restarts the receiver: OpenThread may refuse that meanwhile,
    /// or drop the operation without completing it.
    async fn settle(&mut self) {
        match self.pending {
            Some(Operation::Transmit) => {
                TX_COMPLETE.wait().await;
            }
            Some(Operation::EnergyScan) => {
                ENERGY_COMPLETE.wait().await;
            }
            None => {}
        }
        self.pending = None;
    }
}

pub struct OtLinkPhy {
    ops: &'static dyn LinkOps,
    /// Fair, so a transmit waiting behind an energy scan gets the radio between two
    /// channels instead of after the whole scan.
    state: AsyncMutex<RadioState>,
    exclusive: AsyncMutex<()>,
}

impl OtLinkPhy {
    pub const fn new(ops: &'static dyn LinkOps) -> Self {
        Self {
            ops,
            state: AsyncMutex::new(RadioState {
                config: None,
                pending: None,
            }),
            exclusive: AsyncMutex::new(()),
        }
    }

    async fn transmit_inner(&self, frame: &TxFrame) -> Result<TxResult, RadioError> {
        // Hold the radio lock across the completion wait: one transmit in flight.
        let mut state = self.state.lock().await;
        state.settle().await;
        let orig_channel = CURRENT_CHANNEL.load(Ordering::Relaxed);
        TX_COMPLETE.reset();
        self.ops.transmit(
            &frame.psdu,
            frame.channel.unwrap_or(orig_channel),
            orig_channel,
            frame.csma_ca,
            frame.max_frame_retries,
            frame.max_csma_backoffs,
            frame.tx_at,
        )?;
        state.pending = Some(Operation::Transmit);
        let result = TX_COMPLETE.wait().await;
        state.pending = None;
        Ok(result)
    }
}

pub struct OtLinkRx(
    Subscriber<'static, CriticalSectionRawMutex, RxFrame, RX_DEPTH, SUBSCRIBERS, 0>,
);

impl Receiver<RxFrame> for OtLinkRx {
    async fn recv(&mut self) -> Option<RxFrame> {
        loop {
            match self.0.next_message().await {
                WaitResult::Message(frame) => return Some(frame),
                WaitResult::Lagged(lost) => {
                    RX_DROPPED.fetch_add(lost as usize, Ordering::Relaxed);
                }
            }
        }
    }
}

pub struct OtLinkResetStream(
    Subscriber<'static, CriticalSectionRawMutex, ResetEvent, 1, SUBSCRIBERS, 0>,
);

impl Receiver<ResetEvent> for OtLinkResetStream {
    async fn recv(&mut self) -> Option<ResetEvent> {
        Some(self.0.next_message_pure().await)
    }
}

pub struct OtLinkExclusive<'a> {
    phy: &'a OtLinkPhy,
    _guard: AsyncMutexGuard<'a, ()>,
}

impl ExclusiveRadio for OtLinkExclusive<'_> {
    async fn set_channel(&self, channel: u8) -> Result<(), RadioError> {
        let mut state = self.phy.state.lock().await;
        state.settle().await;
        CURRENT_CHANNEL.store(channel, Ordering::Relaxed);
        self.phy.ops.set_channel(channel)
    }

    async fn transmit(&self, frame: TxFrame) -> Result<TxResult, RadioError> {
        self.phy.transmit_inner(&frame).await
    }

    async fn set_promiscuous(&self, promiscuous: bool) -> Result<(), RadioError> {
        let _state = self.phy.state.lock().await;
        self.phy.ops.set_promiscuous(promiscuous)
    }
}

impl RadioPhy for OtLinkPhy {
    type Exclusive<'a> = OtLinkExclusive<'a>;
    type RxStream = OtLinkRx;
    type ResetStream = OtLinkResetStream;

    async fn reset(&self) -> Result<(), RadioError> {
        // OpenThread owns the radio; there is nothing to reset. Synthesize the reset
        // notification the driver waits for.
        RESET_CHANNEL
            .immediate_publisher()
            .publish_immediate(ResetEvent {
                reason: alloc::string::String::from("otlink ready"),
            });
        Ok(())
    }

    async fn reconfigure(&self, config: &RadioConfig) -> Result<(), RadioError> {
        let mut state = self.state.lock().await;
        state.settle().await;
        CURRENT_CHANNEL.store(config.channel, Ordering::Relaxed);
        self.ops
            .set_frame_pending_table(&config.frame_pending_short, &config.frame_pending_extended)?;
        self.ops.configure(config)?;
        state.config = Some(config.clone());
        Ok(())
    }

    async fn hw_eui64(&self) -> Result<Eui64, RadioError> {
        Ok(self.ops.hw_eui64())
    }

    async fn set_tx_power(&self, dbm: i8) -> Result<(), RadioError> {
        let _state = self.state.lock().await;
        self.ops.set_tx_power(dbm)
    }

    async fn set_frame_pending_table(
        &self,
        short: &[Nwk],
        extended: &[Eui64],
    ) -> Result<(), RadioError> {
        self.ops.set_frame_pending_table(short, extended)
    }

    async fn transmit(&self, frame: TxFrame) -> Result<TxResult, RadioError> {
        // Wait behind any exclusive holder (e.g. a scan) so this can't retune mid-operation.
        let _exclusive = self.exclusive.lock().await;
        self.transmit_inner(&frame).await
    }

    async fn energy_detect(&self, channel: u8, duration: Duration) -> Result<i8, RadioError> {
        let mut state = self.state.lock().await;
        state.settle().await;
        ENERGY_COMPLETE.reset();
        self.ops.energy_scan(channel, duration)?;
        state.pending = Some(Operation::EnergyScan);
        let rssi = ENERGY_COMPLETE.wait().await;
        state.pending = None;
        // Return the receiver to the home channel; OT leaves the radio wherever the
        // scan ended. Skip when no network has been configured yet (channel 0).
        let home = CURRENT_CHANNEL.load(Ordering::Relaxed);
        if home != 0 {
            self.ops.set_channel(home)?;
        }
        Ok(rssi)
    }

    async fn lock(&self) -> OtLinkExclusive<'_> {
        OtLinkExclusive {
            phy: self,
            _guard: self.exclusive.lock().await,
        }
    }

    fn subscribe_rx(&self) -> OtLinkRx {
        OtLinkRx(
            RX_CHANNEL
                .subscriber()
                .expect("too many received-frame streams"),
        )
    }

    fn subscribe_reset(&self) -> OtLinkResetStream {
        OtLinkResetStream(RESET_CHANNEL.subscriber().expect("too many reset streams"))
    }
}

// Compile-time proof that OtLinkPhy satisfies the full RadioPhy contract, including the
// `Send + Sync + 'static` supertrait and the `+ Send` bound on every returned future.
const _: () = {
    fn assert_radiophy<T: RadioPhy>() {}
    let _ = assert_radiophy::<OtLinkPhy>;
};
