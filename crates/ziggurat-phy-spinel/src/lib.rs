//! [`RadioPhy`] implemented over an OpenThread RCP via Spinel.

#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::ToString;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::time::Duration;

use embedded_io_async::{Read, Write};
use ziggurat_ieee_802154::types::{Eui64, Nwk};
use ziggurat_ieee_802154::{FCS_LENGTH, Ieee802154Frame, Msdu};
use ziggurat_phy::{
    ExclusiveRadio, RadioConfig, RadioError, RadioPhy, Receiver, ResetEvent, RxFrame, TxFrame,
    TxResult,
};
use ziggurat_runtime::runtime::Runtime;
use ziggurat_runtime::sync::{Mutex, Notify};
use ziggurat_spinel::client::{
    ExclusiveRadio as SpinelRadioGuard, SpinelClient, SpinelError, SpinelRxFrame, SpinelTxFrame,
};
use ziggurat_spinel::{
    SpinelEvent, SpinelFramePropValueIs, SpinelMacPromiscuousMode, SpinelMacScanState,
    SpinelPropertyId, SpinelResetReason, SpinelStatus,
};

const ENERGY_SCAN_RESULT_TIMEOUT: Duration = Duration::from_secs(2);

/// A bounded queue with one consumer. A push onto a full queue drops the item.
struct Queue<T> {
    state: Mutex<QueueState<T>>,
    ready: Notify,
    capacity: usize,
    /// What the items are, for the log.
    name: &'static str,
}

struct QueueState<T> {
    items: VecDeque<T>,
    closed: bool,
    /// Items dropped since the consumer last took one.
    dropped: u32,
}

impl<T> Queue<T> {
    fn new(name: &'static str, capacity: usize) -> Self {
        Self {
            state: Mutex::new(QueueState {
                items: VecDeque::with_capacity(capacity),
                closed: false,
                dropped: 0,
            }),
            ready: Notify::new(),
            capacity,
            name,
        }
    }

    fn push(&self, item: T) {
        {
            let mut state = self.state.lock();
            if state.items.len() == self.capacity {
                state.dropped += 1;
                return;
            }
            state.items.push_back(item);
        }
        self.ready.notify_one();
    }

    fn clear(&self) {
        let mut state = self.state.lock();
        state.items.clear();
        state.dropped = 0;
    }

    /// End the stream: `recv` returns `None` once the queued items are consumed.
    fn close(&self) {
        self.state.lock().closed = true;
        self.ready.notify_one();
    }

    async fn recv(&self) -> Option<T> {
        loop {
            let dropped = {
                let mut state = self.state.lock();
                if let Some(item) = state.items.pop_front() {
                    Some((item, core::mem::take(&mut state.dropped)))
                } else if state.closed {
                    return None;
                } else {
                    None
                }
            };

            // Logged once per burst, when the consumer catches up, not once per item
            if let Some((item, dropped)) = dropped {
                if dropped > 0 {
                    tracing::warn!(
                        "Dropped {dropped} {}: the queue of {} was full",
                        self.name,
                        self.capacity
                    );
                }
                return Some(item);
            }
            self.ready.notified().await;
        }
    }
}

/// A subscribed stream, returned by `subscribe_*` and pulled by the driver.
pub struct QueueRx<T>(Arc<Queue<T>>);

impl<T: Send> Receiver<T> for QueueRx<T> {
    async fn recv(&mut self) -> Option<T> {
        self.0.recv().await
    }
}

/// The queues of a stream's subscribers. Every item reaches every subscriber, each
/// through its own queue; a dropped subscription is pruned on the next delivery or
/// subscription.
struct SlotState<T> {
    queues: Vec<Weak<Queue<T>>>,
    /// The link ended. A later subscription gets a stream that has already ended.
    closed: bool,
}

type Slot<T> = Mutex<SlotState<T>>;

const fn new_slot<T>() -> Slot<T> {
    Mutex::new(SlotState {
        queues: Vec::new(),
        closed: false,
    })
}

fn subscribe<T>(slot: &Slot<T>, name: &'static str, capacity: usize) -> QueueRx<T> {
    let queue = Arc::new(Queue::new(name, capacity));
    let mut slot = slot.lock();
    if slot.closed {
        queue.close();
    } else {
        slot.queues.retain(|queue| queue.strong_count() > 0);
        slot.queues.push(Arc::downgrade(&queue));
    }
    drop(slot);

    QueueRx(queue)
}

/// The live subscribers' queues.
fn subscribers<T>(slot: &Slot<T>) -> Vec<Arc<Queue<T>>> {
    let mut slot = slot.lock();
    slot.queues.retain(|queue| queue.strong_count() > 0);
    slot.queues.iter().filter_map(Weak::upgrade).collect()
}

fn publish<T: Clone>(slot: &Slot<T>, item: T) {
    for queue in subscribers(slot) {
        queue.push(item.clone());
    }
}

fn close_slot<T>(slot: &Slot<T>) {
    slot.lock().closed = true;
    for queue in subscribers(slot) {
        queue.close();
    }
}

/// Where the Spinel client's unsolicited events land.
struct Streams {
    rx: Slot<RxFrame>,
    reset: Slot<ResetEvent>,
    energy: Queue<SpinelFramePropValueIs>,
}

impl Streams {
    /// The link ended: every stream ends once its queued items are consumed.
    fn close(&self) {
        close_slot(&self.rx);
        close_slot(&self.reset);
        self.energy.close();
    }

    fn deliver(&self, event: SpinelEvent, value: &[u8]) {
        match event {
            SpinelEvent::PropertyUpdate(property_id) => match property_id {
                SpinelPropertyId::StreamRaw => self.deliver_rx(value),
                SpinelPropertyId::MacEnergyScanResult => {
                    self.energy.push(SpinelFramePropValueIs {
                        property_id,
                        value: value.to_vec(),
                    });
                }
                // Expected for e.g. the MacScanState=IDLE update at the end of each
                // scanned channel
                property_id => tracing::debug!("Ignoring property update: {property_id:?}"),
            },
            SpinelEvent::Reset(status) => publish(
                &self.reset,
                ResetEvent {
                    reason: format!("{status:?}"),
                },
            ),
            SpinelEvent::Response(_) | SpinelEvent::LateResponse(_) => {
                unreachable!("responses stay inside the client")
            }
        }
    }

    fn deliver_rx(&self, value: &[u8]) {
        let Ok(frame) = SpinelRxFrame::from_bytes(value) else {
            return;
        };
        if frame.psdu.len() < 2 {
            return;
        }
        let acked_frame_pending = frame.acked_frame_pending();
        let mut psdu = frame.psdu;
        psdu.truncate(psdu.len() - FCS_LENGTH);
        publish(
            &self.rx,
            RxFrame {
                psdu,
                channel: frame.channel,
                rssi: frame.rssi,
                lqi: frame.lqi,
                timestamp_us: frame.timestamp_us,
                acked_frame_pending,
            },
        );
    }
}

struct CloseStreamsOnDrop<'a>(&'a Streams);

impl Drop for CloseStreamsOnDrop<'_> {
    fn drop(&mut self) {
        self.0.close();
    }
}

pub struct SpinelPhy<R: Runtime> {
    client: SpinelClient<R>,
    home_channel: Mutex<u8>,
    streams: Arc<Streams>,
}

impl<R: Runtime> Default for SpinelPhy<R> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: Runtime> SpinelPhy<R> {
    pub fn new() -> Self {
        let streams = Arc::new(Streams {
            rx: new_slot(),
            reset: new_slot(),
            energy: Queue::new("energy scan results", 8),
        });
        let client_streams = Arc::clone(&streams);

        Self {
            client: SpinelClient::new(Box::new(move |event, value| {
                client_streams.deliver(event, value);
            })),
            home_channel: Mutex::new(11),
            streams,
        }
    }

    /// Drive the RCP link over its transport. Returns only when the transport fails;
    /// nothing else on this PHY makes progress unless this is running. Runs once per
    /// PHY: when it ends, returned or dropped, every stream ends too.
    pub async fn run<Rd: Read, Wr: Write>(&self, reader: Rd, writer: Wr) -> RadioError {
        let _closing = CloseStreamsOnDrop(&self.streams);
        self.run_link(reader, writer).await
    }

    /// Like [`Self::run`], but the streams stay open when it ends, so it can be called
    /// again with a new link. That run resets the radio, and the reset is delivered on
    /// the reset stream, so the radio gets reconfigured.
    pub async fn run_link<Rd: Read, Wr: Write>(&self, reader: Rd, writer: Wr) -> RadioError {
        map_err(self.client.run(reader, writer).await)
    }

    /// Make [`Self::run_link`] return once the radio stops answering, instead of
    /// reporting a reset. Off by default.
    pub fn set_close_when_unresponsive(&self, close: bool) {
        self.client.set_close_when_unresponsive(close);
    }

    /// Whether the radio sent anything over the current link, or the last one.
    pub fn rcp_answered(&self) -> bool {
        self.client.rcp_answered()
    }
}

/// Exclusive radio access over the Spinel client.
pub struct SpinelExclusive<'a, R: Runtime> {
    phy: &'a SpinelPhy<R>,
    guard: SpinelRadioGuard<'a, R>,
}

impl<R: Runtime> ExclusiveRadio for SpinelExclusive<'_, R> {
    async fn set_channel(&self, channel: u8) -> Result<(), RadioError> {
        let (response, value) =
            set_spinel_prop(&self.phy.client, SpinelPropertyId::PhyChan, &[channel]).await?;
        if response != SpinelPropertyId::PhyChan {
            return Err(RadioError::Rejected(format!(
                "channel change to {channel} rejected: {response:?}={value:02X?}"
            )));
        }
        *self.phy.home_channel.lock() = channel;
        Ok(())
    }

    async fn transmit(&self, frame: TxFrame) -> Result<TxResult, RadioError> {
        let home = *self.phy.home_channel.lock();
        let spinel_frame = tx_frame_to_spinel(frame, home);
        let status = self
            .guard
            .transmit_frame(&spinel_frame)
            .await
            .map_err(map_err)?;
        Ok(map_status(status))
    }
}

fn map_err(err: SpinelError) -> RadioError {
    match err {
        SpinelError::Timeout => RadioError::Timeout,
        SpinelError::TransportClosed | SpinelError::CancelledByReset => RadioError::TransportClosed,
        other => RadioError::Other(other.to_string()),
    }
}

const fn map_status(status: SpinelStatus) -> TxResult {
    match status {
        SpinelStatus::Ok => TxResult::Acked,
        SpinelStatus::NoAck => TxResult::NoAck,
        SpinelStatus::CcaFailure => TxResult::ChannelAccessFailure,
        SpinelStatus::StackNativeAbort => TxResult::Aborted,
        _ => TxResult::Failed,
    }
}

async fn set_spinel_prop<R: Runtime>(
    client: &SpinelClient<R>,
    id: SpinelPropertyId,
    value: &[u8],
) -> Result<(SpinelPropertyId, Vec<u8>), RadioError> {
    client.prop_value_set(id, value).await.map_err(map_err)
}

async fn write_frame_pending<R: Runtime>(
    client: &SpinelClient<R>,
    short: &[Nwk],
    extended: &[Eui64],
) -> Result<(), RadioError> {
    // TODO: send only the changes with PROP_VALUE_INSERT/REMOVE. The RCP handles a set
    // by clearing the table and adding each entry again. A poll ACKed in between gets
    // frame-pending=0 even if its entry did not change.
    client
        .prop_value_set_with(SpinelPropertyId::MacSrcMatchShortAddresses, |value| {
            for nwk in short {
                value.extend(nwk.to_bytes());
            }
        })
        .await
        .map_err(map_err)?;

    client
        .prop_value_set_with(SpinelPropertyId::MacSrcMatchExtendedAddresses, |value| {
            for eui64 in extended {
                value.extend(eui64.to_be_bytes());
            }
        })
        .await
        .map_err(map_err)?;
    Ok(())
}

async fn apply_config<R: Runtime>(
    client: &SpinelClient<R>,
    config: &RadioConfig,
) -> Result<(), RadioError> {
    set_spinel_prop(client, SpinelPropertyId::PhyEnabled, &[1]).await?;
    set_spinel_prop(client, SpinelPropertyId::PhyChan, &[config.channel]).await?;

    let promiscuous = if config.promiscuous {
        SpinelMacPromiscuousMode::Full
    } else {
        SpinelMacPromiscuousMode::Off
    };
    set_spinel_prop(
        client,
        SpinelPropertyId::MacPromiscuousMode,
        &[promiscuous as u8],
    )
    .await?;

    set_spinel_prop(
        client,
        SpinelPropertyId::Mac154Laddr,
        &config.extended_address.to_be_bytes(),
    )
    .await?;
    set_spinel_prop(
        client,
        SpinelPropertyId::Mac154Saddr,
        &config.short_address.to_bytes(),
    )
    .await?;
    set_spinel_prop(
        client,
        SpinelPropertyId::Mac154Panid,
        &config.pan_id.to_bytes(),
    )
    .await?;
    set_spinel_prop(
        client,
        SpinelPropertyId::MacRxOnWhenIdleMode,
        &[config.rx_on_when_idle as u8],
    )
    .await?;
    set_spinel_prop(client, SpinelPropertyId::MacRawStreamEnabled, &[1]).await?;
    set_spinel_prop(client, SpinelPropertyId::MacSrcMatchEnabled, &[1]).await?;
    write_frame_pending(
        client,
        &config.frame_pending_short,
        &config.frame_pending_extended,
    )
    .await
}

fn tx_frame_to_spinel(frame: TxFrame, channel: u8) -> SpinelTxFrame {
    // The RCP's frame length must include the FCS.
    let mut psdu = frame.psdu;
    let fcs = Ieee802154Frame::<Msdu>::compute_fcs(&psdu).to_le_bytes();
    psdu.extend_from_slice(&fcs)
        .expect("the driver leaves room for the FCS");

    let tx_channel = frame.channel.unwrap_or(channel);

    // The fields are positional, so the receive channel needs the delay fields before
    // it. OT receives on the transmit channel after an off-channel frame unless told
    // otherwise; zero delay fields mean an untimed transmit.
    let (tx_delay, tx_delay_base_time, rx_channel_after_tx) = match frame.tx_at {
        Some(tx_at) => (
            Some(tx_at.delay_us),
            Some(tx_at.base_us as u32),
            Some(channel),
        ),
        None if tx_channel != channel => (Some(0), Some(0), Some(channel)),
        None => (None, None, None),
    };

    SpinelTxFrame {
        psdu,
        channel: Some(tx_channel),
        max_csma_backoffs: Some(frame.max_csma_backoffs),
        max_frame_retries: Some(frame.max_frame_retries),
        enable_csma_ca: Some(frame.csma_ca),
        is_header_updated: Some(true),
        is_a_retransmit: Some(false),
        is_security_processed: Some(frame.security_processed),
        tx_delay,
        tx_delay_base_time,
        rx_channel_after_tx,
        tx_power: None,
    }
}

impl<R: Runtime> RadioPhy for SpinelPhy<R> {
    type Exclusive<'a> = SpinelExclusive<'a, R>;
    type RxStream = QueueRx<RxFrame>;
    type ResetStream = QueueRx<ResetEvent>;

    async fn reset(&self) -> Result<(), RadioError> {
        self.client.send_reset(SpinelResetReason::Stack);
        Ok(())
    }

    async fn reconfigure(&self, config: &RadioConfig) -> Result<(), RadioError> {
        let _radio = self.client.lock_radio().await;
        apply_config(&self.client, config).await?;
        *self.home_channel.lock() = config.channel;
        Ok(())
    }

    async fn lock(&self) -> SpinelExclusive<'_, R> {
        let guard = self.client.lock_radio().await;
        SpinelExclusive { phy: self, guard }
    }

    async fn hw_eui64(&self) -> Result<Eui64, RadioError> {
        self.client.get_hw_address().await.map_err(map_err)
    }

    async fn set_tx_power(&self, dbm: i8) -> Result<(), RadioError> {
        let (response, value) =
            set_spinel_prop(&self.client, SpinelPropertyId::PhyTxPower, &[dbm as u8]).await?;
        if response != SpinelPropertyId::PhyTxPower {
            return Err(RadioError::Rejected(format!(
                "transmit power {dbm} dBm rejected: {response:?}={value:02X?}"
            )));
        }
        Ok(())
    }

    async fn set_frame_pending_table(
        &self,
        short: &[Nwk],
        extended: &[Eui64],
    ) -> Result<(), RadioError> {
        write_frame_pending(&self.client, short, extended).await
    }

    async fn transmit(&self, frame: TxFrame) -> Result<TxResult, RadioError> {
        // The frame carries the channel to return to. Whoever holds the radio may still
        // change that channel, so build the frame only once we have the radio
        self.lock().await.transmit(frame).await
    }

    async fn energy_detect(&self, channel: u8, duration: Duration) -> Result<i8, RadioError> {
        let scan_period_ms = u16::try_from(duration.as_millis()).unwrap_or(u16::MAX);

        let max_rssi = {
            // Lock the radio for the duration of the energy detect scan
            let _radio = self.client.lock_radio().await;
            self.streams.energy.clear();

            set_spinel_prop(&self.client, SpinelPropertyId::MacScanMask, &[channel]).await?;
            set_spinel_prop(
                &self.client,
                SpinelPropertyId::MacScanPeriod,
                &scan_period_ms.to_le_bytes(),
            )
            .await?;

            let (response, value) = set_spinel_prop(
                &self.client,
                SpinelPropertyId::MacScanState,
                &[SpinelMacScanState::Energy as u8],
            )
            .await?;
            if response != SpinelPropertyId::MacScanState {
                return Err(RadioError::Rejected(format!(
                    "energy scan of channel {channel} rejected: {response:?}={value:02X?}"
                )));
            }

            let update = R::timeout(
                duration + ENERGY_SCAN_RESULT_TIMEOUT,
                self.streams.energy.recv(),
            )
            .await
            .map_err(|_| RadioError::Timeout)?
            .ok_or(RadioError::TransportClosed)?;

            let [scanned_channel, max_rssi] = update.value[..] else {
                return Err(RadioError::Other(format!(
                    "malformed energy scan result: {:02X?}",
                    update.value
                )));
            };

            if scanned_channel != channel {
                return Err(RadioError::Other(format!(
                    "energy scan result for wrong channel: {scanned_channel} != {channel}"
                )));
            }

            max_rssi as i8
        };

        let home = *self.home_channel.lock();
        set_spinel_prop(&self.client, SpinelPropertyId::PhyChan, &[home]).await?;
        Ok(max_rssi)
    }

    fn subscribe_rx(&self) -> QueueRx<RxFrame> {
        subscribe(&self.streams.rx, "received frames", 32)
    }

    fn subscribe_reset(&self) -> QueueRx<ResetEvent> {
        subscribe(&self.streams.reset, "reset events", 8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::future::Future;
    use embedded_io_adapters::tokio_1::FromTokio;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use ziggurat_ieee_802154::Psdu;
    use ziggurat_runtime::runtime::TokioRuntime;
    use ziggurat_spinel::{HdlcLiteFrame, SpinelCommandId, SpinelFrame, SpinelProtocol};

    const HOME_CHANNEL: u8 = 15;
    const SCAN_CHANNEL: u8 = 20;
    const NEW_CHANNEL: u8 = 25;

    #[test]
    fn test_full_queue_counts_what_it_drops() {
        let queue = Queue::new("items", 2);
        for item in 0..5 {
            queue.push(item);
        }

        let state = queue.state.lock();
        assert_eq!(state.items, [0, 1]);
        assert_eq!(state.dropped, 3);
    }

    /// Accept every property write, and follow the receive channel of an OpenThread RCP
    /// that is already receiving: the one last set, or the one the last transmit
    /// switched to.
    async fn run_rcp(mut link: DuplexStream, rx_channel: &Mutex<u8>) {
        let mut protocol = SpinelProtocol::new();
        let mut buffer = [0; 256];

        loop {
            let n = link.read(&mut buffer).await.unwrap();
            for frame in protocol.parse_frames_from_bytes(&buffer[..n]) {
                let mut property = SpinelFramePropValueIs::from_bytes(&frame.payload).unwrap();
                match property.property_id {
                    SpinelPropertyId::PhyChan => *rx_channel.lock() = property.value[0],
                    SpinelPropertyId::StreamRaw => {
                        let psdu_len = u16::from_le_bytes([property.value[0], property.value[1]]);
                        let metadata = &property.value[2 + usize::from(psdu_len)..];
                        // The channel to receive on after the transmit follows the transmit
                        // channel, six one-byte fields and two delay fields
                        *rx_channel.lock() = *metadata.get(15).unwrap_or(&metadata[0]);

                        property = SpinelFramePropValueIs {
                            property_id: SpinelPropertyId::LastStatus,
                            value: [SpinelStatus::Ok as u8].to_vec(),
                        };
                    }
                    _ => {}
                }

                let data = SpinelFrame {
                    command_id: SpinelCommandId::PropValueIs,
                    payload: property.to_bytes(),
                    ..frame
                }
                .to_bytes();
                link.write_all(&HdlcLiteFrame { data }.to_bytes_with_flags())
                    .await
                    .unwrap();
            }
        }
    }

    /// Run `test` with a PHY linked to an RCP, and return the channel the RCP receives on
    /// afterwards.
    async fn rx_channel_after<Fut: Future<Output = ()>>(
        test: impl FnOnce(Arc<SpinelPhy<TokioRuntime>>) -> Fut,
    ) -> u8 {
        let phy = Arc::new(SpinelPhy::new());
        let rx_channel = Mutex::new(0);
        let (host, rcp) = tokio::io::duplex(1024);
        let (reader, writer) = tokio::io::split(host);

        tokio::select! {
            error = phy.run(FromTokio::new(reader), FromTokio::new(writer)) => panic!("{error}"),
            () = run_rcp(rcp, &rx_channel) => {}
            () = test(phy.clone()) => {}
        }

        rx_channel.into_inner()
    }

    fn frame(channel: u8) -> TxFrame {
        TxFrame {
            psdu: Psdu::from_slice(&[0x01, 0x08, 0x2A]).unwrap(),
            channel: Some(channel),
            csma_ca: true,
            max_frame_retries: 3,
            max_csma_backoffs: 4,
            security_processed: true,
            tx_at: None,
        }
    }

    #[tokio::test]
    async fn test_transmit_waiting_for_a_scan_returns_to_the_home_channel() {
        let rx_channel = rx_channel_after(|phy| async move {
            let radio = phy.lock().await;
            radio.set_channel(SCAN_CHANNEL).await.unwrap();

            // The transmit is polled first, so it waits before the scan ends
            let mut transmit = core::pin::pin!(phy.transmit(frame(HOME_CHANNEL)));
            tokio::select! {
                biased;
                _ = &mut transmit => panic!("the scan holds the radio"),
                result = radio.set_channel(HOME_CHANNEL) => result.unwrap(),
            }
            drop(radio);

            assert_eq!(transmit.await.unwrap(), TxResult::Acked);
        })
        .await;

        assert_eq!(rx_channel, HOME_CHANNEL);
    }

    #[tokio::test]
    async fn test_transmit_waiting_for_a_channel_change_stays_on_the_new_channel() {
        let rx_channel = rx_channel_after(|phy| async move {
            let radio = phy.lock().await;
            radio.set_channel(HOME_CHANNEL).await.unwrap();

            // The driver already sends on the new channel while the radio still changes
            let mut transmit = core::pin::pin!(phy.transmit(frame(NEW_CHANNEL)));
            tokio::select! {
                biased;
                _ = &mut transmit => panic!("the channel change holds the radio"),
                result = radio.set_channel(NEW_CHANNEL) => result.unwrap(),
            }
            drop(radio);

            assert_eq!(transmit.await.unwrap(), TxResult::Acked);
        })
        .await;

        assert_eq!(rx_channel, NEW_CHANNEL);
    }
}
