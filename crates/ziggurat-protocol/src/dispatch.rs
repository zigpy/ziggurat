//! The request dispatcher: it routes each inbound request to the live `ZigbeeStack` and
//! queues the replies, streamed events and notifications on the [`App`]'s [`Outbound`].
//!
//! What the node running the dispatcher provides (the runtime, board hooks such as the
//! hardware EUI-64, and the application the stack serves) enters through [`Platform`];
//! the transport feeds [`App::handle_frame`] and drains [`App::outbound`].

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::pin;
use core::time::Duration;

use futures::future::{join, select, Either};
use ziggurat_driver::runtime::{Runtime, Spawn};
use ziggurat_driver::sync::{Mutex, Notify};
use ziggurat_driver::zigbee_stack::{SendHandle, ShutDown, Tunables, ZigbeeStack};
use ziggurat_ieee_802154::types::{Eui64, Nwk, PanId};
use ziggurat_phy::{RadioConfig, RadioError, RadioPhy, Receiver};
use ziggurat_zigbee::zcl::application::Application;

use crate::bridge;
use crate::outbound::Outbound;
use crate::send_tracker::{ConfirmKind, SendTracker};
use crate::version_string;
use crate::wire::{
    CapturedPacketPayload, ChannelPayload, ConfigurePayload, EnergyResultPayload, Error, Event,
    FirmwareInfoPayload, FrameType, Header, HelloPayload, HwAddressPayload, LastResetPayload,
    Notification, NwkUpdateIdPayload, PermitJoinsPayload, ProvisionalKeyPayload, Request,
    RequestCommand, RequestId, ResetPayload, Response, ScanCountPayload, ScanRequestPayload,
    Status, PROTOCOL_VERSION,
};

/// What the node running the dispatcher provides: the runtime, its board hooks, and
/// the application the stack serves.
pub trait Platform: Send + Sync {
    /// The runtime the stack runs on. Each stack gets a clone of the [`App`]'s spawner.
    type Runtime: Runtime<Spawner: Clone>;

    /// The factory-programmed EUI-64, used as the coordinator IEEE address.
    fn hw_eui64(&self) -> impl Future<Output = Eui64> + Send;

    /// The platform field of the version string, e.g. `EFR32`.
    fn platform_info(&self) -> &'static str;

    /// The hard `reset` request, after it has done what a soft reset does. An MCU
    /// reboots and never returns: the transport drops and the client reconnects. A host
    /// resets the radio and returns; a running stack reprograms it.
    fn hard_reset(&self) -> impl Future<Output = Result<(), RadioError>> + Send;

    /// RX diagnostics: (total frames, frames dropped on a full queue) since boot.
    fn rx_counters(&self) -> (usize, usize) {
        (0, 0)
    }

    /// The ZCL endpoints the stack serves, fixed at build time.
    fn application(&self) -> Application;
}

type Stack<P, N> = Arc<ZigbeeStack<P, <N as Platform>::Runtime>>;
type Spawner<N> = <<N as Platform>::Runtime as Runtime>::Spawner;

/// The stack's phase: `configure` -> `load_*` -> `start_network`.
enum StackState<P: RadioPhy, N: Platform> {
    Unconfigured,
    /// Configured but not started: the `load_*` window.
    Configured(Stack<P, N>),
    Running(Stack<P, N>),
}

/// A running packet capture.
struct Capture {
    stop: Arc<Notify>,
    /// Notified once the capture task has returned.
    done: Arc<Notify>,
}

/// The dispatcher's state, owned by the task that feeds it requests.
pub struct App<P: RadioPhy, N: Platform> {
    phy: Arc<P>,
    spawner: Spawner<N>,
    platform: N,
    stack: StackState<P, N>,
    capture: Option<Capture>,
    /// Shared between the dispatcher and the confirm reactor. There is one client, so
    /// one tracker.
    sends: Arc<Mutex<SendTracker>>,
    outbound: Arc<Outbound>,
}

impl<P: RadioPhy, N: Platform> App<P, N> {
    pub fn new(phy: Arc<P>, spawner: Spawner<N>, platform: N) -> Self {
        Self {
            phy,
            spawner,
            platform,
            stack: StackState::Unconfigured,
            capture: None,
            sends: Arc::new(Mutex::new(SendTracker::new(Arc::new(Notify::new())))),
            outbound: Arc::new(Outbound::new()),
        }
    }

    /// The frames bound for the client, for the transport to drain.
    pub fn outbound(&self) -> Arc<Outbound> {
        self.outbound.clone()
    }

    /// The `hello` notification, saying whether a stack is configured.
    fn hello(&self) -> Vec<u8> {
        Notification::Hello(HelloPayload {
            protocol_version: PROTOCOL_VERSION,
            configured: !matches!(self.stack, StackState::Unconfigured),
        })
        .frame()
        .expect("a hello always fits")
    }

    /// The unsolicited hello, sent once at startup.
    pub fn emit_hello(&self) {
        self.outbound.push(self.hello());
    }

    /// Start a session for a newly connected client. Stops the previous client's
    /// capture, drops the frames queued and the sends tracked for it, and returns the
    /// hello that the new client must receive before any queued frame.
    pub async fn new_session(&mut self) -> Vec<u8> {
        self.stop_capture().await;
        self.outbound.clear();
        let mut sends = self.sends.lock();
        *sends = SendTracker::new(sends.wake());
        drop(sends);

        self.hello()
    }

    /// The unsolicited last-reset diagnostic, sent once after `hello` when the
    /// previous reset was abnormal (a fault or a panic). The message is truncated so
    /// the frame always fits.
    pub fn emit_last_reset(&self, message: &str) {
        let message = &message.as_bytes()[..message.len().min(255)];
        let frame = Notification::LastReset(LastResetPayload {
            message: message.to_vec(),
        })
        .frame();
        if let Some(frame) = frame {
            self.outbound.push(frame);
        }
    }

    /// Dispatch one inbound frame; every path emits exactly one response or error,
    /// preceded by any streamed events.
    pub async fn handle_frame(&mut self, bytes: &[u8]) {
        let Some((header, consumed)) = Header::parse(bytes) else {
            tracing::warn!("Inbound frame is shorter than a header");
            return;
        };
        let payload = &bytes[consumed..];
        let request_id = header.request_id;

        if header.frame_type != FrameType::Request {
            tracing::warn!("Inbound frame is not a request");
            self.outbound
                .send(Error::from(Status::InvalidRequest).frame(header.command, request_id))
                .await;
            return;
        }

        let request = RequestCommand::try_from(header.command)
            .map_err(|_| Error::from(Status::UnknownCommand))
            .and_then(|command| Request::parse(command, payload));

        let reply = match request {
            Ok(request) => self.dispatch(request_id, request).await,
            Err(e) => Err(e),
        };

        let frame = match reply {
            Ok(response) => response.frame(header.command, request_id),
            Err(e) => e.frame(header.command, request_id),
        };
        self.outbound.send(frame).await;
    }

    async fn dispatch(
        &mut self,
        request_id: RequestId,
        request: Request,
    ) -> Result<Response, Error> {
        match request {
            Request::Reset(payload) => self.handle_reset(payload).await,
            Request::GetFirmwareInfo => Ok(Response::FirmwareInfo(FirmwareInfoPayload {
                protocol_version: PROTOCOL_VERSION,
                version: version_string(self.platform.platform_info()).into_bytes(),
            })),
            Request::GetHwAddress => Ok(Response::HwAddress(HwAddressPayload {
                ieee: self.platform.hw_eui64().await,
            })),
            Request::Shutdown => self.handle_shutdown().await,
            Request::Configure(payload) => self.handle_configure(payload).await,
            Request::LoadKeyTable(payload) => {
                bridge::apply_key_table(&**self.loadable()?, payload);
                Ok(Response::Empty)
            }
            Request::LoadChildren(payload) => {
                bridge::apply_children(&**self.loadable()?, payload);
                Ok(Response::Empty)
            }
            Request::LoadAddressCache(payload) => {
                bridge::apply_address_cache(&**self.loadable()?, payload);
                Ok(Response::Empty)
            }
            Request::LoadRouteTable(payload) => {
                bridge::apply_route_table(&**self.loadable()?, payload);
                Ok(Response::Empty)
            }
            Request::LoadSourceRoutes(payload) => {
                bridge::apply_source_routes(&**self.loadable()?, payload);
                Ok(Response::Empty)
            }
            Request::StartNetwork => self.handle_start_network().await,
            Request::GetNetworkInfo => Ok(Response::NetworkInfo(bridge::network_info_payload(
                &**self.configured()?,
                matches!(self.stack, StackState::Running(_)),
            ))),
            Request::ScanKeyTable => {
                self.scan_table(request_id, |stack| {
                    bridge::key_entries(stack)
                        .into_iter()
                        .map(Event::KeyEntry)
                        .collect()
                })
                .await
            }
            Request::ScanChildren => {
                self.scan_table(request_id, |stack| {
                    bridge::child_entries(stack)
                        .into_iter()
                        .map(Event::Child)
                        .collect()
                })
                .await
            }
            Request::ScanAddressCache => {
                self.scan_table(request_id, |stack| {
                    bridge::address_entries(stack)
                        .into_iter()
                        .map(Event::Address)
                        .collect()
                })
                .await
            }
            Request::ScanRouteTable => {
                self.scan_table(request_id, |stack| {
                    bridge::route_entries(stack)
                        .into_iter()
                        .map(Event::Route)
                        .collect()
                })
                .await
            }
            Request::SendUnicast(payload) => {
                let ((handle, confirm_kind), result) =
                    bridge::send_unicast(&**self.running()?, payload)?;
                self.track_send(request_id, handle, confirm_kind);
                Ok(Response::SendUnicastResult(result))
            }
            Request::SendBroadcast(payload) => {
                let (handle, confirm_kind) = bridge::send_broadcast(&**self.running()?, payload)?;
                self.track_send(request_id, handle, confirm_kind);
                Ok(Response::Empty)
            }
            Request::SendGroupcast(payload) => {
                let (handle, confirm_kind) = bridge::send_groupcast(&**self.running()?, payload)?;
                self.track_send(request_id, handle, confirm_kind);
                Ok(Response::Empty)
            }
            Request::SendGpdf(payload) => {
                let (handle, confirm_kind) = bridge::send_gpdf(&**self.running()?, payload)?;
                self.track_send(request_id, handle, confirm_kind);
                Ok(Response::Empty)
            }
            Request::PermitJoins(payload) => self.handle_permit_joins(payload),
            Request::SetChannel(payload) => self.handle_set_channel(payload).await,
            Request::SetNwkUpdateId(payload) => self.handle_set_nwk_update_id(payload),
            Request::SetProvisionalKey(payload) => self.handle_set_provisional_key(payload),
            Request::EnergyScan(payload) => self.handle_energy_scan(request_id, payload).await,
            Request::NetworkScan(payload) => self.handle_network_scan(request_id, payload).await,
            Request::PacketCapture(payload) => {
                self.handle_packet_capture(request_id, payload).await
            }
            Request::PacketCaptureChannel(payload) => {
                self.handle_packet_capture_channel(payload).await
            }
            Request::SetTunable(payload) => {
                bridge::set_tunable(&**self.configured()?, &payload)?;
                Ok(Response::Empty)
            }
            Request::AddEndpoint(payload) => {
                bridge::add_endpoint(&**self.configured()?, payload)?;
                Ok(Response::Empty)
            }
            Request::SetManufacturerCodes(payload) => {
                bridge::set_manufacturer_codes(&**self.configured()?, payload)?;
                Ok(Response::Empty)
            }
            Request::SetConcentrator(payload) => {
                self.configured()?.set_concentrator(payload.enabled);
                Ok(Response::Empty)
            }
            Request::CancelRequest(payload) => {
                let stack = self.running()?;
                let result = bridge::cancel_request(&**stack, &mut self.sends.lock(), &payload);
                Ok(Response::CancelResult(result))
            }
        }
    }

    // -- guards ------------------------------------------------------------------------

    /// The stack, in any state after `configure`.
    fn configured(&self) -> Result<&Stack<P, N>, Error> {
        match &self.stack {
            StackState::Configured(stack) | StackState::Running(stack) => Ok(stack),
            StackState::Unconfigured => Err(Status::NotConfigured.into()),
        }
    }

    /// The stack, if it is in the load window (configured but not started).
    fn loadable(&self) -> Result<&Stack<P, N>, Error> {
        match &self.stack {
            StackState::Configured(stack) => Ok(stack),
            StackState::Running(_) => Err(Status::AlreadyStarted.into()),
            StackState::Unconfigured => Err(Status::NotConfigured.into()),
        }
    }

    /// The stack, if it is running.
    fn running(&self) -> Result<&Stack<P, N>, Error> {
        match &self.stack {
            StackState::Running(stack) => Ok(stack),
            StackState::Configured(_) => Err(Status::NotStarted.into()),
            StackState::Unconfigured => Err(Status::NotConfigured.into()),
        }
    }

    // -- sends -------------------------------------------------------------------------

    /// Begin tracking a send and nudge the confirm reactor.
    fn track_send(&self, id: RequestId, handle: SendHandle, confirm_kind: ConfirmKind) {
        let wake = {
            let mut tracker = self.sends.lock();
            tracker.insert(id, handle, confirm_kind);
            tracker.wake()
        };
        wake.notify_one();
    }

    async fn send_event(&self, request_id: RequestId, event: Event) {
        if let Some(frame) = event.frame(request_id) {
            self.outbound.send(frame).await;
        }
    }

    // -- handlers ----------------------------------------------------------------------

    /// Soft reset stops transient radio activity; a hard reset then resets the platform.
    async fn handle_reset(&mut self, request: ResetPayload) -> Result<Response, Error> {
        self.stop_capture().await;

        if request.hard {
            if let Err(e) = self.platform.hard_reset().await {
                tracing::warn!("Hard reset failed: {e}");
                return Err(Status::RadioError.into());
            }
        }

        Ok(Response::Empty)
    }

    /// Shut down any configured or running stack, leaving none.
    async fn shut_down_stack(&mut self) {
        match core::mem::replace(&mut self.stack, StackState::Unconfigured) {
            StackState::Configured(stack) | StackState::Running(stack) => stack.shutdown().await,
            StackState::Unconfigured => {}
        }
    }

    /// Tear the stack fully down.
    async fn handle_shutdown(&mut self) -> Result<Response, Error> {
        self.stop_capture().await;
        self.shut_down_stack().await;

        // Clear the source-match table
        if let Err(e) = self.phy.set_frame_pending_table(&[], &[]).await {
            tracing::warn!("Failed to clear the frame-pending table: {e}");
            return Err(Status::RadioError.into());
        }

        Ok(Response::Empty)
    }

    async fn handle_configure(&mut self, request: ConfigurePayload) -> Result<Response, Error> {
        // The new stack takes the radio's receive stream from the capture
        self.stop_capture().await;
        self.shut_down_stack().await;

        let stack = ZigbeeStack::new(
            self.phy.clone(),
            bridge::network_config(&request),
            self.platform.application(),
            Tunables::default(),
            self.spawner.clone(),
        );
        stack
            .state
            .core
            .lock()
            .aib
            .aps_security
            .restore_outgoing_frame_counter(request.state.aps_frame_counter);
        stack.set_concentrator(request.source_routing);
        if let Err(e) = stack.set_tx_power(request.state.tx_power).await {
            tracing::warn!("Failed to set the transmit power: {e}");
            return Err(Status::RadioError.into());
        }
        self.stack = StackState::Configured(stack);

        Ok(Response::Empty)
    }

    async fn handle_start_network(&mut self) -> Result<Response, Error> {
        let stack = self.loadable()?.clone();

        if let Err(e) = stack.start_network().await {
            tracing::warn!("Network start failed: {e}");
            return Err(Status::NetworkStartFailed.into());
        }

        if let Err(e) = self.spawn_stack_pumps(&stack) {
            tracing::warn!("Network start failed: {e}");
            return Err(Status::NetworkStartFailed.into());
        }
        self.stack = StackState::Running(stack);
        Ok(Response::Empty)
    }

    /// Start the receive loop, the notifier, and the send-confirm reactor for a
    /// freshly-started stack.
    fn spawn_stack_pumps(&self, stack: &Stack<P, N>) -> Result<(), ShutDown> {
        stack.spawn_tracked(|arc_self| async move {
            arc_self.run().await;
        })?;

        let outbound = self.outbound.clone();
        stack.spawn_notifier(move |notification| {
            if let Some(frame) = bridge::notification_frame(&notification) {
                outbound.push(frame);
            }
        });

        // Reset the tracker with a fresh wake for this stack, dropping any stale entries
        // from a previous one; the old stack's reactor was cancelled with it. The dispatch
        // path holds the same tracker, so it sees the reset one.
        let wake = Arc::new(Notify::new());
        *self.sends.lock() = SendTracker::new(wake.clone());
        let sends = self.sends.clone();
        let outbound = self.outbound.clone();
        stack.spawn_tracked(|_arc_self| async move {
            loop {
                wake.notified().await;
                loop {
                    let notification = sends.lock().next_confirm();
                    let Some(notification) = notification else {
                        break;
                    };
                    if let Some(frame) = notification.frame() {
                        outbound.push(frame);
                    }
                }
            }
        })
    }

    /// Stream one table scan: snapshot under the core lock, then stream outside it
    /// (the awaiting sends must not hold the mutex), then respond with the count.
    async fn scan_table(
        &self,
        request_id: RequestId,
        snapshot: impl FnOnce(&ZigbeeStack<P, N::Runtime>) -> Vec<Event> + Send,
    ) -> Result<Response, Error> {
        let stack = self.configured()?;

        let events = snapshot(stack);
        let count = events.len() as u16;
        for event in events {
            self.send_event(request_id, event).await;
        }

        Ok(Response::ScanCount(ScanCountPayload { count }))
    }

    fn handle_permit_joins(&self, request: PermitJoinsPayload) -> Result<Response, Error> {
        let stack = self.running()?;

        stack.permit_joins(u64::from(request.duration), request.accept_direct_joins);
        Ok(Response::Empty)
    }

    async fn handle_set_channel(&self, request: ChannelPayload) -> Result<Response, Error> {
        let stack = self.running()?.clone();

        match stack.set_channel(request.channel).await {
            Ok(()) => Ok(Response::Empty),
            Err(e) => {
                tracing::warn!("set_channel failed: {e}");
                Err(Status::RadioError.into())
            }
        }
    }

    fn handle_set_nwk_update_id(&self, request: NwkUpdateIdPayload) -> Result<Response, Error> {
        let stack = self.running()?;

        stack.set_nwk_update_id(request.nwk_update_id);
        Ok(Response::Empty)
    }

    fn handle_set_provisional_key(
        &self,
        request: ProvisionalKeyPayload,
    ) -> Result<Response, Error> {
        let stack = self.running()?;

        stack.set_provisional_key(request.ieee, request.key);
        Ok(Response::Empty)
    }

    async fn handle_energy_scan(
        &self,
        request_id: RequestId,
        request: ScanRequestPayload,
    ) -> Result<Response, Error> {
        let duration = Duration::from_millis(u64::from(request.duration_per_channel_ms));
        for channel in request.channels {
            match self.phy.energy_detect(channel, duration).await {
                Ok(rssi) => {
                    self.send_event(
                        request_id,
                        Event::EnergyResult(EnergyResultPayload { channel, rssi }),
                    )
                    .await;
                }
                Err(e) => {
                    tracing::warn!("Energy scan failed: {e}");
                    return Err(Status::ScanFailed.into());
                }
            }
        }

        Ok(Response::Empty)
    }

    async fn handle_network_scan(
        &self,
        request_id: RequestId,
        request: ScanRequestPayload,
    ) -> Result<Response, Error> {
        let stack = self.running()?.clone();

        let Some(_scan) = stack.begin_network_scan() else {
            tracing::warn!("Network scan refused: another scan is running");
            return Err(Status::ScanFailed.into());
        };
        let duration = Duration::from_millis(u64::from(request.duration_per_channel_ms));

        // Stream the beacons while the sweep runs. The drain ends once the sweep has
        // closed the collection window and every beacon is sent.
        let sweep = stack.run_network_scan(&request.channels, duration);
        let drain = async {
            loop {
                let batch = stack.next_scan_beacons().await;
                if batch.is_empty() {
                    break;
                }
                for beacon in batch {
                    self.send_event(request_id, Event::Beacon((&beacon).into()))
                        .await;
                }
            }
        };
        let (result, ()) = join(sweep, drain).await;

        match result {
            Ok(()) => Ok(Response::Empty),
            Err(e) => {
                tracing::warn!("Network scan failed: {e}");
                Err(Status::ScanFailed.into())
            }
        }
    }

    async fn handle_packet_capture(
        &mut self,
        request_id: RequestId,
        request: ChannelPayload,
    ) -> Result<Response, Error> {
        if let Err(e) = self.phy.reconfigure(&capture_config(request.channel)).await {
            tracing::warn!("Capture reconfigure failed: {e}");
            return Err(Status::RadioError.into());
        }

        // Already capturing: the reconfigure above retuned it; don't spawn a second task.
        if self.capture.is_none() {
            let stop = Arc::new(Notify::new());
            let done = Arc::new(Notify::new());
            self.capture = Some(Capture {
                stop: stop.clone(),
                done: done.clone(),
            });

            let phy = self.phy.clone();
            let outbound = self.outbound.clone();
            self.spawner.spawn(Box::pin(async move {
                let mut rx = phy.subscribe_rx();
                loop {
                    let received = pin!(rx.recv());
                    let stopped = pin!(stop.notified());
                    match select(received, stopped).await {
                        Either::Left((Some(frame), _)) => {
                            let event = Event::CapturedPacket(CapturedPacketPayload {
                                channel: frame.channel,
                                rssi: frame.rssi,
                                lqi: frame.lqi,
                                psdu: frame.psdu.to_vec(),
                            });
                            // Drop on a full queue: a sniffer must not block.
                            if let Some(bytes) = event.frame(request_id) {
                                outbound.push(bytes);
                            }
                        }
                        Either::Left((None, _)) | Either::Right(((), _)) => break,
                    }
                }
                done.notify_one();
            }));
        }

        Ok(Response::Empty)
    }

    /// Stop any packet capture and wait for its task to return, so that no captured
    /// packet is queued after this.
    async fn stop_capture(&mut self) {
        if let Some(capture) = self.capture.take() {
            capture.stop.notify_one();
            capture.done.notified().await;
        }
    }

    async fn handle_packet_capture_channel(
        &self,
        request: ChannelPayload,
    ) -> Result<Response, Error> {
        match self.phy.reconfigure(&capture_config(request.channel)).await {
            Ok(()) => Ok(Response::Empty),
            Err(e) => {
                tracing::warn!("Capture reconfigure failed: {e}");
                Err(Status::RadioError.into())
            }
        }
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
