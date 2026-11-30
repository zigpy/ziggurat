mod reconnect;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::{Parser, ValueEnum};
use embedded_io_adapters::tokio_1::FromTokio;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::{Mutex as AsyncMutex, broadcast, mpsc};
use tokio::task::JoinHandle;
use tokio_serial::{FlowControl, SerialPortBuilderExt};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tracing::Instrument;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::time::ChronoLocal;
use tracing_subscriber::prelude::*;
use tracing_subscriber::{EnvFilter, fmt};

use ziggurat_driver::runtime::{TokioRuntime, TokioSpawner};
use ziggurat_driver::zigbee_stack::{SendHandle, Tunables, ZigbeeNotification, ZigbeeStack};
use ziggurat_driver::ziggurat_ieee_802154::types::{Eui64, Nwk, PanId};
use ziggurat_phy::{RadioConfig, RadioPhy, Receiver};
use ziggurat_phy_spinel::SpinelPhy;
use ziggurat_phy_zloe::{DenyList, ZloeConfig, ZloePhy};

use ziggurat_protocol::{self as proto};
use ziggurat_zigbee::zcl::application::Application;

use reconnect::{Outage, ReconnectPolicy};

mod satellite;

/// SPIKE: every radio is wrapped in the (optionally disabled) TREL-like backbone.
pub type Phy = ZloePhy<SpinelPhy<TokioRuntime>>;
pub type Stack = ZigbeeStack<Phy, TokioRuntime>;

/// Outbound frames a connection can queue before it is considered too slow and
/// disconnected. Received frames dominate the traffic; a client that cannot keep up
/// with them is broken.
const OUTBOUND_QUEUE_DEPTH: usize = 1024;

/// The server-level notification hub buffers this many notifications for slow
/// connection forwarders before they start lagging.
const NOTIFICATION_HUB_DEPTH: usize = 1024;

/// The radio transmit power (in dBm) when not overridden by the application.
const DEFAULT_TX_POWER: i8 = 8;

/// Radio programming for promiscuous capture: receive every frame on `channel`, no PAN/
/// address filtering, no network required (dummy addresses).
const fn capture_config(channel: u8) -> RadioConfig {
    RadioConfig {
        channel,
        tx_power: DEFAULT_TX_POWER,
        short_address: Nwk(0xFFFF),
        extended_address: Eui64([0; 8]),
        pan_id: PanId(0xFFFF),
        promiscuous: true,
        rx_on_when_idle: true,
        frame_pending_short: Vec::new(),
        frame_pending_extended: Vec::new(),
    }
}

/// Log a radio-layer failure and map it to its wire error. The diagnostic stays in
/// the log (correlated by the request span); the wire carries only the status.
fn radio_error(e: impl std::fmt::Display) -> proto::Error {
    tracing::warn!("Radio error: {e}");
    proto::Status::RadioError.into()
}

/// One connection's send-confirmation machinery: a per-connection [`proto::SendTracker`]
/// and its shared wake. Confirms are per-connection (no cross-client `request_id`
/// collisions on the shared hub) and lossless (they bypass the drop-oldest notification
/// queue). Cheap to clone into each spawned request handler.
#[derive(Clone)]
struct Sends {
    tracker: Arc<Mutex<proto::SendTracker>>,
    wake: Arc<ziggurat_driver::sync::Notify>,
}

pub struct ZigguratServer {
    serial: SerialConfig,
    /// The radio transport owns the RCP link for the lifetime of the process: it is
    /// opened lazily by the first command that needs it and reopened only after it was
    /// lost (see [`run_link`]), never for a new stack, so stack replacement cannot race
    /// a straggling handle — a serial port re-open failing
    /// with `EBUSY`, or a second concurrent connection to the same TCP endpoint
    phy: AsyncMutex<Option<Arc<Phy>>>,
    stack: Mutex<Option<Arc<Stack>>>,
    trel: ZloeConfig,
    started: AtomicBool,
    notification_tx: broadcast::Sender<ZigbeeNotification>,
    notification_forwarder: Mutex<Option<JoinHandle<()>>>,
}

impl ZigguratServer {
    /// The RCP transport is not opened and the Zigbee stack is not created until a
    /// client sends a command that needs them.
    pub fn new(serial: SerialConfig, trel: ZloeConfig) -> Self {
        let (notification_tx, _) = broadcast::channel(NOTIFICATION_HUB_DEPTH);

        Self {
            serial,
            trel,
            phy: AsyncMutex::new(None),
            stack: Mutex::new(None),
            started: AtomicBool::new(false),
            notification_tx,
            notification_forwarder: Mutex::new(None),
        }
    }

    pub async fn run(self: Arc<Self>, listen_addr: &str) -> std::io::Result<()> {
        match listen_addr.strip_prefix("unix:") {
            Some(path) => self.run_unix(path).await,
            None => self.run_tcp(listen_addr).await,
        }
    }

    async fn run_tcp(self: Arc<Self>, listen_addr: &str) -> std::io::Result<()> {
        let listener = TcpListener::bind(listen_addr).await?;
        tracing::info!("Listening for WebSocket clients on {listen_addr}");

        loop {
            let (socket, addr) = listener.accept().await?;
            self.spawn_connection(socket, addr.to_string());
        }
    }

    async fn run_unix(self: Arc<Self>, path: &str) -> std::io::Result<()> {
        // A previous run's socket file would make the bind fail with AddrInUse
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }

        let listener = UnixListener::bind(path)?;
        tracing::info!("Listening for WebSocket clients on unix:{path}");

        // Peer addresses of UNIX sockets are unnamed: number the clients instead
        for client in 0u64.. {
            let (socket, _) = listener.accept().await?;
            self.spawn_connection(socket, format!("unix#{client}"));
        }

        unreachable!()
    }

    fn spawn_connection<S>(self: &Arc<Self>, socket: S, addr: String)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let server = self.clone();

        tokio::spawn(async move {
            // Health probes open a TCP connection and close it without a handshake
            let websocket = match tokio_tungstenite::accept_async(socket).await {
                Ok(websocket) => websocket,
                Err(e) => {
                    tracing::debug!("Connection {addr} closed before the WebSocket handshake: {e}");
                    return;
                }
            };

            if let Err(e) = server.handle_connection(websocket, &addr).await {
                tracing::warn!("Connection {addr} ended with error: {e}");
            }

            tracing::info!("Client {addr} disconnected");
        });
    }

    fn current_stack(&self) -> Option<Arc<Stack>> {
        self.stack.lock().unwrap().clone()
    }

    /// The process-lifetime radio transport, opening the RCP link on first use.
    pub(crate) async fn phy(&self) -> std::io::Result<Arc<Phy>> {
        let mut phy = self.phy.lock().await;

        if let Some(phy) = &*phy {
            return Ok(phy.clone());
        }

        let transport = open_transport(&self.serial).await?;
        let new_phy = Arc::new(ZloePhy::new(SpinelPhy::new(), self.trel.clone()).await?);
        new_phy
            .inner()
            .set_close_when_unresponsive(self.serial.reconnect_on_unresponsive);

        tokio::spawn(run_link(new_phy.clone(), self.serial.clone(), transport));

        *phy = Some(new_phy.clone());
        drop(phy);

        Ok(new_phy)
    }

    /// The `hello` notification sent to every client on connect, advertising whether
    /// the stack is already configured.
    fn hello_frame(&self) -> Vec<u8> {
        proto::Notification::Hello(proto::HelloPayload {
            protocol_version: proto::PROTOCOL_VERSION,
            configured: self.current_stack().is_some(),
        })
        .frame()
        .unwrap_or_default()
    }

    /// Fan hub notifications out to one connection's outbound queue until it closes.
    fn spawn_notification_forwarder(
        self: &Arc<Self>,
        outbound: mpsc::Sender<Vec<u8>>,
        addr: String,
    ) -> JoinHandle<()> {
        let mut notification_rx = self.notification_tx.subscribe();
        tokio::spawn(async move {
            loop {
                match notification_rx.recv().await {
                    Ok(event) => {
                        if let Some(frame) = proto::notification_frame(&event)
                            && outbound.send(frame).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(count)) => {
                        tracing::warn!("Client {addr} lagged {count} notifications");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        })
    }

    /// Set up one connection's [`Sends`] and spawn its confirm reactor: the task waits on
    /// the tracker's shared wake, then writes every confirm frame now owed to this
    /// connection's outbound queue.
    fn spawn_send_sweeper(&self, outbound: mpsc::Sender<Vec<u8>>) -> (Sends, JoinHandle<()>) {
        let wake = Arc::new(ziggurat_driver::sync::Notify::new());
        let tracker = Arc::new(Mutex::new(proto::SendTracker::new(wake.clone())));

        let confirm_tracker = tracker.clone();
        let confirm_wake = wake.clone();
        let task = tokio::spawn(async move {
            loop {
                confirm_wake.notified().await;
                loop {
                    // The lock is held for one call, never across the send
                    let next = confirm_tracker.lock().unwrap().next_confirm();
                    let Some(notification) = next else {
                        break;
                    };
                    let Some(frame) = notification.frame() else {
                        continue;
                    };
                    if outbound.send(frame).await.is_err() {
                        return;
                    }
                }
            }
        });

        (Sends { tracker, wake }, task)
    }

    /// Register a freshly-issued send in this connection's tracker, then self-notify so
    /// the reactor runs even if the send resolved before registration (it re-checks
    /// everything, closing the race).
    fn register_send(
        &self,
        request_id: proto::RequestId,
        sends: &Sends,
        tracked: (SendHandle, proto::ConfirmKind),
    ) {
        let (handle, confirm_kind) = tracked;
        sends
            .tracker
            .lock()
            .unwrap()
            .insert(request_id, handle, confirm_kind);
        sends.wake.notify_one();
    }

    async fn handle_connection<S>(
        self: &Arc<Self>,
        websocket: WebSocketStream<S>,
        addr: &str,
    ) -> Result<(), Box<dyn std::error::Error>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sink, mut stream) = websocket.split();

        tracing::info!("Client {addr} connected");

        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(OUTBOUND_QUEUE_DEPTH);

        // All outbound traffic (responses, events, notifications) converges on a
        // single writer task, so concurrent commands never contend on the socket. One
        // protocol frame per WebSocket binary message.
        let writer = tokio::spawn(async move {
            while let Some(frame) = outbound_rx.recv().await {
                if sink.send(Message::Binary(frame.into())).await.is_err() {
                    break;
                }
            }

            let _ = sink.close().await;
        });

        outbound_tx.send(self.hello_frame()).await?;
        let notification_forwarder =
            self.spawn_notification_forwarder(outbound_tx.clone(), addr.to_owned());
        let (sends, send_sweeper) = self.spawn_send_sweeper(outbound_tx.clone());

        while let Some(message) = stream.next().await {
            match message {
                Ok(Message::Binary(data)) => {
                    if !self.handle_frame(&data, addr, &outbound_tx, &sends).await {
                        break;
                    }
                }
                Ok(Message::Close(_)) => break,
                Ok(_) => {} // Text, pings and pongs are ignored / handled by tungstenite
                Err(e) => {
                    tracing::warn!("WebSocket error from {addr}: {e}");
                    break;
                }
            }
        }

        notification_forwarder.abort();
        send_sweeper.abort();
        drop(outbound_tx);
        let _ = writer.await;

        Ok(())
    }

    /// Serve the binary API over any byte stream (stdio, or a serial port on an
    /// eventual embedded host). Frames are COBS-encoded and zero-delimited; the
    /// dispatch and notification machinery is shared verbatim with the WebSocket
    /// transport.
    async fn handle_stream_connection<R, W>(
        self: &Arc<Self>,
        reader: R,
        mut writer: W,
        addr: &str,
    ) -> std::io::Result<()>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        tracing::info!("Client {addr} connected");

        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(OUTBOUND_QUEUE_DEPTH);

        let writer_task = tokio::spawn(async move {
            while let Some(frame) = outbound_rx.recv().await {
                let mut encoded = cobs::encode_vec(&frame);
                encoded.push(0); // frame delimiter
                if writer.write_all(&encoded).await.is_err() {
                    break;
                }
                let _ = writer.flush().await;
            }
        });

        let _ = outbound_tx.send(self.hello_frame()).await;
        let notification_forwarder =
            self.spawn_notification_forwarder(outbound_tx.clone(), addr.to_owned());
        let (sends, send_sweeper) = self.spawn_send_sweeper(outbound_tx.clone());

        let mut reader = reader;
        let mut buffer = [0u8; 1024];
        let mut accumulator: Vec<u8> = Vec::new();
        'read: loop {
            let read = reader.read(&mut buffer).await?;
            if read == 0 {
                break;
            }
            for &byte in &buffer[..read] {
                if byte != 0 {
                    accumulator.push(byte);
                    continue;
                }
                if accumulator.is_empty() {
                    continue;
                }
                let decoded = cobs::decode_vec(&accumulator);
                accumulator.clear();
                match decoded {
                    Ok(frame) => {
                        if !self.handle_frame(&frame, addr, &outbound_tx, &sends).await {
                            break 'read;
                        }
                    }
                    // Unframeable input is attributable to no request, so nothing
                    // useful can be sent back; it only merits a log line.
                    Err(e) => tracing::warn!("COBS decode failed: {e:?}"),
                }
            }
        }

        notification_forwarder.abort();
        send_sweeper.abort();
        drop(outbound_tx);
        let _ = writer_task.await;

        Ok(())
    }

    async fn run_stdio(self: Arc<Self>) -> std::io::Result<()> {
        tracing::info!("Serving COBS-framed binary API on stdin/stdout");
        self.handle_stream_connection(tokio::io::stdin(), tokio::io::stdout(), "stdio")
            .await
    }

    /// Parse one inbound frame and dispatch it. Returns `false` once the outbound
    /// queue is gone and the connection should be torn down.
    async fn handle_frame(
        self: &Arc<Self>,
        bytes: &[u8],
        addr: &str,
        outbound: &mpsc::Sender<Vec<u8>>,
        sends: &Sends,
    ) -> bool {
        let Some((header, consumed)) = proto::Header::parse(bytes) else {
            tracing::warn!("Frame from {addr} is shorter than a header");
            return true;
        };
        let payload = &bytes[consumed..];

        if header.frame_type != proto::FrameType::Request {
            tracing::warn!("Inbound frame from {addr} is not a request");
            return outbound
                .send(
                    proto::Error::from(proto::Status::InvalidRequest)
                        .frame(header.command, header.request_id),
                )
                .await
                .is_ok();
        }

        let request = proto::RequestCommand::try_from(header.command)
            .map_err(|_| proto::Error::from(proto::Status::UnknownCommand))
            .and_then(|command| proto::Request::parse(command, payload));

        tracing::debug!("Request from {addr}: command={:#04x}", header.command);

        match request {
            Ok(request) => {
                self.dispatch(header, request, outbound.clone(), sends.clone());
                true
            }
            Err(e) => outbound
                .send(e.frame(header.command, header.request_id))
                .await
                .is_ok(),
        }
    }

    /// Dispatches a request, spawning everything that can block on network activity:
    /// a command waiting on a slow device must never delay other commands. Every path
    /// emits exactly one response or error, preceded by any streamed events.
    fn dispatch(
        self: &Arc<Self>,
        header: proto::Header,
        request: proto::Request,
        outbound: mpsc::Sender<Vec<u8>>,
        sends: Sends,
    ) {
        let server = self.clone();

        // One span per request so the handler work nests under it and the close line
        // reports the full request-to-response latency.
        let span = tracing::info_span!("request", id = header.request_id, command = header.command);

        tokio::spawn(
            async move {
                let request_id = header.request_id;
                let reply = server.handle(request_id, request, &outbound, &sends).await;
                let frame = match reply {
                    Ok(response) => response.frame(header.command, request_id),
                    Err(e) => e.frame(header.command, request_id),
                };
                let _ = outbound.send(frame).await;
            }
            .instrument(span),
        );
    }

    // -- guards --------------------------------------------------------------------

    /// The stack, in any state after `configure`.
    fn configured(&self) -> Result<Arc<Stack>, proto::Error> {
        self.current_stack()
            .ok_or(proto::Error::Status(proto::Status::NotConfigured))
    }

    /// The stack, if it is in the load window (configured but not started).
    fn loadable(&self) -> Result<Arc<Stack>, proto::Error> {
        match self.current_stack() {
            Some(_) if self.started.load(Ordering::SeqCst) => {
                Err(proto::Status::AlreadyStarted.into())
            }
            Some(stack) => Ok(stack),
            None => Err(proto::Status::NotConfigured.into()),
        }
    }

    /// The stack, if it is running.
    fn running(&self) -> Result<Arc<Stack>, proto::Error> {
        match self.current_stack() {
            Some(stack) if self.started.load(Ordering::SeqCst) => Ok(stack),
            Some(_) => Err(proto::Status::NotStarted.into()),
            None => Err(proto::Status::NotConfigured.into()),
        }
    }

    // -- dispatch table ------------------------------------------------------------

    async fn handle(
        self: &Arc<Self>,
        request_id: proto::RequestId,
        request: proto::Request,
        outbound: &mpsc::Sender<Vec<u8>>,
        sends: &Sends,
    ) -> Result<proto::Response, proto::Error> {
        use proto::Request as R;
        match request {
            R::Reset(payload) => self.handle_reset(payload).await,
            R::GetFirmwareInfo => Ok(proto::Response::FirmwareInfo(proto::FirmwareInfoPayload {
                protocol_version: proto::PROTOCOL_VERSION,
                version: proto::version_string("POSIX").into_bytes(),
            })),
            R::GetHwAddress => self.handle_get_hw_address().await,
            R::Shutdown => self.handle_shutdown().await,
            R::Configure(payload) => self.handle_configure(payload).await,
            R::LoadKeyTable(payload) => {
                proto::apply_key_table(&*self.loadable()?, payload);
                Ok(proto::Response::Empty)
            }
            R::LoadChildren(payload) => {
                proto::apply_children(&*self.loadable()?, payload);
                Ok(proto::Response::Empty)
            }
            R::LoadAddressCache(payload) => {
                proto::apply_address_cache(&*self.loadable()?, payload);
                Ok(proto::Response::Empty)
            }
            R::LoadRouteTable(payload) => {
                proto::apply_route_table(&*self.loadable()?, payload);
                Ok(proto::Response::Empty)
            }
            R::LoadSourceRoutes(payload) => {
                proto::apply_source_routes(&*self.loadable()?, payload);
                Ok(proto::Response::Empty)
            }
            R::StartNetwork => self.handle_start_network().await,
            R::GetNetworkInfo => Ok(proto::Response::NetworkInfo(proto::network_info_payload(
                &*self.configured()?,
                self.started.load(Ordering::SeqCst),
            ))),
            R::ScanKeyTable => {
                let events = proto::key_entries(&*self.configured()?)
                    .into_iter()
                    .map(proto::Event::KeyEntry)
                    .collect();
                self.stream_scan(request_id, outbound, events).await
            }
            R::ScanChildren => {
                let events = proto::child_entries(&*self.configured()?)
                    .into_iter()
                    .map(proto::Event::Child)
                    .collect();
                self.stream_scan(request_id, outbound, events).await
            }
            R::ScanAddressCache => {
                let events = proto::address_entries(&*self.configured()?)
                    .into_iter()
                    .map(proto::Event::Address)
                    .collect();
                self.stream_scan(request_id, outbound, events).await
            }
            R::ScanRouteTable => {
                let events = proto::route_entries(&*self.configured()?)
                    .into_iter()
                    .map(proto::Event::Route)
                    .collect();
                self.stream_scan(request_id, outbound, events).await
            }
            R::SendUnicast(payload) => {
                let (tracked, result) = proto::send_unicast(&*self.running()?, payload)?;
                self.register_send(request_id, sends, tracked);
                Ok(proto::Response::SendUnicastResult(result))
            }
            R::SendBroadcast(payload) => {
                let tracked = proto::send_broadcast(&*self.running()?, payload)?;
                self.register_send(request_id, sends, tracked);
                Ok(proto::Response::Empty)
            }
            R::SendGroupcast(payload) => {
                let tracked = proto::send_groupcast(&*self.running()?, payload)?;
                self.register_send(request_id, sends, tracked);
                Ok(proto::Response::Empty)
            }
            R::SendGpdf(payload) => {
                let tracked = proto::send_gpdf(&*self.running()?, payload)?;
                self.register_send(request_id, sends, tracked);
                Ok(proto::Response::Empty)
            }
            R::PermitJoins(payload) => {
                self.running()?
                    .permit_joins(u64::from(payload.duration), payload.accept_direct_joins);
                Ok(proto::Response::Empty)
            }
            R::SetChannel(payload) => {
                self.running()?
                    .set_channel(payload.channel)
                    .await
                    .map_err(radio_error)?;
                Ok(proto::Response::Empty)
            }
            R::SetNwkUpdateId(payload) => {
                self.running()?.set_nwk_update_id(payload.nwk_update_id);
                Ok(proto::Response::Empty)
            }
            R::SetProvisionalKey(payload) => {
                self.running()?
                    .set_provisional_key(payload.ieee, payload.key);
                Ok(proto::Response::Empty)
            }
            R::EnergyScan(payload) => self.handle_energy_scan(request_id, payload, outbound).await,
            R::NetworkScan(payload) => {
                self.handle_network_scan(request_id, payload, outbound)
                    .await
            }
            R::PacketCapture(payload) => {
                self.handle_packet_capture(request_id, payload, outbound)
                    .await
            }
            R::PacketCaptureChannel(payload) => self.handle_packet_capture_channel(payload).await,
            R::SetTunable(payload) => {
                proto::set_tunable(&*self.configured()?, &payload)?;
                Ok(proto::Response::Empty)
            }
            R::AddEndpoint(payload) => {
                proto::add_endpoint(&*self.configured()?, payload)?;
                Ok(proto::Response::Empty)
            }
            R::SetManufacturerCodes(payload) => {
                proto::set_manufacturer_codes(&*self.configured()?, payload)?;
                Ok(proto::Response::Empty)
            }
            R::SetConcentrator(payload) => {
                self.configured()?.set_concentrator(payload.enabled);
                Ok(proto::Response::Empty)
            }
            R::CancelRequest(payload) => {
                let stack = self.running()?;
                let mut tracker = sends.tracker.lock().unwrap();
                Ok(proto::Response::CancelResult(proto::cancel_request(
                    &*stack,
                    &mut tracker,
                    &payload,
                )))
            }
        }
    }

    // -- handlers ------------------------------------------------------------------

    /// Soft reset is a host no-op (no transient radio state outlives a connection
    /// here); hard reset resets the radio (RCP), whose recovery task reprograms it.
    async fn handle_reset(
        &self,
        payload: proto::ResetPayload,
    ) -> Result<proto::Response, proto::Error> {
        if payload.hard {
            let phy = self.phy().await.map_err(radio_error)?;
            phy.reset().await.map_err(radio_error)?;
        }

        Ok(proto::Response::Empty)
    }

    async fn handle_get_hw_address(&self) -> Result<proto::Response, proto::Error> {
        let phy = self.phy().await.map_err(radio_error)?;
        let ieee = phy.inner().hw_address().await.map_err(radio_error)?;
        Ok(proto::Response::HwAddress(proto::HwAddressPayload { ieee }))
    }

    /// Tear the stack fully down and clear the source-match table.
    async fn handle_shutdown(&self) -> Result<proto::Response, proto::Error> {
        self.teardown_stack().await;

        let phy = self.phy().await.map_err(radio_error)?;
        phy.set_frame_pending_table(&[], &[])
            .await
            .map_err(radio_error)?;

        Ok(proto::Response::Empty)
    }

    /// (Re)initializes the Zigbee stack, but does not start it: `load_*` then
    /// `start_network` follow. The stack deliberately outlives client connections;
    /// reconfiguring replaces it wholesale.
    pub(crate) async fn handle_configure(
        &self,
        payload: proto::ConfigurePayload,
    ) -> Result<proto::Response, proto::Error> {
        // The client answers ZCL for the coordinator: the stack serves no endpoints
        self.handle_configure_with(payload, Application::default())
            .await
    }

    /// SPIKE: configure with the endpoints the stack serves itself, for nodes without
    /// a client (satellites, the test-network coordinator)
    pub(crate) async fn handle_configure_with(
        &self,
        payload: proto::ConfigurePayload,
        application: Application,
    ) -> Result<proto::Response, proto::Error> {
        // A replaced stack must be fully stopped before its successor registers its
        // own receivers with the shared radio transport.
        self.teardown_stack().await;

        tracing::info!("Initializing Zigbee stack with new settings...");
        let phy = self.phy().await.map_err(radio_error)?;

        let aps_frame_counter = payload.state.aps_frame_counter;
        // SPIKE: ZLOE peers are scoped by the extended PAN ID (TREL's `xp`)
        phy.set_extended_pan_id(payload.state.extended_pan_id);
        // SPIKE: secure ZLOE derives its network CA from the network key
        if let Err(e) = phy.set_network_key(
            &payload.state.network_key.0,
            payload.state.extended_pan_id,
            payload.state.ieee_address,
            payload.role == proto::NodeRole::Coordinator,
        ) {
            tracing::warn!("ZLOE/QUIC: cannot set up security: {e}");
        }
        let stack = ZigbeeStack::new(
            phy,
            proto::network_config(&payload),
            application,
            Tunables::default(),
            TokioSpawner::default(),
        );
        stack
            .state
            .core
            .lock()
            .aib
            .aps_security
            .restore_outgoing_frame_counter(aps_frame_counter);

        *self.stack.lock().unwrap() = Some(stack);
        self.started.store(false, Ordering::SeqCst);

        Ok(proto::Response::Empty)
    }

    /// Bring up the network on the loaded stack. The success response is the client's
    /// permission to send commands: the network must be fully up (RCP reset handled,
    /// radio programmed) before replying, or the client's first command would race
    /// with the boot-time reset.
    pub(crate) async fn handle_start_network(&self) -> Result<proto::Response, proto::Error> {
        let stack = self.loadable()?;

        if let Err(e) = stack.start_network().await {
            tracing::warn!("Network start failed: {e}");
            return Err(proto::Status::NetworkStartFailed.into());
        }

        stack.spawn_tracked(|arc_self| async move {
            arc_self.run().await;
        });

        // SPIKE: a ZLOE backbone peer that is live again may offer cheaper routes than
        // those that moved off it while it was down. A peer that just restarted drops our
        // route requests until our link status gives it a cost toward us, so the refresh
        // waits one link status period, plus a second, first.
        let mut recovered = stack.radio.subscribe_recovered();
        stack.spawn_tracked(|arc_self| async move {
            loop {
                match recovered.recv().await {
                    Ok(nwk) => {
                        let wait = arc_self.tunables.link_status_period()
                            + std::time::Duration::from_secs(1);
                        arc_self.spawn_tracked(move |arc_self| async move {
                            tokio::time::sleep(wait).await;
                            arc_self.note_hop_recovered(nwk);
                        });
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        // SPIKE: secure ZLOE accepts enrollment without a code while joins are open
        let pairing_stack = Arc::downgrade(&stack);
        stack.radio.set_pairing_open(Arc::new(move || {
            pairing_stack
                .upgrade()
                .is_some_and(|s| s.trust_center_permitting_joins())
        }));

        // SPIKE: on the trusted ZLOE backbone a coordinator hands its settings to any
        // satellite that asks
        let weak = Arc::downgrade(&stack);
        stack.radio.set_netinfo_provider(Arc::new(move || {
            let stack = weak.upgrade()?;
            if stack.state.role != ziggurat_driver::zigbee_stack::NwkDeviceType::Coordinator {
                return None;
            }
            let mut bytes = Vec::new();
            proto::append(&mut bytes, &proto::network_info_payload(&stack, true));
            Some(bytes)
        }));

        // Drain the stack's notification outbox into the server-level hub. The task is
        // aborted when the stack is replaced, so it doesn't need to observe a closed
        // channel to stop.
        let hub_tx = self.notification_tx.clone();
        let notification_stack = stack.clone();
        let forwarder = tokio::spawn(async move {
            loop {
                for event in notification_stack.next_notifications().await {
                    // Send errors just mean no client is connected right now
                    let _ = hub_tx.send(event);
                }
            }
        });
        *self.notification_forwarder.lock().unwrap() = Some(forwarder);

        self.started.store(true, Ordering::SeqCst);
        tracing::info!("Zigbee stack initialized and running.");

        Ok(proto::Response::Empty)
    }

    /// Stop and drop the running stack and its notification forwarder, if any.
    async fn teardown_stack(&self) {
        let old_stack = self.stack.lock().unwrap().take();
        if let Some(old_stack) = old_stack {
            tracing::info!("Stopping the running Zigbee stack");
            old_stack.shutdown().await;
        }

        let old_forwarder = self.notification_forwarder.lock().unwrap().take();
        if let Some(old_forwarder) = old_forwarder {
            old_forwarder.abort();
        }

        self.started.store(false, Ordering::SeqCst);
    }

    /// Stream a table scan's events, then respond with the count.
    async fn stream_scan(
        &self,
        request_id: proto::RequestId,
        outbound: &mpsc::Sender<Vec<u8>>,
        events: Vec<proto::Event>,
    ) -> Result<proto::Response, proto::Error> {
        let count = events.len() as u16;
        for event in events {
            if let Some(frame) = event.frame(request_id)
                && outbound.send(frame).await.is_err()
            {
                break;
            }
        }
        Ok(proto::Response::ScanCount(proto::ScanCountPayload {
            count,
        }))
    }

    async fn handle_energy_scan(
        &self,
        request_id: proto::RequestId,
        payload: proto::ScanRequestPayload,
        outbound: &mpsc::Sender<Vec<u8>>,
    ) -> Result<proto::Response, proto::Error> {
        // An energy detect is a radio operation, not a network one: it drives the
        // radio directly and needs no configured stack.
        let phy = self.phy().await.map_err(radio_error)?;

        let duration = Duration::from_millis(u64::from(payload.duration_per_channel_ms));
        for channel in payload.channels {
            match phy.energy_detect(channel, duration).await {
                Ok(rssi) => {
                    let event =
                        proto::Event::EnergyResult(proto::EnergyResultPayload { channel, rssi });
                    if let Some(frame) = event.frame(request_id) {
                        let _ = outbound.send(frame).await;
                    }
                }
                Err(e) => {
                    tracing::warn!("Energy scan failed: {e}");
                    return Err(proto::Status::ScanFailed.into());
                }
            }
        }

        Ok(proto::Response::Empty)
    }

    async fn handle_network_scan(
        &self,
        request_id: proto::RequestId,
        payload: proto::ScanRequestPayload,
        outbound: &mpsc::Sender<Vec<u8>>,
    ) -> Result<proto::Response, proto::Error> {
        let stack = self.running()?;

        // Open the collection window before spawning, so the drain loop below cannot
        // race ahead of the scan starting. The scan runs on its own task so it always
        // reaches its channel restore even if this request's task is dropped.
        let Some(_scan) = stack.begin_network_scan() else {
            tracing::warn!("Network scan refused: another scan is running");
            return Err(proto::Status::ScanFailed.into());
        };
        let duration = Duration::from_millis(u64::from(payload.duration_per_channel_ms));
        let scan_stack = stack.clone();
        let channels = payload.channels;
        let scan =
            tokio::spawn(async move { scan_stack.run_network_scan(&channels, duration).await });

        // `next_scan_beacons` delivers beacons as they arrive and returns empty once
        // the window has closed and the queue is drained, which ends the loop.
        loop {
            let batch = stack.next_scan_beacons().await;
            if batch.is_empty() {
                break;
            }
            for beacon in batch {
                let event = proto::Event::Beacon((&beacon).into());
                if let Some(frame) = event.frame(request_id) {
                    let _ = outbound.send(frame).await;
                }
            }
        }

        match scan.await {
            Ok(Ok(())) => Ok(proto::Response::Empty),
            Ok(Err(e)) => {
                tracing::warn!("Network scan failed: {e}");
                Err(proto::Status::ScanFailed.into())
            }
            Err(e) => {
                tracing::warn!("Network scan task failed: {e}");
                Err(proto::Status::ScanFailed.into())
            }
        }
    }

    /// Put the radio in promiscuous mode and stream every received frame as a
    /// `PacketCapture` event to this connection until it disconnects. No network is
    /// required (it reprograms the radio directly), so a running stack is disrupted.
    /// The terminal `Ok` reply is sent immediately; captured frames follow as events.
    async fn handle_packet_capture(
        &self,
        request_id: proto::RequestId,
        payload: proto::ChannelPayload,
        outbound: &mpsc::Sender<Vec<u8>>,
    ) -> Result<proto::Response, proto::Error> {
        let phy = self.phy().await.map_err(radio_error)?;

        phy.reconfigure(&capture_config(payload.channel))
            .await
            .map_err(radio_error)?;

        // The stream outlives this request, ending when the connection's outbound
        // queue closes (the client disconnected).
        let outbound = outbound.clone();
        tokio::spawn(async move {
            let mut rx = phy.subscribe_rx();
            while let Some(frame) = rx.recv().await {
                let event = proto::Event::CapturedPacket(proto::CapturedPacketPayload {
                    channel: frame.channel,
                    rssi: frame.rssi,
                    lqi: frame.lqi,
                    psdu: frame.psdu.to_vec(),
                });
                // A frame too large to encode is dropped; a closed queue ends the stream.
                if let Some(bytes) = event.frame(request_id)
                    && outbound.send(bytes).await.is_err()
                {
                    break;
                }
            }
        });

        Ok(proto::Response::Empty)
    }

    async fn handle_packet_capture_channel(
        &self,
        payload: proto::ChannelPayload,
    ) -> Result<proto::Response, proto::Error> {
        let phy = self.phy().await.map_err(radio_error)?;

        phy.reconfigure(&capture_config(payload.channel))
            .await
            .map_err(radio_error)?;

        Ok(proto::Response::Empty)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FlowControlMode {
    Hardware,
    Software,
    None,
}

impl From<FlowControlMode> for FlowControl {
    fn from(mode: FlowControlMode) -> Self {
        match mode {
            FlowControlMode::Hardware => Self::Hardware,
            FlowControlMode::Software => Self::Software,
            FlowControlMode::None => Self::None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SerialConfig {
    device: String,
    baudrate: u32,
    flow_control: FlowControlMode,
    /// How long to keep reopening a lost RCP link; zero exits at once
    reconnect_timeout: Duration,
    /// Also reopen the link when the RCP stops answering commands
    reconnect_on_unresponsive: bool,
}

/// Drive the RCP link, reopening it with backoff when it is lost. The stack keeps its
/// state; the reopened link resets the radio and the stack reconfigures it.
///
/// Once the link cannot be reopened the whole process exits: the supervisor (Docker)
/// restarts us. A half-dead process with a deaf radio is the worst failure mode.
async fn run_link(phy: Arc<Phy>, serial: SerialConfig, transport: Box<dyn RcpTransport>) {
    let policy = ReconnectPolicy {
        give_up_after: serial.reconnect_timeout,
        ..ReconnectPolicy::default()
    };
    let mut transport = transport;
    let mut outage: Option<Outage> = None;

    loop {
        let (reader, writer) = tokio::io::split(transport);
        let error = phy
            .inner()
            .run_link(FromTokio::new(reader), FromTokio::new(writer))
            .await;

        if serial.reconnect_timeout.is_zero() {
            tracing::error!("RCP link failed ({error}), exiting");
            std::process::exit(1);
        }
        tracing::error!("RCP link failed ({error}), reopening it");

        // A link the RCP never answered on does not end the outage: a peer that
        // accepts and drops connections must not keep the process alive forever
        if phy.inner().rcp_answered() {
            outage = None;
        }
        let outage = outage.get_or_insert_with(Outage::start);

        let reopened = outage
            .reopen(&policy, || {
                // Logged per attempt: a re-enumerated board shows up on a new tty behind the
                // same `/dev/serial/by-id/` symlink
                match std::fs::canonicalize(&serial.device) {
                    Ok(path) => {
                        tracing::info!("Reopening RCP link {} ({})", serial.device, path.display());
                    }
                    Err(_) => tracing::info!("Reopening RCP link {}", serial.device),
                }
                open_transport(&serial)
            })
            .await;

        let Some(reopened) = reopened else {
            tracing::error!("RCP link lost, exiting");
            std::process::exit(1);
        };
        transport = reopened;
    }
}

/// A local network hop should establish in well under this; past it, something (a
/// blackholed host, a firewall silently dropping packets) is wrong. Without a bound,
/// `TcpStream::connect` rides out the kernel's full SYN-retry window (minutes, by
/// default) while `phy()`'s lock is held, wedging every other command behind it.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Connects to the RCP per `serial.device`: a `tcp://host:port` (or `socket://host:port`,
/// accepted for parity with pyserial-style tools) address for a raw TCP socket — e.g. a
/// network-attached RCP or a `ser2net`-style serial-to-TCP bridge — or a path for a
/// local serial device.
///
/// The TCP path is meant for a wired (Ethernet) link. Wi-Fi's latency variance is not
/// supported: a spike can spuriously trip `MAX_CONSECUTIVE_TIMEOUTS` and force a
/// reset-recovery against a perfectly healthy radio.
/// A link to the RCP: a serial port or a TCP socket.
trait RcpTransport: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> RcpTransport for T {}

async fn open_transport(serial: &SerialConfig) -> std::io::Result<Box<dyn RcpTransport>> {
    let tcp_addr = serial
        .device
        .strip_prefix("tcp://")
        .or_else(|| serial.device.strip_prefix("socket://"));

    if let Some(addr) = tcp_addr {
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "RCP connect timed out")
            })??;
        // The Spinel control plane is latency-sensitive request/response traffic in
        // small frames; Nagle's algorithm would needlessly delay them.
        stream.set_nodelay(true)?;
        return Ok(Box::new(stream));
    }

    // Without flow control the RCP's UART drops bytes under load, corrupting
    // host->RCP frames ("Framing error" + command timeout)
    let port = tokio_serial::new(&serial.device, serial.baudrate)
        .flow_control(serial.flow_control.into())
        .open_native_async()
        .map_err(std::io::Error::other)?;
    Ok(Box::new(port))
}

/// How the Zigbee API is exposed to clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ApiMode {
    /// Binary protocol over WebSocket on `--listen`
    Ws,
    /// COBS-framed binary protocol over stdin/stdout (logs go to stderr)
    Stdio,
}

#[derive(Debug, Parser)]
#[command(
    version,
    about = "Host-side Zigbee stack speaking Spinel to an 802.15.4 RCP"
)]
struct Args {
    /// How to expose the Zigbee API to clients
    #[arg(long, value_enum, default_value_t = ApiMode::Ws)]
    api: ApiMode,

    /// RCP transport: a serial device path, or `tcp://host:port` for a raw TCP socket.
    /// The TCP form is for a wired (Ethernet) link; Wi-Fi is not recommended or
    /// supported.
    #[arg(long)]
    device: String,

    /// Serial baudrate; ignored for a `tcp://` device
    #[arg(long, default_value_t = 460_800)]
    baudrate: u32,

    /// Serial flow control; the RCP UART drops bytes under load without it. Ignored
    /// for a `tcp://` device
    #[arg(long, value_enum, default_value_t = FlowControlMode::Hardware)]
    flow_control: FlowControlMode,

    /// Seconds to keep reopening the RCP link (with backoff) after it is lost, e.g. a
    /// USB blip; the process exits once they run out. 0 exits at once
    #[arg(long, default_value_t = 60)]
    reconnect_timeout: u64,

    /// Also treat the RCP link as lost, and reopen it, when the RCP stops answering
    /// commands. For links that die without an EOF, e.g. a `tcp://` peer that vanished
    /// or a serial-to-TCP bridge whose serial side went away. Needs a nonzero
    /// --reconnect-timeout
    #[arg(long)]
    reconnect_on_unresponsive: bool,

    /// WebSocket listen address: `host:port` for TCP, `unix:/path/to.sock` for a
    /// UNIX socket
    #[arg(long, default_value = "0.0.0.0:9999")]
    listen: String,

    /// SPIKE: UDP port of the ZLOE (Zigbee Link Over Ethernet) backbone; 0 disables it
    #[arg(long, alias = "backbone-port", default_value_t = 0)]
    zloe_port: u16,

    /// SPIKE: network interface the ZLOE backbone is confined to (e.g. `eth0`): UDP
    /// binds its IPv4 address and mDNS runs only there. Default: all interfaces
    #[arg(long, alias = "backbone-interface")]
    zloe_interface: Option<String>,

    /// SPIKE: a ZLOE peer reachable without mDNS (`host:port`), repeatable
    #[arg(long, alias = "backbone-peer")]
    zloe_peer: Vec<std::net::SocketAddr>,

    /// SPIKE: reach ZLOE peers over IPv4 when they advertise both (default: IPv6
    /// link-local)
    #[arg(long)]
    zloe_ipv4: bool,

    /// SPIKE: UDP port of the ZLOE multicast group, announced over mDNS (TXT `mc`);
    /// needs --zloe-interface. 0 disables multicast
    #[arg(long, default_value_t = 19789)]
    zloe_mcast_port: u16,

    /// SPIKE test hook: while this file exists, drop datagrams arriving on the ZLOE
    /// multicast groups (simulates a network that stopped delivering multicast). An
    /// empty file blocks both groups; containing "v4" or "v6" blocks only that one
    #[arg(long)]
    zloe_test_mcast_block_file: Option<std::path::PathBuf>,

    /// SPIKE: ZLOE security: `none` (trusted backbone) or `quic` (authenticated
    /// QUIC peer links, keys derived from the network key)
    #[arg(long, default_value = "none")]
    zloe_security: String,

    /// SPIKE: NWK link cost (1-7) of a ZLOE backbone hop. 1 makes the backbone win
    /// over any radio path; use the same value on every node of a backbone
    #[arg(long, default_value_t = 1)]
    zloe_link_cost: u8,

    /// SPIKE: UDP port of the ZLOE QUIC endpoint (default: --zloe-port + 1)
    #[arg(long, default_value_t = 0)]
    zloe_quic_port: u16,

    /// SPIKE: with --zloe-satellite and --zloe-security quic, enroll with this code
    /// from the coordinator, or `auto` while the network is in pairing mode
    #[arg(long)]
    zloe_enroll: Option<String>,

    /// SPIKE: coordinator in --zloe-security quic: write the current enrollment code
    /// to this file
    #[arg(long)]
    zloe_enroll_code_file: Option<std::path::PathBuf>,

    /// SPIKE test hook: behave like a host without IPv6
    #[arg(long)]
    zloe_test_ipv4_only: bool,

    /// SPIKE: disable mDNS discovery of ZLOE peers
    #[arg(long, alias = "no-mdns")]
    zloe_no_mdns: bool,

    /// SPIKE: fake "out of radio range" for a device, by EUI64 (16 hex digits) or NWK
    /// address (4 hex digits), repeatable
    #[arg(long)]
    deny: Vec<String>,

    /// SPIKE: run as a satellite router: fetch the network from this coordinator's
    /// Ziggurat API (`ws://host:port`) and start in router role
    #[arg(long)]
    zloe_satellite_of: Option<String>,

    /// SPIKE: start as coordinator of a private test network kept in this file
    /// (created on first use), instead of waiting for a client to configure us
    #[arg(long)]
    test_network: Option<String>,

    /// SPIKE: channel for a newly created --test-network
    #[arg(long, default_value_t = 25)]
    test_channel: u8,

    /// SPIKE: run as a satellite router: find the coordinator on the ZLOE backbone,
    /// fetch the network settings from it and start in router role
    #[arg(long)]
    zloe_satellite: bool,

    /// SPIKE: with --zloe-satellite, only use a coordinator on this extended PAN ID
    /// (16 hex digits)
    #[arg(long)]
    zloe_satellite_epan: Option<String>,

    /// SPIKE: the satellite's NWK address (hex); derived from its EUI64 by default
    #[arg(long)]
    zloe_satellite_nwk: Option<String>,

    /// Log level (RUST_LOG still overrides, with per-module filters)
    #[arg(long, default_value_t = LevelFilter::DEBUG)]
    log_level: LevelFilter,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new(args.log_level.to_string()));

        let timer = ChronoLocal::new("%Y-%m-%dT%H:%M:%S%.6f%:z".to_string());

        // In stdio mode stdout carries the binary API, so logs must not touch it
        if args.api == ApiMode::Stdio {
            tracing_subscriber::registry()
                .with(
                    fmt::layer()
                        .with_timer(timer)
                        .with_writer(std::io::stderr)
                        .with_filter(filter),
                )
                .init();
        } else {
            tracing_subscriber::registry()
                .with(fmt::layer().with_timer(timer).with_filter(filter))
                .init();
        }

        let mut deny = DenyList::default();
        for entry in &args.deny {
            match entry.len() {
                16 => {
                    deny.eui64.insert(Eui64::try_from_hex(entry)?);
                }
                4 => {
                    deny.nwk.insert(Nwk::try_from_hex(entry)?);
                }
                _ => return Err(format!("bad --deny entry {entry:?}").into()),
            }
        }

        let server = Arc::new(ZigguratServer::new(
            SerialConfig {
                device: args.device,
                baudrate: args.baudrate,
                flow_control: args.flow_control,
                reconnect_timeout: Duration::from_secs(args.reconnect_timeout),
                reconnect_on_unresponsive: args.reconnect_on_unresponsive,
            },
            ZloeConfig {
                port: args.zloe_port,
                static_peers: args.zloe_peer,
                mdns: !args.zloe_no_mdns,
                interface: args.zloe_interface,
                prefer_ipv4: args.zloe_ipv4,
                mcast_port: args.zloe_mcast_port,
                mcast_block_file: args.zloe_test_mcast_block_file,
                ipv4_only: args.zloe_test_ipv4_only,
                quic: match args.zloe_security.as_str() {
                    "quic" => Some(ziggurat_phy_zloe::QuicConfig {
                        port: if args.zloe_quic_port != 0 {
                            args.zloe_quic_port
                        } else {
                            args.zloe_port + 1
                        },
                        code_file: args.zloe_enroll_code_file.clone(),
                    }),
                    "none" => None,
                    other => {
                        return Err(
                            format!("--zloe-security must be none or quic, not {other:?}").into(),
                        );
                    }
                },
                deny,
                backbone_link_cost: args.zloe_link_cost,
            },
        ));

        if args.zloe_port != 0 {
            let server = server.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(30));
                loop {
                    tick.tick().await;
                    let Some(stack) = server.current_stack() else {
                        continue;
                    };
                    if let Some(stats) = stack.radio.stats() {
                        tracing::info!("[diag] backbone {stats}");
                    }
                    for peer in stack.radio.peers() {
                        tracing::info!("[diag] backbone peer {peer}");
                    }
                    let core = stack.state.core.lock();
                    for n in core.nib.neighbors.entries() {
                        if n.device_type == ziggurat_driver::zigbee_stack::NwkDeviceType::EndDevice
                        {
                            continue;
                        }
                        tracing::info!(
                            "[diag] neighbor {:?} {:?} lqa={:?} in_cost={} out_cost={}",
                            n.network_address,
                            n.extended_address,
                            n.lqas.median(),
                            n.incoming_link_cost(),
                            n.outgoing_cost
                        );
                    }
                }
            });
        }

        if let Some(path) = args.test_network {
            let server = server.clone();
            let channel = args.test_channel;
            tokio::spawn(async move {
                if let Err(e) = satellite::test_coordinator(&server, &path, channel).await {
                    tracing::error!("Test network bring-up failed: {e}");
                    std::process::exit(1);
                }
            });
        }

        if args.zloe_satellite && args.zloe_satellite_of.is_none() {
            let nwk = args
                .zloe_satellite_nwk
                .as_deref()
                .map(Nwk::try_from_hex)
                .transpose()?;
            let epan = args
                .zloe_satellite_epan
                .as_deref()
                .map(Eui64::try_from_hex)
                .transpose()?;
            let enroll = args.zloe_enroll.clone();
            let server = server.clone();
            tokio::spawn(async move {
                let result = match enroll {
                    Some(code) => satellite::bootstrap_enroll(&server, epan, nwk, &code).await,
                    None => satellite::bootstrap_zloe(&server, epan, nwk).await,
                };
                if let Err(e) = result {
                    tracing::error!("Satellite bootstrap failed: {e}");
                    std::process::exit(1);
                }
            });
        }

        if let Some(coordinator) = args.zloe_satellite_of {
            let nwk = args
                .zloe_satellite_nwk
                .as_deref()
                .map(Nwk::try_from_hex)
                .transpose()?;
            let server = server.clone();
            tokio::spawn(async move {
                if let Err(e) = satellite::bootstrap(&server, &coordinator, nwk).await {
                    tracing::error!("Satellite bootstrap failed: {e}");
                    std::process::exit(1);
                }
            });
        }

        match args.api {
            ApiMode::Ws => server.run(&args.listen).await?,
            ApiMode::Stdio => server.run_stdio().await?,
        }

        Ok(())
    })
}
