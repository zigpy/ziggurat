mod reconnect;

use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use embedded_io_adapters::tokio_1::FromTokio;
use futures_util::future::select;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio_serial::{FlowControl, SerialPortBuilderExt};
use tokio_tungstenite::tungstenite::Message;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::time::ChronoLocal;
use tracing_subscriber::prelude::*;
use tracing_subscriber::{EnvFilter, fmt};

use ziggurat_driver::node::Node;
use ziggurat_driver::runtime::{TokioRuntime, TokioSpawner};
use ziggurat_driver::ziggurat_ieee_802154::types::Eui64;
use ziggurat_phy::{RadioError, RadioPhy};
use ziggurat_phy_spinel::SpinelPhy;
use ziggurat_protocol::dispatch::{App, Platform};
use ziggurat_protocol::outbound::Outbound;
use ziggurat_zigbee::zcl::application::Application;

use reconnect::{Outage, ReconnectPolicy};

type Phy = SpinelPhy<TokioRuntime>;

/// Frames a client can have queued before it is considered too slow and disconnected.
/// Received frames dominate the traffic; a client that cannot keep up with them is
/// broken.
const CLIENT_FRAMES_DEPTH: usize = 1024;

/// Requests read from a client before reading waits for the app to take them.
const CLIENT_REQUESTS_DEPTH: usize = 64;

/// The host's platform hooks for the dispatcher.
struct Host {
    eui64: Eui64,
    phy: Arc<Phy>,
}

impl Platform for Host {
    type Runtime = TokioRuntime;

    async fn hw_eui64(&self) -> Eui64 {
        self.eui64
    }

    fn platform_info(&self) -> &'static str {
        "POSIX"
    }

    async fn hard_reset(&self) -> Result<(), RadioError> {
        self.phy.reset().await
    }
}

/// A connected client, as the app task sees it.
struct Client {
    requests: mpsc::Receiver<Vec<u8>>,
    frames: mpsc::Sender<Vec<u8>>,
}

/// Own the app: handle the client's requests one at a time and forward every frame
/// bound for it. A new client replaces the current one.
async fn run_app(mut app: App<Phy, Host>, mut clients: mpsc::Receiver<Client>) {
    let outbound = app.outbound();
    let mut client: Option<Client> = None;

    loop {
        tokio::select! {
            biased;
            Some(new) = clients.recv() => {
                // Dropping the replaced client's channels ends its connection
                if client.is_some() {
                    tracing::info!("A new client replaces the connected one");
                }
                let hello = app.new_session().await;
                client = Some(new);
                forward(&mut client, hello);
            }
            frame = outbound.recv() => forward(&mut client, frame),
            request = next_request(&mut client) => match request {
                Some(request) => {
                    // Frames keep flowing to the client while the request is handled
                    let handled = pin!(app.handle_frame(&request));
                    let forwarded = pin!(forward_all(&outbound, &mut client));
                    select(handled, forwarded).await;
                }
                None => client = None,
            },
        }
    }
}

/// The client's next request, or `None` once it has disconnected. Never ready without
/// a client.
async fn next_request(client: &mut Option<Client>) -> Option<Vec<u8>> {
    match client {
        Some(client) => client.requests.recv().await,
        None => std::future::pending().await,
    }
}

/// Hand a frame to the client's transport. Without a client the frame is dropped. A
/// client that has disconnected, or that is too slow to keep up, is dropped.
fn forward(client: &mut Option<Client>, frame: Vec<u8>) {
    let Some(connected) = client else {
        return;
    };

    match connected.frames.try_send(frame) {
        Ok(()) => {}
        Err(TrySendError::Full(_)) => {
            tracing::warn!("Client is not keeping up, disconnecting it");
            *client = None;
        }
        Err(TrySendError::Closed(_)) => *client = None,
    }
}

async fn forward_all(outbound: &Outbound, client: &mut Option<Client>) {
    loop {
        let frame = outbound.recv().await;
        forward(client, frame);
    }
}

/// Register a new client with the app task. Returns the transport's ends: where the
/// client's requests go, and where the frames bound for it come from.
async fn connect(
    clients: &mpsc::Sender<Client>,
) -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
    let (requests_tx, requests) = mpsc::channel(CLIENT_REQUESTS_DEPTH);
    let (frames, frames_rx) = mpsc::channel(CLIENT_FRAMES_DEPTH);

    clients
        .send(Client { requests, frames })
        .await
        .expect("the app task runs for the process lifetime");

    (requests_tx, frames_rx)
}

async fn listen(listen_addr: &str, clients: mpsc::Sender<Client>) -> std::io::Result<()> {
    match listen_addr.strip_prefix("unix:") {
        Some(path) => listen_unix(path, clients).await,
        None => listen_tcp(listen_addr, clients).await,
    }
}

async fn listen_tcp(listen_addr: &str, clients: mpsc::Sender<Client>) -> std::io::Result<()> {
    let listener = TcpListener::bind(listen_addr).await?;
    tracing::info!("Listening for WebSocket clients on {listen_addr}");

    loop {
        let (socket, addr) = listener.accept().await?;
        tokio::spawn(serve_websocket(socket, addr.to_string(), clients.clone()));
    }
}

async fn listen_unix(path: &str, clients: mpsc::Sender<Client>) -> std::io::Result<()> {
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
        tokio::spawn(serve_websocket(
            socket,
            format!("unix#{client}"),
            clients.clone(),
        ));
    }

    unreachable!()
}

/// Move frames between one WebSocket client and the app task, one protocol frame per
/// binary message, until either side ends the connection.
async fn serve_websocket<S>(socket: S, addr: String, clients: mpsc::Sender<Client>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Health probes open a TCP connection and close it without a handshake
    let websocket = match tokio_tungstenite::accept_async(socket).await {
        Ok(websocket) => websocket,
        Err(e) => {
            tracing::debug!("Connection {addr} closed before the WebSocket handshake: {e}");
            return;
        }
    };

    tracing::info!("Client {addr} connected");

    let (mut sink, mut stream) = websocket.split();
    let (requests, mut frames) = connect(&clients).await;

    let read = async {
        while let Some(message) = stream.next().await {
            match message {
                Ok(Message::Binary(data)) => {
                    if requests.send(data.into()).await.is_err() {
                        break;
                    }
                }
                Ok(Message::Close(_)) => break,
                // Tungstenite answers pings itself
                Ok(Message::Text(_) | Message::Ping(_) | Message::Pong(_) | Message::Frame(_)) => {}
                Err(e) => {
                    tracing::warn!("WebSocket error from {addr}: {e}");
                    break;
                }
            }
        }
    };

    let write = async {
        while let Some(frame) = frames.recv().await {
            if sink.send(Message::Binary(frame.into())).await.is_err() {
                break;
            }
        }
    };

    tokio::select! {
        () = read => {
            let _ = sink.close().await;
        }
        () = write => {}
        // The app task dropped this client: a newer one replaced it
        () = requests.closed() => {}
    }

    tracing::info!("Client {addr} disconnected");
}

/// Serve the binary API to one client over stdin/stdout. Frames are COBS-encoded and
/// zero-delimited.
async fn serve_stdio(clients: mpsc::Sender<Client>) -> std::io::Result<()> {
    tracing::info!("Serving COBS-framed binary API on stdin/stdout");

    let (requests, mut frames) = connect(&clients).await;

    // At the end of input the app answers the requests already read, then drops the
    // client, which ends the writer once their replies are written
    let read = async move {
        read_cobs(tokio::io::stdin(), &requests).await?;
        drop(requests);
        std::future::pending().await
    };

    tokio::select! {
        result = read => result,
        result = write_cobs(tokio::io::stdout(), &mut frames) => result,
    }
}

/// Decode COBS frames from `reader` into requests until it ends or the app drops the
/// client.
async fn read_cobs(
    mut reader: impl AsyncRead + Unpin,
    requests: &mpsc::Sender<Vec<u8>>,
) -> std::io::Result<()> {
    let mut buffer = [0u8; 1024];
    let mut accumulator: Vec<u8> = Vec::new();

    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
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
                    if requests.send(frame).await.is_err() {
                        return Ok(());
                    }
                }
                // Unframeable input is attributable to no request, so nothing useful
                // can be sent back; it only merits a log line.
                Err(e) => tracing::warn!("COBS decode failed: {e:?}"),
            }
        }
    }
}

/// Encode frames bound for the client as COBS onto `writer`.
async fn write_cobs(
    mut writer: impl AsyncWrite + Unpin,
    frames: &mut mpsc::Receiver<Vec<u8>>,
) -> std::io::Result<()> {
    while let Some(frame) = frames.recv().await {
        let mut encoded = cobs::encode_vec(&frame);
        encoded.push(0); // frame delimiter
        writer.write_all(&encoded).await?;
        writer.flush().await?;
    }

    Ok(())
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
            .run_link(FromTokio::new(reader), FromTokio::new(writer))
            .await;

        if serial.reconnect_timeout.is_zero() {
            tracing::error!("RCP link failed ({error}), exiting");
            std::process::exit(1);
        }
        tracing::error!("RCP link failed ({error}), reopening it");

        // A link the RCP never answered on does not end the outage: a peer that
        // accepts and drops connections must not keep the process alive forever
        if phy.rcp_answered() {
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
/// default).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// A link to the RCP: a serial port or a TCP socket.
trait RcpTransport: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> RcpTransport for T {}

/// Connects to the RCP per `serial.device`: a `tcp://host:port` (or `socket://host:port`,
/// accepted for parity with pyserial-style tools) address for a raw TCP socket — e.g. a
/// network-attached RCP or a `ser2net`-style serial-to-TCP bridge — or a path for a
/// local serial device.
///
/// The TCP path is meant for a wired (Ethernet) link. Wi-Fi's latency variance is not
/// supported: a spike can spuriously trip `MAX_CONSECUTIVE_TIMEOUTS` and force a
/// reset-recovery against a perfectly healthy radio.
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

        let serial = SerialConfig {
            device: args.device,
            baudrate: args.baudrate,
            flow_control: args.flow_control,
            reconnect_timeout: Duration::from_secs(args.reconnect_timeout),
            reconnect_on_unresponsive: args.reconnect_on_unresponsive,
        };

        // The process owns the RCP link for its lifetime: a reconfigured stack is
        // replaced, the link is reopened only after it was lost
        let transport = open_transport(&serial).await?;
        let phy = Arc::new(Phy::new());
        phy.set_close_when_unresponsive(serial.reconnect_on_unresponsive);
        tokio::spawn(run_link(phy.clone(), serial, transport));

        let eui64 = phy.hw_address().await?;
        let host = Host {
            eui64,
            phy: phy.clone(),
        };
        // The client answers ZCL for the coordinator: the stack serves no endpoints
        let node = Arc::new(Node::new(
            phy,
            TokioSpawner::default(),
            Application::default,
        ));
        let app = App::new(node, TokioSpawner::default(), host);

        let (clients, clients_rx) = mpsc::channel(1);
        let api = async {
            match args.api {
                ApiMode::Ws => listen(&args.listen, clients).await,
                ApiMode::Stdio => serve_stdio(clients).await,
            }
        };

        tokio::select! {
            () = run_app(app, clients_rx) => {}
            result = api => result?,
        }

        Ok(())
    })
}
