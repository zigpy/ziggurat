mod reconnect;

use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use embedded_io_adapters::tokio_1::FromTokio;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio_serial::{FlowControl, SerialPortBuilderExt};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::time::ChronoLocal;
use tracing_subscriber::prelude::*;
use tracing_subscriber::{EnvFilter, fmt};

use ziggurat_driver::runtime::{TokioRuntime, TokioSpawner};
use ziggurat_driver::virtual_nvram::VirtualNvram;
use ziggurat_driver::ziggurat::{StartError, Ziggurat};
use ziggurat_phy::{NoPhy, RadioPhy};
use ziggurat_phy_spinel::SpinelPhy;
use ziggurat_protocol::dispatch::{Closed, Frames, Requests, Server};
use ziggurat_zigbee::zcl::application::Application;

use reconnect::{Outage, ReconnectPolicy};

type Radio = SpinelPhy<TokioRuntime>;

/// How long to wait before asking a starting RCP again.
const STARTUP_RETRY_INTERVAL: Duration = Duration::from_secs(1);

type HostServer = Server<Radio, NoPhy, TokioRuntime, VirtualNvram>;

async fn listen(listen_addr: &str, server: Arc<HostServer>) -> std::io::Result<()> {
    match listen_addr.strip_prefix("unix:") {
        Some(path) => listen_unix(path, server).await,
        None => listen_tcp(listen_addr, server).await,
    }
}

async fn listen_tcp(listen_addr: &str, server: Arc<HostServer>) -> std::io::Result<()> {
    let listener = TcpListener::bind(listen_addr).await?;
    tracing::info!("Listening for WebSocket clients on {listen_addr}");

    loop {
        let (socket, addr) = listener.accept().await?;
        tokio::spawn(serve_websocket(socket, addr.to_string(), server.clone()));
    }
}

async fn listen_unix(path: &str, server: Arc<HostServer>) -> std::io::Result<()> {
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
            server.clone(),
        ));
    }

    unreachable!()
}

/// Serve one WebSocket client as a session, one protocol frame per binary message.
async fn serve_websocket<S>(socket: S, addr: String, server: Arc<HostServer>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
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

    let (sink, stream) = websocket.split();
    let requests = WsRequests {
        stream,
        addr: addr.clone(),
    };
    let mut frames = WsFrames(sink);
    server.serve(requests, &mut frames).await;
    let _ = frames.0.close().await;

    tracing::info!("Client {addr} disconnected");
}

struct WsRequests<S> {
    stream: SplitStream<WebSocketStream<S>>,
    addr: String,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Requests for WsRequests<S> {
    async fn recv(&mut self) -> Option<Vec<u8>> {
        while let Some(message) = self.stream.next().await {
            match message {
                Ok(Message::Binary(data)) => return Some(data.into()),
                Ok(Message::Close(_)) => return None,
                // Tungstenite answers pings itself
                Ok(Message::Text(_) | Message::Ping(_) | Message::Pong(_) | Message::Frame(_)) => {}
                Err(e) => {
                    tracing::warn!("WebSocket error from {}: {e}", self.addr);
                    return None;
                }
            }
        }

        None
    }
}

struct WsFrames<S>(SplitSink<WebSocketStream<S>, Message>);

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Frames for WsFrames<S> {
    async fn send(&mut self, frame: Vec<u8>) -> Result<(), Closed> {
        self.0
            .send(Message::Binary(frame.into()))
            .await
            .map_err(|_| Closed)
    }
}

/// Serve the binary API to one client over stdin/stdout. Frames are COBS-encoded and
/// zero-delimited. At the end of input the requests already read are answered, then
/// this returns.
async fn serve_stdio(server: &HostServer) {
    tracing::info!("Serving COBS-framed binary API on stdin/stdout");

    let requests = CobsRequests {
        reader: tokio::io::stdin(),
        buffer: [0; 1024],
        filled: 0..0,
        accumulator: Vec::new(),
    };
    let mut frames = CobsFrames(tokio::io::stdout());
    server.serve(requests, &mut frames).await;
}

/// Decodes COBS frames from `reader` into requests.
struct CobsRequests<R> {
    reader: R,
    buffer: [u8; 1024],
    /// The bytes of `buffer` not decoded yet.
    filled: std::ops::Range<usize>,
    accumulator: Vec<u8>,
}

impl<R: AsyncRead + Unpin + Send> Requests for CobsRequests<R> {
    async fn recv(&mut self) -> Option<Vec<u8>> {
        loop {
            for index in self.filled.clone() {
                let byte = self.buffer[index];
                self.filled.start = index + 1;
                if byte != 0 {
                    self.accumulator.push(byte);
                    continue;
                }
                if self.accumulator.is_empty() {
                    continue;
                }
                let decoded = cobs::decode_vec(&self.accumulator);
                self.accumulator.clear();
                match decoded {
                    Ok(frame) => return Some(frame),
                    // Unframeable input is attributable to no request, so nothing useful
                    // can be sent back; it only merits a log line.
                    Err(e) => tracing::warn!("COBS decode failed: {e:?}"),
                }
            }

            match self.reader.read(&mut self.buffer).await {
                Ok(0) => return None,
                Ok(read) => self.filled = 0..read,
                Err(e) => {
                    tracing::warn!("Failed to read stdin: {e}");
                    return None;
                }
            }
        }
    }
}

/// Encodes frames as COBS onto a writer.
struct CobsFrames<W>(W);

impl<W: AsyncWrite + Unpin + Send> Frames for CobsFrames<W> {
    async fn send(&mut self, frame: Vec<u8>) -> Result<(), Closed> {
        let mut encoded = cobs::encode_vec(&frame);
        encoded.push(0); // frame delimiter
        self.0.write_all(&encoded).await.map_err(|_| Closed)?;
        self.0.flush().await.map_err(|_| Closed)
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
async fn run_link(phy: Arc<Radio>, serial: SerialConfig, transport: Box<dyn RcpTransport>) {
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
        let ready_deadline = tokio::time::Instant::now() + serial.reconnect_timeout;
        let phy = Arc::new(Radio::new());
        phy.set_close_when_unresponsive(serial.reconnect_on_unresponsive);
        tokio::spawn(run_link(phy.clone(), serial, transport));

        // Serve no client before the RCP answers. A reset the RCP announces cancels the
        // query, and a lost link is reopened, so it is asked again until the reconnect
        // timeout runs out
        while let Err(e) = phy.hw_eui64().await {
            if tokio::time::Instant::now() >= ready_deadline {
                return Err(e.into());
            }
            tracing::warn!("The RCP did not answer ({e}), asking again");
            tokio::time::sleep(STARTUP_RETRY_INTERVAL).await;
        }

        // The client answers ZCL for the coordinator: the stack serves no endpoints
        let ziggurat = Arc::new(Ziggurat::new(
            phy,
            Vec::new(),
            TokioSpawner::default(),
            Application::default,
            // The client keeps the network's state and writes it in before each start
            VirtualNvram::new,
        ));
        let run = ziggurat.clone();
        tokio::spawn(async move { run.run().await });
        // The NVRAM starts empty: no network starts until a client writes one in
        match ziggurat.start().await {
            Ok(_) | Err(StartError::NoNetwork) => {}
            Err(e) => return Err(e.into()),
        }

        // The host cannot reboot: a hard reset resets the RCP
        let server = Arc::new(Server::new(ziggurat, "POSIX", None));

        match args.api {
            ApiMode::Ws => listen(&args.listen, server).await?,
            ApiMode::Stdio => serve_stdio(&server).await,
        }

        Ok(())
    })
}
