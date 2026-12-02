//! SPIKE (throwaway): bring a Ziggurat node up as a satellite router, configured
//! out-of-band from the coordinator's own Ziggurat API instead of joining over the air.

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message;
use ziggurat_driver::ziggurat_ieee_802154::types::{Eui64, Nwk};
use ziggurat_protocol::{self as proto};
use ziggurat_zigbee::zcl::application::{Application, Endpoint};
use ziggurat_zigbee::zcl::clusters::basic::Basic;

use crate::ZigguratServer;

const REQUEST_ID: proto::RequestId = 1;

pub async fn bootstrap(
    server: &std::sync::Arc<ZigguratServer>,
    coordinator: &str,
    nwk: Option<Nwk>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing::info!("Satellite: fetching network settings from {coordinator}");
    let info = fetch_network_info(coordinator).await?;
    start_router(server, &info, nwk).await
}

/// Find the coordinator on the (trusted) ZLOE backbone and fetch the settings from it.
pub async fn bootstrap_zloe(
    server: &std::sync::Arc<ZigguratServer>,
    epan: Option<Eui64>,
    nwk: Option<Nwk>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing::info!("Satellite: looking for a coordinator on the ZLOE backbone");
    let phy = server.phy().await?;
    let bytes = phy
        .fetch_network(epan, std::time::Duration::from_secs(60))
        .await?;
    let info: proto::NetworkInfoPayload =
        proto::parse(&bytes).ok_or("malformed network settings from coordinator")?;
    start_router(server, &info, nwk).await
}

/// Secure mode: enroll with the coordinator over QUIC (with a code, or `auto` while the
/// network is in pairing mode) and start with the settings it sends.
pub async fn bootstrap_enroll(
    server: &std::sync::Arc<ZigguratServer>,
    epan: Option<Eui64>,
    nwk: Option<Nwk>,
    code: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let code = if code == "auto" {
        ziggurat_phy_zloe::quic::AUTO_CODE
    } else {
        code
    };
    tracing::info!(
        "Satellite: enrolling over ZLOE/QUIC ({})",
        if code.is_empty() {
            "pairing mode"
        } else {
            "code"
        }
    );
    let phy = server.phy().await?;
    let bytes = phy
        .enroll(epan, code, std::time::Duration::from_secs(60))
        .await?;
    let info: proto::NetworkInfoPayload =
        proto::parse(&bytes).ok_or("malformed network settings from coordinator")?;
    start_router(server, &info, nwk).await
}

async fn start_router(
    server: &std::sync::Arc<ZigguratServer>,
    info: &proto::NetworkInfoPayload,
    nwk: Option<Nwk>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let coord = &info.state;

    let phy = server.phy().await?;
    let ieee = phy.inner().hw_address().await?;
    let nwk = nwk.unwrap_or_else(|| derive_nwk(ieee));

    tracing::info!(
        "Satellite: joining PAN {:?} (ext {:?}) on channel {} as router {nwk:?} / {ieee:?}",
        coord.pan_id,
        coord.extended_pan_id,
        coord.channel
    );

    let payload = proto::ConfigurePayload {
        role: proto::NodeRole::Router,
        source_routing: false,
        // One backbone hop from the coordinator
        depth: 1,
        state: proto::NetworkState {
            nwk_address: nwk,
            ieee_address: ieee,
            // Stateless, but restarts must not reuse counters (neighbours would drop
            // our frames as replays): seed from the wall clock, 10 frames/s of headroom
            network_key_tx_counter: clock_counter(),
            aps_frame_counter: clock_counter(),
            has_tclk_seed: false,
            ..coord.clone()
        },
    };

    // The stack answers the interview zigpy starts after the Device_annce it sends
    server
        .handle_configure_with(payload, application("Satellite router"))
        .await
        .map_err(|_| "configure failed")?;
    server
        .handle_start_network()
        .await
        .map_err(|_| "start_network failed")?;

    tracing::info!("Satellite: router is up");
    Ok(())
}

async fn fetch_network_info(
    url: &str,
) -> Result<proto::NetworkInfoPayload, Box<dyn std::error::Error + Send + Sync>> {
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await?;

    let command = proto::RequestCommand::GetNetworkInfo as u8;
    let request = proto::envelope(proto::FrameType::Request, command, REQUEST_ID);
    ws.send(Message::Binary(request.into())).await?;

    while let Some(message) = ws.next().await {
        let Message::Binary(data) = message? else {
            continue;
        };
        let Some((header, consumed)) = proto::Header::parse(&data) else {
            continue;
        };
        if header.frame_type != proto::FrameType::Response || header.command != command {
            continue; // the hello notification, other clients' traffic
        }
        let body = &data[consumed..];
        if body.first() != Some(&(proto::Status::Ok as u8)) {
            return Err(format!("coordinator refused get_network_info: {body:02X?}").into());
        }
        let info: proto::NetworkInfoPayload =
            proto::parse(&body[1..]).ok_or("malformed network info")?;
        if !info.started {
            return Err("coordinator network is not started".into());
        }
        let _ = ws.close(None).await;
        return Ok(info);
    }
    Err("coordinator closed the connection".into())
}

/// A stable address from the EUI64, outside the reserved 0x0000 and 0xFFF8.. ranges.
/// No conflict check: the stack's address conflict detection will report one.
fn derive_nwk(ieee: Eui64) -> Nwk {
    let mut hash: u32 = 2_166_136_261;
    for byte in ieee.0 {
        hash = (hash ^ u32::from(byte)).wrapping_mul(16_777_619);
    }
    let nwk = ((hash ^ (hash >> 16)) as u16) % 0xFFF7 + 1;
    Nwk(nwk)
}

fn clock_counter() -> u32 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    // Seconds since 2026-01-01, times 10: fits u32 for ~13 years
    (secs.saturating_sub(1_767_225_600) * 10) as u32
}

/// SPIKE: bring this node up as coordinator of a private test network, created on
/// first use and kept in `path` (`key=value` lines) so restarts keep the network.
pub async fn test_coordinator(
    server: &std::sync::Arc<ZigguratServer>,
    path: &str,
    channel: u8,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use ziggurat_driver::ziggurat_ieee_802154::types::{Key, PanId};

    if !std::path::Path::new(path).exists() {
        let mut random = [0u8; 26];
        std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut random)?;
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let pan = u16::from_le_bytes([random[0], random[1]]) % 0xFFF0 + 1;
        std::fs::write(
            path,
            format!(
                "channel={channel}\npan={pan:04x}\nepid={}\nkey={}\n",
                hex(&random[2..10]),
                hex(&random[10..26])
            ),
        )?;
        tracing::info!("Test network: created {path}");
    }

    let text = std::fs::read_to_string(path)?;
    let get = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .ok_or_else(|| format!("{path}: missing {k}"))
    };
    let mut key = [0u8; 16];
    let key_hex = get("key")?;
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&key_hex[i * 2..i * 2 + 2], 16)?;
    }

    let phy = server.phy().await?;
    let ieee = phy.inner().hw_address().await?;

    let payload = proto::ConfigurePayload {
        role: proto::NodeRole::Coordinator,
        source_routing: true,
        depth: 0,
        state: proto::NetworkState {
            channel: get("channel")?.parse()?,
            nwk_update_id: 0,
            pan_id: PanId::try_from_hex(get("pan")?)?,
            extended_pan_id: Eui64::try_from_hex(get("epid")?)?,
            nwk_address: Nwk(0x0000),
            ieee_address: ieee,
            network_key: Key(key),
            network_key_seq: 0,
            network_key_tx_counter: clock_counter(),
            tc_link_key: Key(*b"ZigBeeAlliance09"),
            has_tclk_seed: false,
            tclk_seed: Key([0; 16]),
            tclk_flavor: proto::TclkFlavorId::ZStack,
            tx_power: 8,
            aps_frame_counter: clock_counter(),
        },
    };
    tracing::info!("Test network: coordinator {ieee:?} from {path}");
    // No client answers ZDP here: ZBOSS joiners leave when the coordinator's
    // Node_Desc_req goes unanswered, so the stack serves an endpoint and answers
    server
        .handle_configure_with(payload, application("Test coordinator"))
        .await
        .map_err(|_| "configure failed")?;
    server
        .handle_start_network()
        .await
        .map_err(|_| "start_network failed")?;
    tracing::info!("Test network: coordinator is up");
    Ok(())
}

/// The endpoint a node without a client serves itself: Basic, for zigpy's interview
/// and ZHA's availability check, on a Home Automation range extender.
fn application(model: &str) -> Application {
    Application::new(vec![Endpoint {
        endpoint: 1,
        profile_id: 0x0104,
        device_id: 0x0008,
        device_version: 0,
        servers: vec![Box::new(Basic::new("Ziggurat", model))],
        client_clusters: Vec::new(),
    }])
}
