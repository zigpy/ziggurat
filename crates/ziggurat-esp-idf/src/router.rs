//! Boot: start the stored network by itself, then serve the client.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use embassy_executor::SendSpawner;
use ziggurat_driver::runtime::{EmbassyRuntime, EmbassySpawner, Spawn};
use ziggurat_driver::ziggurat::{StartError, Ziggurat};
use ziggurat_protocol::dispatch::Server;
use ziggurat_zigbee::zcl::application::{Application, Endpoint};
use ziggurat_zigbee::zcl::clusters::basic::Basic;

use crate::host::{HostFrames, HostRequests};
use crate::nvs::Nvs;
use crate::{Radio, platform};

/// The ZCL endpoint the stack serves, so that ZHA can interview the router.
const ROUTER_ENDPOINT: u8 = 1;

/// HA profile, Range Extender: a router with no application clusters.
const HA_PROFILE_ID: u16 = 0x0104;
const RANGE_EXTENDER_DEVICE_ID: u16 = 0x0008;

/// A Range Extender.
fn application() -> Application {
    Application::new(vec![Endpoint {
        endpoint: ROUTER_ENDPOINT,
        profile_id: HA_PROFILE_ID,
        device_id: RANGE_EXTENDER_DEVICE_ID,
        device_version: 0,
        servers: vec![Box::new(Basic::new("Ziggurat", "ZBT-2 Router"))],
        client_clusters: Vec::new(),
    }])
}

fn reboot() -> ! {
    unsafe { platform::ziggurat_platform_hard_reset() }
}

pub async fn run(phy: Arc<Radio>, spawner: SendSpawner) -> ! {
    let spawner = EmbassySpawner::new(spawner);
    let ziggurat = Arc::new(Ziggurat::<_, EmbassyRuntime, _>::new(
        phy,
        spawner,
        application,
        |_| Nvs,
    ));
    let run = ziggurat.clone();
    spawner.spawn(Box::pin(async move { run.run().await }));

    // Until a client writes a network in, there is nothing to start. A new stack is not
    // a concentrator, which a router never is. A stored network that fails to start would
    // fail at every boot, so the client must still be served to replace it or `Leave` it.
    match ziggurat.start().await {
        Ok(_) | Err(StartError::NoNetwork) => {}
        Err(e) => tracing::error!("The stored network failed to start: {e}"),
    }

    let server = Server::new(ziggurat, "ZBT-2", Some(reboot));
    // The virtual UART never closes: one session for the firmware's lifetime
    server.serve(HostRequests::new(), &mut HostFrames).await;
    unreachable!("the virtual UART never closes")
}
