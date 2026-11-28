use crate::runtime::Runtime;
use ziggurat_ieee_802154::types::Eui64;
use ziggurat_phy::RadioPhy;
use ziggurat_zigbee::aps::frame::ApsDataFrame;
use ziggurat_zigbee::nwk::frame::{NwkFrame, is_broadcast};
use ziggurat_zigbee::zcl::application::Endpoint;

use super::{ApsAck, RouteDirective, TxPriority, ZigbeeStack};

impl<P: RadioPhy, R: Runtime> ZigbeeStack<P, R> {
    /// Serve an application endpoint from the stack. Its simple descriptor joins the
    /// ones ZDP requests read.
    pub fn add_application_endpoint(&self, endpoint: Endpoint) {
        self.core()
            .descriptors
            .add_endpoint(endpoint.simple_descriptor());
        self.state.application.lock().add(endpoint);
    }

    /// Answer a ZCL frame for the endpoints the stack serves. Replies mirror the APS
    /// security of the frame: `aps_security` is the sender's EUI64 if it was
    /// APS-secured. The client still observes the frame.
    // The application stays locked while each reply is written into its frame
    #[allow(clippy::significant_drop_tightening)]
    pub(super) fn handle_zcl_frame(
        &self,
        nwk_frame: &NwkFrame,
        aps_frame: &ApsDataFrame,
        aps_security: Option<Eui64>,
    ) {
        let source = nwk_frame.nwk_header.source;
        let application = self.state.application.lock();

        for reply in application.receive(aps_frame, is_broadcast(nwk_frame.nwk_header.destination))
        {
            if let Err(err) = self.send_aps_unicast_with(
                source,
                aps_frame.profile_id,
                aps_frame.cluster_id,
                reply.source_endpoint,
                aps_frame.source_endpoint,
                ApsAck::None,
                None,
                0,
                |asdu| reply.serialize(asdu),
                aps_security,
                false,
                TxPriority::UserNormal,
                RouteDirective::StackDecides,
            ) {
                tracing::warn!("Failed to send a ZCL reply to {source:?}: {err}");
            }
        }
    }
}
