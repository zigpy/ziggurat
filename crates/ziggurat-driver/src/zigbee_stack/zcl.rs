use crate::runtime::Runtime;
use ziggurat_ieee_802154::types::Eui64;
use ziggurat_phy::{RadioPhy, SecondaryPhy};
use ziggurat_zigbee::aps::frame::ApsDataFrame;
use ziggurat_zigbee::nwk::frame::{NwkFrame, is_broadcast};

use super::{ApsAck, RouteDirective, TxPriority, ZigbeeStack};

impl<P: RadioPhy, S: SecondaryPhy, R: Runtime> ZigbeeStack<P, S, R> {
    /// Carry out a ZCL frame on the endpoints the stack serves, and send the replies.
    /// Replies mirror the APS security of the frame: `aps_security` is the sender's
    /// EUI64 if it was APS-secured. The client still observes the frame.
    pub(super) fn handle_zcl_frame(
        &self,
        nwk_frame: &NwkFrame,
        aps_frame: &ApsDataFrame,
        aps_security: Option<Eui64>,
    ) {
        let source = nwk_frame.nwk_header.source;
        let now = self.core_now();
        let replies = self.core().application.receive(
            aps_frame,
            is_broadcast(nwk_frame.nwk_header.destination),
            now,
        );

        for reply in replies {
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
