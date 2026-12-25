//! The application endpoints a router serves itself, and the ZCL reception rules.
//!
//! ZCL 2.3.2: which endpoints a frame reaches, how each carries out the command, and
//! what goes back. On the coordinator the client answers ZCL, and the stack serves no
//! endpoints.

use alloc::boxed::Box;
use alloc::vec::Vec;
use ziggurat_ieee_802154::TooLong;

use super::cluster::{Cluster, Outcome};
use super::foundation::{
    DefaultResponse, GlobalCommandId, ReadAttributesResponse, Status, WriteAttributesResponse,
};
use super::frame::{Direction, FrameType, ZclHeader};
use crate::Instant;
use crate::aps::asdu::AsduWriter;
use crate::aps::frame::{ApsDataFrame, ApsDeliveryMode};
use crate::flat_map::sort_by_key;
use crate::zdp::SimpleDescriptor;

/// ZCL 2.3.2.1: a frame to this endpoint reaches every endpoint with the cluster.
pub const BROADCAST_ENDPOINT: u8 = 0xFF;

/// One application endpoint, with the server side of its clusters. Its client clusters
/// only appear in its simple descriptor.
#[derive(Debug)]
pub struct Endpoint {
    pub endpoint: u8,
    pub profile_id: u16,
    pub device_id: u16,
    pub device_version: u8,
    pub servers: Vec<Box<dyn Cluster>>,
    pub client_clusters: Vec<u16>,
}

impl Endpoint {
    /// The descriptor ZDP requests read, derived from the clusters actually served.
    pub fn simple_descriptor(&self) -> SimpleDescriptor {
        SimpleDescriptor {
            endpoint: self.endpoint,
            profile_id: self.profile_id,
            device_id: self.device_id,
            device_version: self.device_version,
            input_clusters: self.servers.iter().map(|server| server.id()).collect(),
            output_clusters: self.client_clusters.clone(),
        }
    }

    fn server(&mut self, cluster_id: u16) -> Option<&mut (dyn Cluster + 'static)> {
        self.servers
            .iter_mut()
            .find(|server| server.id() == cluster_id)
            .map(|server| &mut **server)
    }

    fn has_cluster(&self, cluster_id: u16) -> bool {
        self.servers.iter().any(|server| server.id() == cluster_id)
            || self.client_clusters.contains(&cluster_id)
    }

    /// Carry out one command on this endpoint.
    fn receive(
        &mut self,
        header: &ZclHeader,
        payload: &[u8],
        cluster_id: u16,
        now: Instant,
    ) -> Outcome {
        // ZCL 2.5.12.2: a Default Response is never answered, even to a cluster the
        // endpoint lacks
        if header.frame_type == FrameType::Global
            && header.command_id == GlobalCommandId::DefaultResponse as u8
        {
            return Outcome::Silent;
        }

        if !self.has_cluster(cluster_id) {
            return Outcome::Status(Status::UnsupportedCluster);
        }

        // We serve no client side
        if header.direction == Direction::ServerToClient {
            return Outcome::Status(Status::UnsupCommand);
        }

        let Some(server) = self.server(cluster_id) else {
            return Outcome::Status(Status::UnsupCommand);
        };

        match header.frame_type {
            // We implement no manufacturer specific general commands
            FrameType::Global if header.manufacturer_code.is_some() => {
                Outcome::Status(Status::UnsupCommand)
            }
            FrameType::Global => server.general_command(header.command_id, payload, now),
            FrameType::ClusterSpecific => server.command(header, payload, now),
        }
    }
}

/// The application endpoints the stack serves.
#[derive(Debug, Default)]
pub struct Application {
    /// Sorted by endpoint.
    endpoints: Vec<Endpoint>,
}

impl Application {
    pub fn new(mut endpoints: Vec<Endpoint>) -> Self {
        for endpoint in &endpoints {
            assert!(
                (1..=240).contains(&endpoint.endpoint),
                "endpoint {} is not an application endpoint",
                endpoint.endpoint
            );
        }

        sort_by_key(&mut endpoints, |endpoint| endpoint.endpoint);

        for pair in endpoints.windows(2) {
            assert!(
                pair[0].endpoint != pair[1].endpoint,
                "endpoint {} is served twice",
                pair[0].endpoint
            );
        }

        Self { endpoints }
    }

    /// The descriptors of the endpoints, for ZDP requests to read.
    pub fn simple_descriptors(&self) -> impl Iterator<Item = SimpleDescriptor> + '_ {
        self.endpoints.iter().map(Endpoint::simple_descriptor)
    }

    /// ZCL 2.3.2: carry out a received frame on the endpoints it reaches, and return
    /// what goes back. `broadcast` is whether the NWK frame was broadcast.
    pub fn receive(&mut self, aps: &ApsDataFrame, broadcast: bool, now: Instant) -> Vec<Reply> {
        // A header we cannot parse has no transaction to answer
        let Ok((header, payload)) = ZclHeader::parse(&aps.asdu) else {
            return Vec::new();
        };

        // ZCL 2.3.2.1: the broadcast endpoint reaches only the endpoints with the
        // cluster, and never draws error responses
        let broadcast_endpoint = aps.destination_endpoint == Some(BROADCAST_ENDPOINT);
        let unicast = !broadcast
            && !broadcast_endpoint
            && aps.frame_control.delivery_mode == ApsDeliveryMode::Unicast;

        // An endpoint takes only frames of the profile it serves
        self.endpoints
            .iter_mut()
            .filter(|endpoint| endpoint.profile_id == aps.profile_id)
            .filter(|endpoint| {
                if broadcast_endpoint {
                    endpoint.has_cluster(aps.cluster_id)
                } else {
                    aps.destination_endpoint == Some(endpoint.endpoint)
                }
            })
            .filter_map(|endpoint| {
                let outcome = endpoint.receive(&header, payload, aps.cluster_id, now);
                let response = response(outcome, &header, unicast)?;

                Some(Reply {
                    source_endpoint: endpoint.endpoint,
                    header: header.response(FrameType::Global, response.command_id() as u8),
                    response,
                })
            })
            .collect()
    }
}

/// ZCL 2.5.12.2: what goes back for an outcome. A command's own response goes back
/// however the command arrived. A Default Response goes back only for a unicast command,
/// when no other response does, and only when the sender asked for one or the command
/// failed.
fn response(outcome: Outcome, header: &ZclHeader, unicast: bool) -> Option<Response> {
    match outcome {
        Outcome::Silent => None,
        Outcome::Respond(response) => Some(response),
        Outcome::Status(_) if !unicast => None,
        Outcome::Status(Status::Success) if header.disable_default_response => None,
        Outcome::Status(status) => Some(Response::Default(DefaultResponse {
            command_id: header.command_id,
            status,
        })),
    }
}

/// A response to a received command.
#[derive(Debug)]
pub enum Response {
    ReadAttributes(ReadAttributesResponse),
    WriteAttributes(WriteAttributesResponse),
    Default(DefaultResponse),
}

impl Response {
    const fn command_id(&self) -> GlobalCommandId {
        match self {
            Self::ReadAttributes(_) => GlobalCommandId::ReadAttributesResponse,
            Self::WriteAttributes(_) => GlobalCommandId::WriteAttributesResponse,
            Self::Default(_) => GlobalCommandId::DefaultResponse,
        }
    }
}

/// A ZCL frame that goes back to the sender of a received one, from `source_endpoint`.
#[derive(Debug)]
pub struct Reply {
    pub source_endpoint: u8,
    pub header: ZclHeader,
    pub response: Response,
}

impl Reply {
    pub fn serialize(&self, asdu: &mut AsduWriter) -> Result<(), TooLong> {
        self.header.serialize(asdu.writer())?;

        match &self.response {
            Response::ReadAttributes(response) => {
                response.serialize(asdu);
                Ok(())
            }
            Response::WriteAttributes(response) => response.serialize(asdu.writer()),
            Response::Default(response) => asdu.writer().bits(response),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aps::frame::{ApsFrameControl, ApsFrameType, Asdu, MAX_ASDU_SIZE};
    use crate::zcl::clusters::basic::{self, Basic};
    use alloc::vec;

    const ON_OFF_CLUSTER_ID: u16 = 0x0006;

    fn endpoint(endpoint: u8, client_clusters: Vec<u16>) -> Endpoint {
        Endpoint {
            endpoint,
            profile_id: 0x0104,
            device_id: 0x0008,
            device_version: 0,
            servers: vec![Box::new(Basic::new("xxxxxxxxxxxxxxxxxxxx", "model"))],
            client_clusters,
        }
    }

    fn receive_within(
        application: &mut Application,
        destination_endpoint: u8,
        cluster_id: u16,
        unicast: bool,
        asdu: &[u8],
        fill: usize,
    ) -> Vec<(u8, Vec<u8>)> {
        let aps = ApsDataFrame {
            frame_control: ApsFrameControl {
                frame_type: ApsFrameType::Data,
                delivery_mode: ApsDeliveryMode::Unicast,
                reserved1: 0,
                security: false,
                ack_request: false,
                extended_header: false,
            },
            group_id: None,
            destination_endpoint: Some(destination_endpoint),
            cluster_id,
            profile_id: 0x0104,
            source_endpoint: 1,
            counter: 0,
            asdu: Asdu::from_slice(asdu).unwrap(),
        };

        application
            .receive(&aps, !unicast, Instant::from_micros(0))
            .into_iter()
            .map(|reply| {
                let mut buffer = Asdu::new();
                reply
                    .serialize(&mut AsduWriter::new(&mut buffer, MAX_ASDU_SIZE, fill))
                    .unwrap();
                (reply.source_endpoint, buffer.to_vec())
            })
            .collect()
    }

    fn receive(
        application: &mut Application,
        destination_endpoint: u8,
        cluster_id: u16,
        unicast: bool,
        asdu: &[u8],
    ) -> Vec<(u8, Vec<u8>)> {
        receive_within(
            application,
            destination_endpoint,
            cluster_id,
            unicast,
            asdu,
            MAX_ASDU_SIZE,
        )
    }

    #[test]
    fn default_response_only_for_unicast_and_never_beside_another_response() {
        let mut application = Application::new(vec![endpoint(1, vec![])]);

        // A cluster the endpoint lacks: UNSUPPORTED_CLUSTER, server to client, no
        // Default Response asked for in return
        let read_on_off = [0x00, 0x10, 0x00, 0x00, 0x00];
        assert_eq!(
            receive(&mut application, 1, ON_OFF_CLUSTER_ID, true, &read_on_off),
            [(1, vec![0x18, 0x10, 0x0B, 0x00, 0xC3])]
        );
        // The same, broadcast: discarded silently
        assert_eq!(
            receive(&mut application, 1, ON_OFF_CLUSTER_ID, false, &read_on_off),
            []
        );

        // A cluster-specific command Basic does not implement fails even when no
        // Default Response was asked for
        assert_eq!(
            receive(
                &mut application,
                1,
                basic::CLUSTER_ID,
                true,
                &[0x11, 0x20, 0x00]
            ),
            [(1, vec![0x18, 0x20, 0x0B, 0x00, 0x81])]
        );

        // A Read Attributes Response is the only response, even with the Default
        // Response asked for. ZCLVersion reads 8
        assert_eq!(
            receive(
                &mut application,
                1,
                basic::CLUSTER_ID,
                true,
                &[0x00, 0x30, 0x00, 0x00, 0x00]
            ),
            [(1, vec![0x18, 0x30, 0x01, 0x00, 0x00, 0x00, 0x20, 0x08])]
        );

        // Writing a read-only attribute: READ_ONLY in a Write Attributes Response
        assert_eq!(
            receive(
                &mut application,
                1,
                basic::CLUSTER_ID,
                true,
                &[0x00, 0x31, 0x02, 0x00, 0x00, 0x20, 0x09]
            ),
            [(1, vec![0x18, 0x31, 0x04, 0x88, 0x00, 0x00])]
        );

        // A Default Response is never answered
        assert_eq!(
            receive(
                &mut application,
                1,
                basic::CLUSTER_ID,
                true,
                &[0x00, 0x40, 0x0B, 0x00, 0x81]
            ),
            []
        );
    }

    #[test]
    fn broadcast_endpoint_reaches_only_endpoints_with_the_cluster() {
        let mut application = Application::new(vec![
            endpoint(2, vec![ON_OFF_CLUSTER_ID]),
            endpoint(1, vec![]),
        ]);

        // Both serve Basic: both answer a read, though it is not unicast
        let read_basic = [0x10, 0x50, 0x00, 0x00, 0x00];
        let replies = receive(
            &mut application,
            BROADCAST_ENDPOINT,
            basic::CLUSTER_ID,
            true,
            &read_basic,
        );
        assert_eq!(
            replies
                .iter()
                .map(|(endpoint, _)| *endpoint)
                .collect::<Vec<_>>(),
            [1, 2]
        );

        // Only endpoint 2 has On/Off, as a client: the command is not for its client
        // side, but through the broadcast endpoint the error goes unanswered
        let read_on_off = [0x00, 0x60, 0x00, 0x00, 0x00];
        assert_eq!(
            receive(
                &mut application,
                BROADCAST_ENDPOINT,
                ON_OFF_CLUSTER_ID,
                true,
                &read_on_off
            ),
            []
        );
    }

    #[test]
    fn read_attributes_falls_back_to_insufficient_space_then_stops() {
        let mut application = Application::new(vec![endpoint(1, vec![])]);

        // ZCLVersion, the 20-byte manufacturer name, the model
        let read = [0x00, 0x70, 0x00, 0x00, 0x00, 0x04, 0x00, 0x05, 0x00];

        assert_eq!(
            receive_within(&mut application, 1, basic::CLUSTER_ID, true, &read, 13),
            [(
                1,
                vec![
                    0x18, 0x70, 0x01, // The header
                    0x00, 0x00, 0x00, 0x20, 0x08, // ZCLVersion: SUCCESS, uint8, 8
                    0x04, 0x00,
                    0x89, // The manufacturer name does not fit
                          // The model does not fit even as a status record
                ]
            )]
        );
    }
}
