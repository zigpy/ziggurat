//! The application endpoints a router serves itself, and the ZCL reception rules.
//!
//! ZCL 2.3.2: which endpoints a frame reaches, which commands they answer, and when a
//! Default Response goes back. On the coordinator the client answers ZCL, and the stack
//! serves no endpoints.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt::Debug;
use ziggurat_ieee_802154::{TooLong, write_frame};

use super::foundation::{DefaultResponse, GlobalCommandId, ReadAttributeStatusRecord, Status};
use super::frame::{Direction, FrameType, ZclHeader};
use super::types::AttributeValue;
use crate::aps::asdu::AsduWriter;
use crate::aps::frame::{ApsDataFrame, ApsDeliveryMode, MAX_ASDU_SIZE};
use crate::zdp::SimpleDescriptor;

/// ZCL 2.3.2.1: a frame to this endpoint reaches every endpoint with the cluster.
pub const BROADCAST_ENDPOINT: u8 = 0xFF;

/// ZCL 2.3.4.5.1: the global attribute every cluster has.
pub const CLUSTER_REVISION_ATTRIBUTE_ID: u16 = 0xFFFD;

/// The server side of a cluster.
pub trait ClusterServer: Debug + Send {
    fn cluster_id(&self) -> u16;

    /// The value of an attribute, or `None` if the server lacks it. Every server has
    /// ClusterRevision.
    fn read(&self, attribute_id: u16) -> Option<AttributeValue<'_>>;
}

/// One application endpoint, with the server side of its clusters. Its client clusters
/// only appear in its simple descriptor.
#[derive(Debug)]
pub struct Endpoint {
    pub endpoint: u8,
    pub profile_id: u16,
    pub device_id: u16,
    pub device_version: u8,
    pub servers: Vec<Box<dyn ClusterServer>>,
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
            input_clusters: self
                .servers
                .iter()
                .map(|server| server.cluster_id())
                .collect(),
            output_clusters: self.client_clusters.clone(),
        }
    }

    fn server(&self, cluster_id: u16) -> Option<&dyn ClusterServer> {
        self.servers
            .iter()
            .find(|server| server.cluster_id() == cluster_id)
            .map(|server| &**server)
    }

    fn has_cluster(&self, cluster_id: u16) -> bool {
        self.server(cluster_id).is_some() || self.client_clusters.contains(&cluster_id)
    }

    /// Answer one command. We answer Read Attributes on the server side of a cluster,
    /// and refuse every other command.
    fn receive<'a>(
        &'a self,
        header: &ZclHeader,
        payload: &'a [u8],
        cluster_id: u16,
        unicast: bool,
    ) -> Option<Response<'a>> {
        // ZCL 2.5.12.2: a Default Response is never answered, whatever it carries
        if header.frame_type == FrameType::Global
            && header.command_id == GlobalCommandId::DefaultResponse as u8
        {
            return None;
        }

        let status = if !self.has_cluster(cluster_id) {
            Status::UnsupportedCluster
        } else if let Some(server) = self.server(cluster_id)
            && header.frame_type == FrameType::Global
            && header.command_id == GlobalCommandId::ReadAttributes as u8
            && header.direction == Direction::ClientToServer
            && header.manufacturer_code.is_none()
        {
            return Some(Response::ReadAttributes {
                server,
                attribute_ids: payload,
            });
        } else {
            Status::UnsupCommand
        };

        // ZCL 2.5.12.2: a command that failed draws a Default Response, whatever the
        // sender asked for, unless it was sent to many devices
        unicast.then_some(Response::Default(DefaultResponse {
            command_id: header.command_id,
            status,
        }))
    }
}

/// The application endpoints the stack serves.
#[derive(Debug, Default)]
pub struct Application {
    /// Sorted by endpoint.
    endpoints: Vec<Endpoint>,
}

impl Application {
    /// Add an endpoint. Endpoints are set up once, so adding one twice is a bug.
    pub fn add(&mut self, endpoint: Endpoint) {
        assert!(
            (1..=240).contains(&endpoint.endpoint),
            "endpoint {} is not an application endpoint",
            endpoint.endpoint
        );

        match self
            .endpoints
            .binary_search_by_key(&endpoint.endpoint, |existing| existing.endpoint)
        {
            Ok(_) => panic!("endpoint {} is already served", endpoint.endpoint),
            Err(index) => self.endpoints.insert(index, endpoint),
        }
    }

    /// ZCL 2.3.2: the replies to a received frame, one per endpoint that answers.
    /// `broadcast` is whether the NWK frame was broadcast.
    pub fn receive<'a>(
        &'a self,
        aps: &'a ApsDataFrame,
        broadcast: bool,
    ) -> impl Iterator<Item = Reply<'a>> + 'a {
        // ZCL 2.3.2.1: the broadcast endpoint reaches only the endpoints with the
        // cluster, and never draws error responses
        let broadcast_endpoint = aps.destination_endpoint == Some(BROADCAST_ENDPOINT);
        let unicast = !broadcast
            && !broadcast_endpoint
            && aps.frame_control.delivery_mode == ApsDeliveryMode::Unicast;

        // A header we cannot parse has no transaction to answer
        ZclHeader::parse(&aps.asdu)
            .ok()
            .into_iter()
            .flat_map(move |(header, payload)| {
                self.endpoints
                    .iter()
                    .filter(move |endpoint| {
                        if broadcast_endpoint {
                            endpoint.has_cluster(aps.cluster_id)
                        } else {
                            aps.destination_endpoint == Some(endpoint.endpoint)
                        }
                    })
                    .filter_map(move |endpoint| {
                        let response =
                            endpoint.receive(&header, payload, aps.cluster_id, unicast)?;

                        Some(Reply {
                            source_endpoint: endpoint.endpoint,
                            header: header.response(FrameType::Global, response.command_id()),
                            response,
                        })
                    })
            })
    }
}

/// A ZCL frame that goes back to the sender of a received one, from `source_endpoint`.
#[derive(Debug)]
pub struct Reply<'a> {
    pub source_endpoint: u8,
    pub header: ZclHeader,
    pub response: Response<'a>,
}

#[derive(Debug)]
pub enum Response<'a> {
    /// ZCL 2.5.2: the attributes are read as the response is written. Each identifier
    /// takes two bytes. A trailing odd byte is ignored like any appended octets (ZCL
    /// 2.3.2).
    ReadAttributes {
        server: &'a dyn ClusterServer,
        attribute_ids: &'a [u8],
    },
    Default(DefaultResponse),
}

impl Response<'_> {
    const fn command_id(&self) -> u8 {
        match self {
            Self::ReadAttributes { .. } => GlobalCommandId::ReadAttributesResponse as u8,
            Self::Default(_) => GlobalCommandId::DefaultResponse as u8,
        }
    }
}

impl Reply<'_> {
    pub fn serialize(&self, asdu: &mut AsduWriter) -> Result<(), TooLong> {
        self.header.serialize(asdu.writer())?;

        match &self.response {
            Response::ReadAttributes {
                server,
                attribute_ids,
            } => {
                write_read_records(*server, attribute_ids, asdu);
                Ok(())
            }
            Response::Default(response) => asdu.writer().bits(response),
        }
    }
}

/// ZCL 2.5.1.3: a status record for each requested attribute, within the fill limit. A
/// record that does not fit is replaced by an INSUFFICIENT_SPACE record. When that does
/// not fit either, the response ends there.
fn write_read_records(server: &dyn ClusterServer, attribute_ids: &[u8], asdu: &mut AsduWriter) {
    for &attribute_id in attribute_ids.as_chunks::<2>().0 {
        let attribute_id = u16::from_le_bytes(attribute_id);

        let record = ReadAttributeStatusRecord {
            attribute_id,
            result: server
                .read(attribute_id)
                .ok_or(Status::UnsupportedAttribute),
        };

        if append_record(asdu, &record) {
            continue;
        }

        let record = ReadAttributeStatusRecord {
            attribute_id,
            result: Err(Status::InsufficientSpace),
        };

        if !append_record(asdu, &record) {
            return;
        }
    }
}

/// Append a whole record within the fill limit, or nothing.
fn append_record(asdu: &mut AsduWriter, record: &ReadAttributeStatusRecord) -> bool {
    write_frame::<MAX_ASDU_SIZE>(|writer| record.serialize(writer)).is_ok_and(|bytes| {
        bytes.len() <= asdu.fill_remaining() && asdu.writer().extend(&bytes).is_ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aps::frame::{ApsFrameControl, ApsFrameType, Asdu};
    use crate::zcl::clusters::basic::{self, Basic};
    use alloc::vec;

    const ON_OFF_CLUSTER_ID: u16 = 0x0006;

    fn endpoint(endpoint: u8, client_clusters: Vec<u16>) -> Endpoint {
        Endpoint {
            endpoint,
            profile_id: 0x0104,
            device_id: 0x0008,
            device_version: 0,
            servers: vec![Box::new(Basic {
                manufacturer_name: "xxxxxxxxxxxxxxxxxxxx",
                model_identifier: "model",
            })],
            client_clusters,
        }
    }

    fn receive_within(
        application: &Application,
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
            .receive(&aps, !unicast)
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
        application: &Application,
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
        let mut application = Application::default();
        application.add(endpoint(1, vec![]));

        // A cluster the endpoint lacks: UNSUPPORTED_CLUSTER, server to client, no
        // Default Response asked for in return
        let read_on_off = [0x00, 0x10, 0x00, 0x00, 0x00];
        assert_eq!(
            receive(&application, 1, ON_OFF_CLUSTER_ID, true, &read_on_off),
            [(1, vec![0x18, 0x10, 0x0B, 0x00, 0xC3])]
        );
        // The same, broadcast: discarded silently
        assert_eq!(
            receive(&application, 1, ON_OFF_CLUSTER_ID, false, &read_on_off),
            []
        );

        // A cluster-specific command Basic does not implement fails even when no
        // Default Response was asked for
        assert_eq!(
            receive(
                &application,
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
                &application,
                1,
                basic::CLUSTER_ID,
                true,
                &[0x00, 0x30, 0x00, 0x00, 0x00]
            ),
            [(1, vec![0x18, 0x30, 0x01, 0x00, 0x00, 0x00, 0x20, 0x08])]
        );

        // A Default Response is never answered
        assert_eq!(
            receive(
                &application,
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
        let mut application = Application::default();
        application.add(endpoint(1, vec![]));
        application.add(endpoint(2, vec![ON_OFF_CLUSTER_ID]));

        // Both serve Basic: both answer a read, though it is not unicast
        let read_basic = [0x10, 0x50, 0x00, 0x00, 0x00];
        let replies = receive(
            &application,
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
                &application,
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
        let mut application = Application::default();
        application.add(endpoint(1, vec![]));

        // ZCLVersion, the 20-byte manufacturer name, the model
        let read = [0x00, 0x70, 0x00, 0x00, 0x00, 0x04, 0x00, 0x05, 0x00];

        assert_eq!(
            receive_within(&application, 1, basic::CLUSTER_ID, true, &read, 13),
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
