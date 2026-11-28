//! The server side of a cluster: the attributes it declares and the commands it carries
//! out.
//!
//! A cluster supplies only its own attributes and commands through [`Cluster`]. The
//! general commands work the same on every cluster and live here: the ClusterRevision
//! attribute, and the existence, data type and access checks of reads and writes.

use alloc::vec::Vec;
use core::fmt::Debug;

use super::application::Response;
use super::foundation::{
    GlobalCommandId, ReadAttributeStatusRecord, ReadAttributes, ReadAttributesResponse, Status,
    WriteAttributeRecord, WriteAttributeStatusRecord, WriteAttributes, WriteAttributesResponse,
};
use super::frame::ZclHeader;
use super::types::{AttributeValue, DataType};
use crate::Instant;

/// ZCL 2.3.4.4: whether an attribute can be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    ReadWrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attribute {
    pub id: u16,
    pub data_type: DataType,
    pub access: Access,
}

/// What a received command led to, before the Default Response rules apply.
#[derive(Debug)]
pub enum Outcome {
    /// A response command of its own.
    Respond(Response),
    /// No response command: a Default Response may report the status.
    Status(Status),
    /// Nothing goes back, not even a Default Response.
    Silent,
}

/// A cluster's server side. Methods take the current time, for clusters whose state
/// changes over time; a cluster never reads a clock.
pub trait Cluster: Debug + Send {
    fn id(&self) -> u16;

    /// The value of the ClusterRevision attribute.
    fn revision(&self) -> u16;

    /// The cluster's own attributes. ClusterRevision is added for every cluster.
    fn attributes(&self) -> &[Attribute];

    /// The current value of one of [`Self::attributes`], of its declared type.
    fn read(&self, attribute_id: u16, now: Instant) -> AttributeValue;

    /// Check a write to a writable attribute, of its declared type, before it happens:
    /// INVALID_VALUE for a value out of range, NOT_AUTHORIZED when writes are not
    /// accepted now.
    fn check_write(&self, _attribute_id: u16, _value: &AttributeValue) -> Result<(), Status> {
        Ok(())
    }

    /// Write a value that passed [`Self::check_write`].
    fn write(&mut self, attribute_id: u16, _value: AttributeValue, _now: Instant) {
        unreachable!(
            "cluster {:#06x} declares attribute {attribute_id:#06x} writable but cannot write it",
            self.id()
        )
    }

    /// Carry out a cluster-specific command sent to the server.
    fn command(&mut self, _header: &ZclHeader, _payload: &[u8], _now: Instant) -> Outcome {
        Outcome::Status(Status::UnsupCommand)
    }
}

impl dyn Cluster + '_ {
    /// Carry out a general command (ZCL 2.5) sent to the server.
    #[allow(clippy::option_if_let_else)]
    pub fn general_command(&mut self, command_id: u8, payload: &[u8], now: Instant) -> Outcome {
        match GlobalCommandId::try_from(command_id) {
            Ok(GlobalCommandId::ReadAttributes) => {
                let request = ReadAttributes::parse(payload);
                Outcome::Respond(Response::ReadAttributes(
                    self.read_attributes(&request, now),
                ))
            }
            Ok(GlobalCommandId::WriteAttributes) => match WriteAttributes::parse(payload) {
                Ok(request) => Outcome::Respond(Response::WriteAttributes(
                    self.write_attributes(request, now),
                )),
                Err(_) => Outcome::Status(Status::MalformedCommand),
            },
            // ZCL 2.5.12.2: a Default Response is never answered, whatever it carries
            Ok(GlobalCommandId::DefaultResponse) => Outcome::Silent,
            // The other forms of writing, reporting, discovery, and the responses to
            // commands we never send
            _ => Outcome::Status(Status::UnsupCommand),
        }
    }

    fn attribute(&self, attribute_id: u16) -> Option<Attribute> {
        self.attributes()
            .iter()
            .find(|attribute| attribute.id == attribute_id)
            .copied()
    }

    /// ZCL 2.5.1.3: a status record for each requested attribute.
    fn read_attributes(&self, request: &ReadAttributes, now: Instant) -> ReadAttributesResponse {
        let records = request
            .attribute_ids
            .iter()
            .map(|&attribute_id| ReadAttributeStatusRecord {
                attribute_id,
                result: self
                    .attribute(attribute_id)
                    .map(|attribute| self.read(attribute.id, now))
                    .ok_or(Status::UnsupportedAttribute),
            })
            .collect();

        ReadAttributesResponse { records }
    }

    /// ZCL 2.5.3.3: write every record that passes its checks.
    fn write_attributes(
        &mut self,
        request: WriteAttributes,
        now: Instant,
    ) -> WriteAttributesResponse {
        let mut failures = Vec::new();

        for record in request.records {
            match self.check_write_record(&record) {
                Ok(()) => self.write(record.attribute_id, record.value, now),
                Err(status) => failures.push(WriteAttributeStatusRecord {
                    status,
                    attribute_id: record.attribute_id,
                }),
            }
        }

        WriteAttributesResponse { failures }
    }

    /// ZCL 2.5.3.3: the checks of one write record, in the order the spec lists them.
    fn check_write_record(&self, record: &WriteAttributeRecord) -> Result<(), Status> {
        let attribute = self
            .attribute(record.attribute_id)
            .ok_or(Status::UnsupportedAttribute)?;

        if record.value.data_type() != attribute.data_type {
            return Err(Status::InvalidDataType);
        }

        if attribute.access == Access::Read {
            return Err(Status::ReadOnly);
        }

        self.check_write(record.attribute_id, &record.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// 0x0000 is a read-only uint8 of 7, 0x0001 a writable uint16 up to 100.
    #[derive(Debug, Default)]
    struct TestCluster {
        writable: u16,
    }

    const ATTRIBUTES: [Attribute; 2] = [
        Attribute {
            id: 0x0000,
            data_type: DataType::Uint8,
            access: Access::Read,
        },
        Attribute {
            id: 0x0001,
            data_type: DataType::Uint16,
            access: Access::ReadWrite,
        },
    ];

    impl Cluster for TestCluster {
        fn id(&self) -> u16 {
            0xFC00
        }

        fn revision(&self) -> u16 {
            1
        }

        fn attributes(&self) -> &[Attribute] {
            &ATTRIBUTES
        }

        fn read(&self, attribute_id: u16, _now: Instant) -> AttributeValue {
            match attribute_id {
                0x0000 => AttributeValue::Uint8(7),
                _ => AttributeValue::Uint16(self.writable),
            }
        }

        fn check_write(&self, _attribute_id: u16, value: &AttributeValue) -> Result<(), Status> {
            match value {
                AttributeValue::Uint16(value) if *value > 100 => Err(Status::InvalidValue),
                _ => Ok(()),
            }
        }

        fn write(&mut self, _attribute_id: u16, value: AttributeValue, _now: Instant) {
            let AttributeValue::Uint16(value) = value else {
                unreachable!()
            };
            self.writable = value;
        }
    }

    #[test]
    fn write_checks_run_in_spec_order() {
        let mut cluster = TestCluster::default();
        let record = |attribute_id, value| WriteAttributeRecord {
            attribute_id,
            value,
        };
        let failure = |status, attribute_id| WriteAttributeStatusRecord {
            status,
            attribute_id,
        };

        let response = (&mut cluster as &mut dyn Cluster).write_attributes(
            WriteAttributes {
                records: vec![
                    record(0x0009, AttributeValue::Uint8(1)),
                    // A wrong data type is reported before read-only or range
                    record(0x0000, AttributeValue::Uint16(1)),
                    record(0x0000, AttributeValue::Uint8(1)),
                    record(0x0001, AttributeValue::Uint16(200)),
                    record(0x0001, AttributeValue::Uint16(50)),
                ],
            },
            Instant::from_micros(0),
        );
        assert_eq!(
            response.failures,
            [
                failure(Status::UnsupportedAttribute, 0x0009),
                failure(Status::InvalidDataType, 0x0000),
                failure(Status::ReadOnly, 0x0000),
                failure(Status::InvalidValue, 0x0001),
            ]
        );
        assert_eq!(cluster.writable, 50);
    }
}
