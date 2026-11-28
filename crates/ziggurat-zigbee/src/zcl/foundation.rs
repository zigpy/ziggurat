//! The ZCL global commands (ZCL 2.5) we answer: reading attributes, and the Default
//! Response.

use abstract_bits::abstract_bits;
use num_enum::TryFromPrimitive;
use ziggurat_ieee_802154::{FrameWriter, TooLong};

use super::types::AttributeValue;

/// ZCL Table 2-3: global command identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromPrimitive)]
#[repr(u8)]
pub enum GlobalCommandId {
    ReadAttributes = 0x00,
    ReadAttributesResponse = 0x01,
    WriteAttributes = 0x02,
    WriteAttributesUndivided = 0x03,
    WriteAttributesResponse = 0x04,
    WriteAttributesNoResponse = 0x05,
    ConfigureReporting = 0x06,
    ConfigureReportingResponse = 0x07,
    ReadReportingConfiguration = 0x08,
    ReadReportingConfigurationResponse = 0x09,
    ReportAttributes = 0x0A,
    DefaultResponse = 0x0B,
    DiscoverAttributes = 0x0C,
    DiscoverAttributesResponse = 0x0D,
    ReadAttributesStructured = 0x0E,
    WriteAttributesStructured = 0x0F,
    WriteAttributesStructuredResponse = 0x10,
    DiscoverCommandsReceived = 0x11,
    DiscoverCommandsReceivedResponse = 0x12,
    DiscoverCommandsGenerated = 0x13,
    DiscoverCommandsGeneratedResponse = 0x14,
    DiscoverAttributesExtended = 0x15,
    DiscoverAttributesExtendedResponse = 0x16,
}

/// ZCL Table 2-12 (partial): the status codes that are not deprecated.
#[abstract_bits(bits = 8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    Success = 0x00,
    Failure = 0x01,
    NotAuthorized = 0x7E,
    MalformedCommand = 0x80,
    UnsupCommand = 0x81,
    InvalidField = 0x85,
    UnsupportedAttribute = 0x86,
    InvalidValue = 0x87,
    ReadOnly = 0x88,
    InsufficientSpace = 0x89,
    NotFound = 0x8B,
    UnreportableAttribute = 0x8C,
    InvalidDataType = 0x8D,
    InvalidSelector = 0x8E,
    Timeout = 0x94,
    UnsupportedCluster = 0xC3,
}

/// ZCL 2.5.2.1: one read attribute status record. The data type and value follow
/// only on success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadAttributeStatusRecord<'a> {
    pub attribute_id: u16,
    pub result: Result<AttributeValue<'a>, Status>,
}

impl ReadAttributeStatusRecord<'_> {
    pub fn serialize(&self, writer: &mut FrameWriter) -> Result<(), TooLong> {
        writer.extend(&self.attribute_id.to_le_bytes())?;

        match &self.result {
            Ok(value) => {
                writer.bits(&Status::Success)?;
                writer.bits(&value.data_type())?;
                value.serialize(writer)
            }
            Err(status) => writer.bits(status),
        }
    }
}

/// ZCL 2.5.12.
#[abstract_bits]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultResponse {
    pub command_id: u8,
    pub status: Status,
}
