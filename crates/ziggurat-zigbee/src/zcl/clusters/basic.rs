//! The Basic cluster server (ZCL 3.2): what the device is and how it is powered.

use crate::zcl::application::{CLUSTER_REVISION_ATTRIBUTE_ID, ClusterServer};
use crate::zcl::types::AttributeValue;

pub const CLUSTER_ID: u16 = 0x0000;

/// ZCL 3.2.1.1: the newest revision in the cluster's revision history.
const CLUSTER_REVISION: u16 = 3;

/// The revision of the ZCL this implementation follows.
const ZCL_VERSION: u8 = 8;

/// ZCL Table 3-8: mains (single phase). The node descriptor reports mains power too.
const POWER_SOURCE_MAINS: u8 = 0x01;

/// ZCL 3.2.2.2.4, 3.2.2.2.5: the most bytes of the manufacturer name and model.
const MAX_NAME_LENGTH: usize = 32;

const ZCL_VERSION_ATTRIBUTE_ID: u16 = 0x0000;
const MANUFACTURER_NAME_ATTRIBUTE_ID: u16 = 0x0004;
const MODEL_IDENTIFIER_ATTRIBUTE_ID: u16 = 0x0005;
const POWER_SOURCE_ATTRIBUTE_ID: u16 = 0x0007;

/// The mandatory attributes, and the manufacturer name and model that zigpy's interview
/// and ZHA's availability check read.
#[derive(Debug)]
pub struct Basic {
    /// At most 32 bytes.
    pub manufacturer_name: &'static str,
    /// At most 32 bytes.
    pub model_identifier: &'static str,
}

impl ClusterServer for Basic {
    fn cluster_id(&self) -> u16 {
        CLUSTER_ID
    }

    fn read(&self, attribute_id: u16) -> Option<AttributeValue<'_>> {
        Some(match attribute_id {
            ZCL_VERSION_ATTRIBUTE_ID => AttributeValue::Uint8(ZCL_VERSION),
            MANUFACTURER_NAME_ATTRIBUTE_ID => name(self.manufacturer_name),
            MODEL_IDENTIFIER_ATTRIBUTE_ID => name(self.model_identifier),
            POWER_SOURCE_ATTRIBUTE_ID => AttributeValue::Enum8(POWER_SOURCE_MAINS),
            CLUSTER_REVISION_ATTRIBUTE_ID => AttributeValue::Uint16(CLUSTER_REVISION),
            _ => return None,
        })
    }
}

fn name(value: &str) -> AttributeValue<'_> {
    assert!(
        value.len() <= MAX_NAME_LENGTH,
        "{value:?} is longer than {MAX_NAME_LENGTH} bytes"
    );
    AttributeValue::CharacterString(Some(value.as_bytes()))
}
