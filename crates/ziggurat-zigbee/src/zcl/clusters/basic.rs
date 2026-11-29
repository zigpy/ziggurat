//! The Basic cluster server (ZCL 3.2): what the device is and how it is powered.

use alloc::string::String;

use crate::Instant;
use crate::zcl::cluster::{Access, Attribute, Cluster};
use crate::zcl::types::{AttributeValue, DataType};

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
/// ZCL 2.3.4.5.1.1: the global attribute every cluster has.
const CLUSTER_REVISION_ATTRIBUTE_ID: u16 = 0xFFFD;

const ATTRIBUTES: [Attribute; 5] = [
    Attribute {
        id: ZCL_VERSION_ATTRIBUTE_ID,
        data_type: DataType::Uint8,
        access: Access::Read,
    },
    Attribute {
        id: MANUFACTURER_NAME_ATTRIBUTE_ID,
        data_type: DataType::CharacterString,
        access: Access::Read,
    },
    Attribute {
        id: MODEL_IDENTIFIER_ATTRIBUTE_ID,
        data_type: DataType::CharacterString,
        access: Access::Read,
    },
    Attribute {
        id: POWER_SOURCE_ATTRIBUTE_ID,
        data_type: DataType::Enum8,
        access: Access::Read,
    },
    Attribute {
        id: CLUSTER_REVISION_ATTRIBUTE_ID,
        data_type: DataType::Uint16,
        access: Access::Read,
    },
];

/// The mandatory attributes, and the manufacturer name and model that zigpy's interview
/// and ZHA's availability check read.
#[derive(Debug)]
pub struct Basic {
    manufacturer_name: String,
    model_identifier: String,
}

impl Basic {
    /// Each name takes at most 32 bytes.
    pub fn new(manufacturer_name: &str, model_identifier: &str) -> Self {
        for name in [manufacturer_name, model_identifier] {
            assert!(
                name.len() <= MAX_NAME_LENGTH,
                "{name:?} is longer than {MAX_NAME_LENGTH} bytes"
            );
        }

        Self {
            manufacturer_name: manufacturer_name.into(),
            model_identifier: model_identifier.into(),
        }
    }
}

impl Cluster for Basic {
    fn id(&self) -> u16 {
        CLUSTER_ID
    }

    fn attributes(&self) -> &[Attribute] {
        &ATTRIBUTES
    }

    fn read(&self, attribute_id: u16, _now: Instant) -> AttributeValue {
        match attribute_id {
            ZCL_VERSION_ATTRIBUTE_ID => AttributeValue::Uint8(ZCL_VERSION),
            MANUFACTURER_NAME_ATTRIBUTE_ID => {
                AttributeValue::CharacterString(Some(self.manufacturer_name.as_bytes().to_vec()))
            }
            MODEL_IDENTIFIER_ATTRIBUTE_ID => {
                AttributeValue::CharacterString(Some(self.model_identifier.as_bytes().to_vec()))
            }
            POWER_SOURCE_ATTRIBUTE_ID => AttributeValue::Enum8(POWER_SOURCE_MAINS),
            CLUSTER_REVISION_ATTRIBUTE_ID => AttributeValue::Uint16(CLUSTER_REVISION),
            _ => unreachable!("only declared attributes are read"),
        }
    }
}
