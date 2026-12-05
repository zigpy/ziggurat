//! The NWK join and rejoin procedures of a router: network discovery, joining a network
//! (BDB 9.8 steering), and rejoining the network it lost (BDB 10.1).
//!
//! Like `ziggurat-zigbee`, this crate is sans-io: the driver passes in received frames,
//! transmit results and the time, and executes the [`Action`]s that come back.

#![no_std]

extern crate alloc;

pub mod attach;
pub mod discovery;
pub mod rejoin;
pub mod steering;

use core::time::Duration;

use ziggurat_ieee_802154::types::{Eui64, Key, Nwk, PanId};

pub use discovery::{ChannelMask, Scan, ScanPurpose};
pub use rejoin::{Rejoin, RejoinConfig, RejoinError, Rejoined};
pub use steering::{Steering, SteeringConfig, SteeringError, SteeringRetries};

/// 802.15.4 aBaseSuperframeDuration on the 2.4 GHz PHY: 960 symbols of 16 us.
pub const BASE_SUPERFRAME_DURATION: Duration = Duration::from_micros(960 * 16);

/// 802.15.4 macResponseWaitTime: how long a parent may take to have the response to a
/// request ready.
pub const MAC_RESPONSE_WAIT_TIME: Duration = Duration::from_micros(32 * 960 * 16);

pub use ziggurat_zigbee::constants::APS_SECURITY_TIMEOUT;

/// The short address of a device that is not on a network (nwkNetworkAddress default).
pub const NO_SHORT_ADDRESS: Nwk = Nwk(0xFFFF);

/// How the radio must be set up before the actions that follow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadioSetup {
    pub channel: u8,
    pub pan_id: PanId,
    pub short_address: Nwk,
    /// Receive frames for any destination. A scan needs it to hear beacons.
    pub promiscuous: bool,
}

/// A decision for the driver to execute, in order. After each send, the driver reports
/// the result with `handle_transmitted`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Radio(RadioSetup),
    /// Broadcast a beacon request, without an ack.
    SendBeaconRequest,
    /// Send an association request from our extended address, with the capabilities
    /// of a router (spec Table 3-71), and an ack request.
    SendAssociationRequest {
        pan_id: PanId,
        parent: Nwk,
    },
    /// Send a data request from our extended address, with an ack request, to fetch the
    /// association response the parent holds for us.
    SendDataRequest {
        pan_id: PanId,
        parent: Nwk,
    },
    /// Send a NWK rejoin request (spec 3.4.6) from our network address to the parent,
    /// with the capabilities of a router and an ack request. A secured request is
    /// secured with the network key.
    SendRejoinRequest {
        pan_id: PanId,
        parent: Nwk,
        secured: bool,
    },
    /// Steering runs again after a wait. Choose a random wait of up to `max_wait` and
    /// pass it to `Steering::retry_after`.
    WaitBeforeRetry {
        max_wait: Duration,
    },
    /// Steering is over. No actions follow.
    Done(Result<Joined, SteeringError>),
    /// The rejoin is over. No actions follow.
    RejoinDone(Result<Rejoined, RejoinError>),
}

/// What a successful join learned: everything a router needs to start on the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Joined {
    pub channel: u8,
    pub pan_id: PanId,
    pub extended_pan_id: Eui64,
    pub update_id: u8,
    pub network_address: Nwk,
    pub parent: Nwk,
    /// From the source of the parent's association response.
    pub parent_ieee: Eui64,
    /// The LQI of the parent's beacon.
    pub parent_lqi: u8,
    pub depth: u8,
    pub network_key: Key,
    pub network_key_seq_number: u8,
    pub trust_center: Eui64,
}
