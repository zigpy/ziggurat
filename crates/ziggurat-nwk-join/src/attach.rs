//! One attempt to join through one parent: MAC association, then the wait for the
//! network key (spec 3.6.1.6.1.1).

use alloc::collections::VecDeque;
use core::time::Duration;

use ziggurat_ieee_802154::types::{Eui64, Key, Nwk, PanId};
use ziggurat_ieee_802154::{
    Ieee802154Address, Ieee802154AssociationStatus, Ieee802154CommandPayload, Ieee802154Frame,
};
use ziggurat_zigbee::Instant;
use ziggurat_zigbee::aps::frame::{
    ApsCommandFrameCommand, ApsFrameType, ApsStandardKeyType, ApsTransportKeyDescriptor,
    EncryptedApsCommandFrame,
};
use ziggurat_zigbee::constants::MAX_DEPTH;
use ziggurat_zigbee::crypto::key_transport_key;
use ziggurat_zigbee::nwk::frame::{
    EncryptedNwkFrame, NwkFrameType, NwkSecurityHeaderKeyId, is_assignable,
};

use crate::discovery::PotentialParent;
use crate::{APS_SECURITY_TIMEOUT, Action, Joined, NO_SHORT_ADDRESS, RadioSetup};

/// The source of the network key in a distributed security network (spec 4.4.2.3).
const DISTRIBUTED_TRUST_CENTER: Eui64 = Eui64([0xFF; 8]);

/// Why an attempt failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachError {
    /// The parent did not acknowledge our association request or data request.
    NoAck,
    /// No association response came after the data request.
    NoResponse,
    Denied(Ieee802154AssociationStatus),
    /// The parent gave us an address no device may hold.
    InvalidAddress(Nwk),
    /// No network key came within apsSecurityTimeOutPeriod (NLME-JOIN status NO_KEY).
    NoKey,
}

#[derive(Debug)]
enum State {
    /// Waiting for the association request to be acknowledged.
    RequestSent,
    /// The parent has the request. Poll for the response at `poll_at`.
    ResponseWait {
        poll_at: Instant,
    },
    /// Waiting for the data request to be acknowledged.
    PollSent,
    AwaitingResponse {
        deadline: Instant,
    },
    AwaitingKey {
        address: Nwk,
        parent_ieee: Eui64,
        deadline: Instant,
    },
}

#[derive(Debug)]
pub struct Attach {
    parent: PotentialParent,
    /// macResponseWaitTime
    response_wait_time: Duration,
    state: State,
}

impl Attach {
    /// Program the radio for the parent's network and send the association request.
    pub fn start(
        parent: PotentialParent,
        response_wait_time: Duration,
        actions: &mut VecDeque<Action>,
    ) -> Self {
        tracing::debug!("Associating with {parent:?}");

        actions.push_back(Action::Radio(RadioSetup {
            channel: parent.channel,
            pan_id: parent.pan_id,
            short_address: NO_SHORT_ADDRESS,
            promiscuous: false,
        }));
        actions.push_back(Action::SendAssociationRequest {
            pan_id: parent.pan_id,
            parent: parent.address,
        });

        Self {
            parent,
            response_wait_time,
            state: State::RequestSent,
        }
    }

    pub const fn next_timeout(&self) -> Option<Instant> {
        match self.state {
            State::ResponseWait { poll_at } => Some(poll_at),
            State::AwaitingResponse { deadline } | State::AwaitingKey { deadline, .. } => {
                Some(deadline)
            }
            State::RequestSent | State::PollSent => None,
        }
    }

    pub fn handle_transmitted(
        &mut self,
        now: Instant,
        acked: bool,
    ) -> Option<Result<Joined, AttachError>> {
        match self.state {
            State::RequestSent | State::PollSent if !acked => Some(Err(AttachError::NoAck)),
            State::RequestSent => {
                self.state = State::ResponseWait {
                    poll_at: now + self.response_wait_time,
                };
                None
            }
            // 802.15.4 6.7.3 expects the response soon after the poll's ack, but sets no
            // bound. Our own bound: another macResponseWaitTime.
            State::PollSent => {
                self.state = State::AwaitingResponse {
                    deadline: now + self.response_wait_time,
                };
                None
            }
            State::ResponseWait { .. }
            | State::AwaitingResponse { .. }
            | State::AwaitingKey { .. } => None,
        }
    }

    pub fn handle_timeout(
        &mut self,
        now: Instant,
        actions: &mut VecDeque<Action>,
    ) -> Option<Result<Joined, AttachError>> {
        match self.state {
            State::ResponseWait { poll_at } if now >= poll_at => {
                actions.push_back(Action::SendDataRequest {
                    pan_id: self.parent.pan_id,
                    parent: self.parent.address,
                });
                self.state = State::PollSent;
                None
            }
            State::AwaitingResponse { deadline } if now >= deadline => {
                Some(Err(AttachError::NoResponse))
            }
            State::AwaitingKey { deadline, .. } if now >= deadline => Some(Err(AttachError::NoKey)),
            _ => None,
        }
    }

    pub fn handle_frame(
        &mut self,
        now: Instant,
        frame: &Ieee802154Frame<&[u8]>,
        ieee_address: Eui64,
        tc_link_key: &Key,
        actions: &mut VecDeque<Action>,
    ) -> Option<Result<Joined, AttachError>> {
        match self.state {
            State::AwaitingKey {
                address,
                parent_ieee,
                ..
            } => {
                let joined =
                    self.network_key(frame, address, parent_ieee, ieee_address, tc_link_key)?;
                Some(Ok(joined))
            }
            // 802.15.4 6.4.1: the response is sent indirectly, after our poll. One
            // before it is late, from an earlier attempt.
            State::RequestSent | State::ResponseWait { .. } => None,
            State::PollSent | State::AwaitingResponse { .. } => {
                let (address, parent_ieee, status) =
                    association_response(frame, ieee_address, self.parent.pan_id)?;

                if status != Ieee802154AssociationStatus::AssociationSuccessful {
                    return Some(Err(AttachError::Denied(status)));
                }
                if !is_assignable(address) {
                    return Some(Err(AttachError::InvalidAddress(address)));
                }

                tracing::debug!("Associated with {:?} as {address:?}", self.parent.address);
                actions.push_back(Action::Radio(RadioSetup {
                    channel: self.parent.channel,
                    pan_id: self.parent.pan_id,
                    short_address: address,
                    promiscuous: false,
                }));
                self.state = State::AwaitingKey {
                    address,
                    parent_ieee,
                    deadline: now + APS_SECURITY_TIMEOUT,
                };
                None
            }
        }
    }

    /// Spec 4.6.3.2: the trust center sends the network key in an APS transport key
    /// command, encrypted with the key-transport key derived from the trust center link
    /// key. The NWK frame is not secured: we have no network key yet.
    fn network_key(
        &self,
        frame: &Ieee802154Frame<&[u8]>,
        address: Nwk,
        parent_ieee: Eui64,
        ieee_address: Eui64,
        tc_link_key: &Key,
    ) -> Option<Joined> {
        let Ieee802154Frame::Data(data_frame) = frame else {
            return None;
        };

        if data_frame.header.frame_control.security_enabled
            || data_frame.header.dest_pan_id != Some(self.parent.pan_id)
        {
            return None;
        }
        match data_frame.header.dest_address {
            Some(Ieee802154Address::Nwk(nwk)) if nwk == address => {}
            Some(Ieee802154Address::Eui64(eui64)) if eui64 == ieee_address => {}
            _ => return None,
        }

        let nwk_frame = EncryptedNwkFrame::from_bytes(data_frame.payload).ok()?;
        let nwk_control = &nwk_frame.nwk_header.frame_control;
        if nwk_control.security
            || nwk_control.frame_type != NwkFrameType::Data
            || nwk_frame.nwk_header.destination != address
        {
            return None;
        }

        let aps_frame = EncryptedApsCommandFrame::from_bytes(nwk_frame.ciphertext).ok()?;
        if aps_frame.frame_control.frame_type != ApsFrameType::Command
            || !aps_frame.frame_control.security
            || aps_frame.aux_header.security_control.key_id
                != NwkSecurityHeaderKeyId::KeyTransportKey
        {
            return None;
        }

        let Ok(command_frame) = aps_frame.decrypt(&key_transport_key(tc_link_key)) else {
            tracing::warn!("Could not decrypt a transport key command with our link key");
            return None;
        };

        let ApsCommandFrameCommand::TransportKey(transport_key) = command_frame.command else {
            return None;
        };
        let ApsTransportKeyDescriptor::NetworkKey(descriptor) = transport_key.key_descriptor else {
            return None;
        };
        if transport_key.standard_key_type != ApsStandardKeyType::StandardNetworkKey
            || descriptor.destination_address != ieee_address
        {
            return None;
        }

        // A distributed security network has no trust center to exchange our link key
        // with. Its key ends the attempt, so steering moves on to another parent.
        if descriptor.source_address == DISTRIBUTED_TRUST_CENTER {
            tracing::warn!("Ignoring the network key of a distributed security network");
            return None;
        }

        Some(Joined {
            channel: self.parent.channel,
            pan_id: self.parent.pan_id,
            extended_pan_id: self.parent.extended_pan_id,
            update_id: self.parent.update_id,
            network_address: address,
            parent: self.parent.address,
            parent_ieee,
            parent_lqi: self.parent.lqi,
            depth: (self.parent.depth + 1).min(MAX_DEPTH),
            network_key: descriptor.key,
            network_key_seq_number: descriptor.sequence_number,
            trust_center: descriptor.source_address,
        })
    }
}

/// The address we are given, the parent's extended address and the status, from an
/// association response addressed to us on `pan_id`. 802.15.4 7.5.3 sends it from the
/// parent's extended address.
fn association_response(
    frame: &Ieee802154Frame<&[u8]>,
    ieee_address: Eui64,
    pan_id: PanId,
) -> Option<(Nwk, Eui64, Ieee802154AssociationStatus)> {
    let Ieee802154Frame::Command(command_frame) = frame else {
        return None;
    };
    if command_frame.header.dest_address != Some(Ieee802154Address::Eui64(ieee_address))
        || command_frame.header.dest_pan_id != Some(pan_id)
    {
        return None;
    }
    let Ieee802154CommandPayload::AssociationResponse(response) = &command_frame.command_payload
    else {
        return None;
    };
    let Some(Ieee802154Address::Eui64(parent_ieee)) = command_frame.header.src_address else {
        return None;
    };

    Some((
        response.short_address,
        parent_ieee,
        response.association_status,
    ))
}
