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

const BROADCAST_PAN_ID: PanId = PanId(0xFFFF);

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
/// parent's extended address. Zigbee R23.2 Table D-3 also allows the broadcast PAN ID as
/// the destination, with the parent's PAN ID as the source PAN ID or none.
fn association_response(
    frame: &Ieee802154Frame<&[u8]>,
    ieee_address: Eui64,
    pan_id: PanId,
) -> Option<(Nwk, Eui64, Ieee802154AssociationStatus)> {
    let Ieee802154Frame::Command(command_frame) = frame else {
        return None;
    };
    let header = &command_frame.header;
    // With PAN ID compression, the source PAN ID is left out: the frame doesn't say which
    // network it is from
    let is_from_pan = header.dest_pan_id == Some(pan_id)
        || (header.dest_pan_id == Some(BROADCAST_PAN_ID)
            && (header.frame_control.pan_id_compression || header.src_pan_id == Some(pan_id)));
    if header.dest_address != Some(Ieee802154Address::Eui64(ieee_address)) || !is_from_pan {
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

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use ziggurat_ieee_802154::commands::Ieee802154AssociationResponseCommand;
    use ziggurat_ieee_802154::types::PanId;
    use ziggurat_ieee_802154::{
        Ieee802154AddressingMode, Ieee802154CommandFrame, Ieee802154DataFrame,
        Ieee802154FrameControl, Ieee802154FrameHeader, Ieee802154FrameType, Ieee802154FrameVersion,
    };
    use ziggurat_zigbee::aps::frame::{
        ApsAuxHeader, ApsCommandFrame, ApsDeliveryMode, ApsFrameControl, ApsNetworkKeyDescriptor,
        ApsTransportKeyCommandFrame,
    };
    use ziggurat_zigbee::nwk::frame::{
        NwkFrameControl, NwkHeader, NwkRouteDiscovery, NwkSecurityHeaderControlField,
        NwkSecurityLevel,
    };

    use super::*;

    const OUR_IEEE: Eui64 = Eui64([0x11; 8]);
    const PARENT_IEEE: Eui64 = Eui64([0x22; 8]);
    const TRUST_CENTER: Eui64 = Eui64([0x33; 8]);
    const PAN_ID: PanId = PanId(0x1234);
    const PARENT: Nwk = Nwk(0xABCD);
    const ADDRESS: Nwk = Nwk(0x2222);
    const NETWORK_KEY: Key = Key([0x44; 16]);

    fn tc_link_key() -> Key {
        Key::from_hex("5a6967426565416c6c69616e63653039")
    }

    fn parent() -> PotentialParent {
        PotentialParent {
            extended_pan_id: Eui64([0x55; 8]),
            channel: 15,
            pan_id: PAN_ID,
            address: PARENT,
            lqi: 200,
            update_id: 0,
            depth: 0,
        }
    }

    /// 802.15.4 7.5.3: from the parent's extended address to ours.
    fn association_response(
        pan_id: PanId,
        short_address: Nwk,
        association_status: Ieee802154AssociationStatus,
    ) -> Ieee802154Frame<&'static [u8]> {
        Ieee802154Frame::Command(Ieee802154CommandFrame {
            header: Ieee802154FrameHeader {
                frame_control: Ieee802154FrameControl {
                    frame_type: Ieee802154FrameType::Command,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: true,
                    reserved1: false,
                    sequence_number_suppression: false,
                    information_elements_present: false,
                    dest_addr_mode: Ieee802154AddressingMode::Long,
                    frame_version: Ieee802154FrameVersion::Ieee2003,
                    src_addr_mode: Ieee802154AddressingMode::Long,
                },
                sequence_number: Some(1),
                dest_pan_id: Some(pan_id),
                dest_address: Some(Ieee802154Address::Eui64(OUR_IEEE)),
                src_pan_id: None,
                src_address: Some(Ieee802154Address::Eui64(PARENT_IEEE)),
            },
            command_payload: Ieee802154CommandPayload::AssociationResponse(
                Ieee802154AssociationResponseCommand {
                    short_address,
                    association_status,
                },
            ),
            fcs: 0x0000,
        })
    }

    /// Spec 4.6.3.2: the network key from the trust center, through the parent, under
    /// the key-transport key of our link key. Returns the MAC payload.
    fn network_key_transport() -> Vec<u8> {
        let command = ApsCommandFrame {
            frame_control: ApsFrameControl {
                frame_type: ApsFrameType::Command,
                delivery_mode: ApsDeliveryMode::Unicast,
                reserved1: 0,
                security: true,
                ack_request: false,
                extended_header: false,
            },
            counter: 1,
            command: ApsCommandFrameCommand::TransportKey(ApsTransportKeyCommandFrame {
                standard_key_type: ApsStandardKeyType::StandardNetworkKey,
                key_descriptor: ApsTransportKeyDescriptor::NetworkKey(ApsNetworkKeyDescriptor {
                    key: NETWORK_KEY,
                    sequence_number: 0,
                    destination_address: OUR_IEEE,
                    source_address: TRUST_CENTER,
                }),
            }),
        };
        let aux_header = ApsAuxHeader {
            security_control: NwkSecurityHeaderControlField {
                security_level: NwkSecurityLevel::NoSecurity,
                key_id: NwkSecurityHeaderKeyId::KeyTransportKey,
                extended_nonce: true,
                require_verified_frame_counter: false,
            },
            frame_counter: 1,
            extended_source: Some(TRUST_CENTER),
            key_sequence_number: None,
        };

        let nwk_header = NwkHeader {
            frame_control: NwkFrameControl {
                frame_type: NwkFrameType::Data,
                protocol_version: 2,
                discover_route: NwkRouteDiscovery::Suppress,
                multicast: false,
                security: false,
                source_route: false,
                destination: false,
                extended_source: false,
                end_device_initiator: false,
                reserved1: 0,
            },
            destination: ADDRESS,
            source: PARENT,
            radius: 1,
            sequence_number: 1,
            destination_ieee: None,
            source_ieee: None,
            multicast_control: None,
            source_route: None,
        };

        let mut bytes = nwk_header.to_bytes().to_vec();
        bytes.extend_from_slice(&command.encrypt(&key_transport_key(&tc_link_key()), &aux_header));
        bytes
    }

    fn data_frame(payload: &[u8]) -> Ieee802154Frame<&[u8]> {
        Ieee802154Frame::Data(Ieee802154DataFrame {
            header: Ieee802154FrameHeader {
                frame_control: Ieee802154FrameControl {
                    frame_type: Ieee802154FrameType::Data,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: true,
                    reserved1: false,
                    sequence_number_suppression: false,
                    information_elements_present: false,
                    dest_addr_mode: Ieee802154AddressingMode::Short,
                    frame_version: Ieee802154FrameVersion::Ieee2003,
                    src_addr_mode: Ieee802154AddressingMode::Short,
                },
                sequence_number: Some(2),
                dest_pan_id: Some(PAN_ID),
                dest_address: Some(Ieee802154Address::Nwk(ADDRESS)),
                src_pan_id: None,
                src_address: Some(Ieee802154Address::Nwk(PARENT)),
            },
            payload,
            fcs: 0x0000,
        })
    }

    /// An attempt whose association request was acked, with the actions so far.
    fn attach_requested(now: Instant) -> (Attach, VecDeque<Action>) {
        let mut actions = VecDeque::new();
        let mut attach = Attach::start(parent(), Duration::from_millis(500), &mut actions);
        assert_eq!(attach.handle_transmitted(now, true), None);
        actions.clear();
        (attach, actions)
    }

    /// An attempt whose data request was acked: the response may come now.
    fn attach_polled(now: Instant) -> (Attach, VecDeque<Action>) {
        let (mut attach, mut actions) = attach_requested(now);
        let poll_at = attach.next_timeout().unwrap();
        assert_eq!(attach.handle_timeout(poll_at, &mut actions), None);
        assert_eq!(
            take(&mut actions),
            [Action::SendDataRequest {
                pan_id: PAN_ID,
                parent: PARENT,
            }]
        );
        assert_eq!(attach.handle_transmitted(poll_at, true), None);
        (attach, actions)
    }

    fn take(actions: &mut VecDeque<Action>) -> Vec<Action> {
        core::mem::take(actions).into()
    }

    const fn associated_radio() -> Action {
        Action::Radio(RadioSetup {
            channel: 15,
            pan_id: PAN_ID,
            short_address: ADDRESS,
            promiscuous: false,
        })
    }

    fn handle(
        attach: &mut Attach,
        now: Instant,
        frame: &Ieee802154Frame<&[u8]>,
        actions: &mut VecDeque<Action>,
    ) -> Option<Result<Joined, AttachError>> {
        attach.handle_frame(now, frame, OUR_IEEE, &tc_link_key(), actions)
    }

    #[test]
    fn response_before_the_poll_is_ignored() {
        let now = Instant::from_micros(0);
        let (mut attach, mut actions) = attach_requested(now);

        // Sent indirectly, a response can only follow our poll: this one is from an
        // earlier attempt
        let response = association_response(
            PAN_ID,
            ADDRESS,
            Ieee802154AssociationStatus::AssociationSuccessful,
        );
        assert_eq!(handle(&mut attach, now, &response, &mut actions), None);
        assert!(actions.is_empty());

        // The attempt still polls for its own response
        let poll_at = attach.next_timeout().unwrap();
        assert_eq!(attach.handle_timeout(poll_at, &mut actions), None);
        assert_eq!(
            take(&mut actions),
            [Action::SendDataRequest {
                pan_id: PAN_ID,
                parent: PARENT,
            }]
        );
    }

    #[test]
    fn response_on_another_pan_is_ignored() {
        let now = Instant::from_micros(0);
        let (mut attach, mut actions) = attach_polled(now);

        let response = association_response(
            PanId(0x9999),
            ADDRESS,
            Ieee802154AssociationStatus::AssociationSuccessful,
        );
        assert_eq!(handle(&mut attach, now, &response, &mut actions), None);
        assert!(actions.is_empty());

        let response = association_response(
            PAN_ID,
            ADDRESS,
            Ieee802154AssociationStatus::AssociationSuccessful,
        );
        assert_eq!(handle(&mut attach, now, &response, &mut actions), None);
        assert_eq!(take(&mut actions), [associated_radio()]);
    }

    /// Zigbee R23.2 Table D-3: the destination PAN ID may be the broadcast PAN ID.
    #[test]
    fn response_to_the_broadcast_pan_is_accepted() {
        let now = Instant::from_micros(0);

        // The source PAN ID is the parent's, or left out
        for src_pan_id in [Some(PAN_ID), None] {
            let (mut attach, mut actions) = attach_polled(now);
            let mut response = association_response(
                BROADCAST_PAN_ID,
                ADDRESS,
                Ieee802154AssociationStatus::AssociationSuccessful,
            );
            let header = response.header_mut();
            header.frame_control.pan_id_compression = src_pan_id.is_none();
            header.src_pan_id = src_pan_id;

            let psdu = response.to_bytes_without_fcs();
            let response = Ieee802154Frame::from_bytes_without_fcs(&psdu).unwrap();
            assert_eq!(handle(&mut attach, now, &response, &mut actions), None);
            assert_eq!(take(&mut actions), [associated_radio()]);
        }

        // Another network's response, and one with a source PAN ID that is no network's
        for src_pan_id in [PanId(0x9999), BROADCAST_PAN_ID] {
            let (mut attach, mut actions) = attach_polled(now);
            let mut response = association_response(
                BROADCAST_PAN_ID,
                ADDRESS,
                Ieee802154AssociationStatus::AssociationSuccessful,
            );
            let header = response.header_mut();
            header.frame_control.pan_id_compression = false;
            header.src_pan_id = Some(src_pan_id);
            assert_eq!(handle(&mut attach, now, &response, &mut actions), None);
            assert!(actions.is_empty());
        }
    }

    #[test]
    fn unassignable_address_fails_the_attempt() {
        let now = Instant::from_micros(0);
        let (mut attach, mut actions) = attach_polled(now);

        let response = association_response(
            PAN_ID,
            Nwk(0xFFFE),
            Ieee802154AssociationStatus::AssociationSuccessful,
        );
        assert_eq!(
            handle(&mut attach, now, &response, &mut actions),
            Some(Err(AttachError::InvalidAddress(Nwk(0xFFFE))))
        );
        assert!(actions.is_empty());
    }

    #[test]
    fn network_key_completes_the_join() {
        let now = Instant::from_micros(0);
        let (mut attach, mut actions) = attach_polled(now);
        let response = association_response(
            PAN_ID,
            ADDRESS,
            Ieee802154AssociationStatus::AssociationSuccessful,
        );
        assert_eq!(handle(&mut attach, now, &response, &mut actions), None);

        let transport = network_key_transport();
        let frame = data_frame(&transport);
        let joined = handle(&mut attach, now, &frame, &mut actions)
            .unwrap()
            .unwrap();
        assert_eq!(joined.trust_center, TRUST_CENTER);
        assert_eq!(joined.network_key, NETWORK_KEY);
        assert_eq!(joined.parent_ieee, PARENT_IEEE);
    }
}
