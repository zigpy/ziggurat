use ziggurat_ieee_802154::types::{Eui64, Key};

use crate::aps::frame::{
    ApsCommandFrameCommand, ApsDeliveryMode, ApsFrameControl, ApsFrameType,
    ApsRequestKeyCommandFrame, ApsRequestKeyType,
};
use crate::nwk::frame::Nsdu;
use crate::nwk::security::{LOW_WATER_MARK, RESERVATION_SIZE};

use super::*;

/// The key a peer with no stored key shares with us, without a trust center.
fn well_known(_: &ApsSecurity) -> (Key, AppliedKey) {
    (Key([0; 16]), AppliedKey::Global)
}

fn security() -> ApsSecurity {
    ApsSecurity::new(Key([0; 16]), Eui64::from_be_bytes([0; 8]))
}

/// Encrypt `frames` frames, as far as the counter is concerned.
fn advance(security: &mut ApsSecurity, frames: u32) {
    for _ in 0..frames {
        security.next_outgoing_frame_counter();
    }
}

/// A device's trust center link key request, APS-secured with `key_id` and encrypted
/// with `key` (the raw key, not derived further here).
fn request_key_secured_with(key_id: NwkSecurityHeaderKeyId, key: &Key, source: Eui64) -> Nsdu {
    let command = ApsCommandFrame {
        frame_control: ApsFrameControl {
            frame_type: ApsFrameType::Command,
            delivery_mode: ApsDeliveryMode::Unicast,
            reserved1: 0b0,
            security: true,
            ack_request: false,
            extended_header: false,
        },
        counter: 1,
        command: ApsCommandFrameCommand::RequestKey(ApsRequestKeyCommandFrame {
            key_type: ApsRequestKeyType::TrustCenterLinkKey,
            partner_address: None,
        }),
    };

    command.encrypt(
        key,
        &ApsAuxHeader {
            security_control: NwkSecurityHeaderControlField {
                security_level: NwkSecurityLevel::NoSecurity,
                key_id,
                extended_nonce: true,
                require_verified_frame_counter: false,
            },
            frame_counter: 1,
            extended_source: Some(source),
            // Present exactly when the network key secures the frame
            key_sequence_number: (key_id == NwkSecurityHeaderKeyId::NetworkKey).then_some(0),
        },
    )
}

// Spec 4.7.3.8 step 2: a trust center link key request must be secured with a key-pair
// entry. One secured with the network key decrypts, but must not count as a link key.
#[test]
fn test_request_key_under_the_network_key_is_not_link_key_secured() {
    const REQUESTER: Eui64 = Eui64::from_be_bytes([0x20; 8]);
    const NETWORK_KEY: Key = Key([0x11; 16]);
    let mut security = security();

    let frame =
        request_key_secured_with(NwkSecurityHeaderKeyId::NetworkKey, &NETWORK_KEY, REQUESTER);
    let frame = EncryptedApsCommandFrame::from_bytes(&frame).unwrap();
    let (_, applied) = security
        .decrypt_command(REQUESTER, &frame, &NETWORK_KEY, well_known)
        .unwrap();
    assert_eq!(applied, AppliedKey::Network);
    assert!(!applied.is_link_key());

    // The same request under the well-known link key is secured with a key-pair entry
    let frame = request_key_secured_with(NwkSecurityHeaderKeyId::DataKey, &Key([0; 16]), REQUESTER);
    let frame = EncryptedApsCommandFrame::from_bytes(&frame).unwrap();
    let (_, applied) = security
        .decrypt_command(REQUESTER, &frame, &NETWORK_KEY, well_known)
        .unwrap();
    assert_eq!(applied, AppliedKey::Global);
    assert!(applied.is_link_key());
    assert!(AppliedKey::Device.is_link_key());
}

// Nothing is reserved at first: the first frame overruns and asks for a reservation.
#[test]
fn test_first_frame_requests_a_reservation() {
    let mut security = security();

    advance(&mut security, 1);
    assert_eq!(
        security.request_frame_counter_reservation(),
        Some(1 + RESERVATION_SIZE)
    );
    assert_eq!(security.request_frame_counter_reservation(), None);
}

#[test]
fn test_reservation_is_requested_once_at_the_low_water_mark() {
    let mut security = security();
    advance(&mut security, 1);
    let reservation = security.request_frame_counter_reservation().unwrap();
    security.frame_counter_reservation_stored(reservation);

    advance(&mut security, RESERVATION_SIZE - LOW_WATER_MARK - 1);
    assert_eq!(security.request_frame_counter_reservation(), None);

    advance(&mut security, 1);
    assert_eq!(
        security.request_frame_counter_reservation(),
        Some(RESERVATION_SIZE - LOW_WATER_MARK + 1 + RESERVATION_SIZE)
    );
    assert_eq!(security.request_frame_counter_reservation(), None);
}

// The encryption paths cannot wait, so an exhausted reservation is overrun.
#[test]
fn test_exhausted_reservation_is_overrun() {
    let mut security = security();
    advance(&mut security, 1);
    let reservation = security.request_frame_counter_reservation().unwrap();

    advance(&mut security, RESERVATION_SIZE + 10);
    assert_eq!(security.outgoing_frame_counter(), RESERVATION_SIZE + 11);

    security.frame_counter_reservation_stored(reservation);
    assert_eq!(
        security.request_frame_counter_reservation(),
        Some(RESERVATION_SIZE + 11 + RESERVATION_SIZE)
    );
}

#[test]
fn test_stored_reservation_raises_the_limit() {
    let mut security = security();
    advance(&mut security, 1);
    let first = security.request_frame_counter_reservation().unwrap();
    security.frame_counter_reservation_stored(first);

    advance(&mut security, RESERVATION_SIZE - LOW_WATER_MARK);
    let second = security.request_frame_counter_reservation().unwrap();
    security.frame_counter_reservation_stored(second);

    advance(&mut security, RESERVATION_SIZE - LOW_WATER_MARK - 1);
    assert_eq!(security.request_frame_counter_reservation(), None);
}

// The restored value may be one the client never stored, such as its own margin on top
// of what it had. Nothing past it is reserved.
#[test]
fn test_restored_counter_requests_a_reservation_at_the_first_frame() {
    let mut security = security();
    security.restore_outgoing_frame_counter(12_345);

    advance(&mut security, 1);
    assert_eq!(
        security.request_frame_counter_reservation(),
        Some(12_346 + RESERVATION_SIZE)
    );
}

const OLD_KEY: Key = Key([0x11; 16]);

fn device() -> Eui64 {
    Eui64::from_be_bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08])
}

/// Receive a frame from `device()` secured with `key` and carrying `frame_counter`;
/// whether it was accepted.
fn receive(security: &mut ApsSecurity, key: &Key, frame_counter: u32) -> bool {
    let aux_header = ApsAuxHeader {
        security_control: NwkSecurityHeaderControlField {
            security_level: NwkSecurityLevel::NoSecurity,
            key_id: NwkSecurityHeaderKeyId::DataKey,
            extended_nonce: true,
            require_verified_frame_counter: false,
        },
        frame_counter,
        extended_source: Some(device()),
        key_sequence_number: None,
    };

    security
        .decrypt_frame(
            device(),
            &aux_header,
            &Key([0xFF; 16]),
            well_known,
            |candidate| (candidate == key).then_some(()),
        )
        .is_some()
}

/// A device with a verified key whose frames we have seen up to a high counter.
fn device_with_used_key() -> ApsSecurity {
    let mut security = security();
    security.restore_device_key(device(), OLD_KEY);
    security.restore_incoming_frame_counter(device(), 4097);
    security
}

#[test]
fn test_same_key_replay_is_rejected() {
    let mut security = device_with_used_key();

    assert!(!receive(&mut security, &OLD_KEY, 4096));
    assert!(receive(&mut security, &OLD_KEY, 4097));
    assert!(!receive(&mut security, &OLD_KEY, 4097));
    assert_eq!(security.incoming_frame_counter(device()), Some(4098));
}
