use alloc::vec;
use ziggurat_ieee_802154::types::{Eui64, Key, Nwk};
use ziggurat_zigbee::aps::frame::{
    ApsAuxHeader, ApsCommandFrame, ApsCommandFrameCommand, ApsDeliveryMode, ApsFrameControl,
    ApsFrameType, ApsRequestKeyCommandFrame, ApsRequestKeyType, ApsUpdateDeviceStatus,
    EncryptedApsCommandFrame,
};
use ziggurat_zigbee::constants::Tunables;
use ziggurat_zigbee::nwk::frame::{
    NwkSecurityHeaderControlField, NwkSecurityHeaderKeyId, NwkSecurityLevel,
};
use ziggurat_zigbee::nwk::security::Authenticated;

use super::*;

fn security() -> ApsSecurity {
    ApsSecurity::new(Key([0; 16]), Eui64::from_be_bytes([0; 8]))
}

const fn seeded(seed: Key) -> TrustCenter {
    TrustCenter::new(Some(TclkSeed {
        seed,
        flavor: TclkFlavor::ZStack,
    }))
}

const JOINER: Eui64 = Eui64::from_be_bytes([0x10; 8]);
const FIRST_KEY: Key = Key([0x31; 16]);
const SECOND_KEY: Key = Key([0x42; 16]);

#[test]
fn test_repeated_request_key_reissues_the_pending_key() {
    let mut trust_center = TrustCenter::new(None);
    let mut security = security();

    // A retried Request-Key, or one crossing our Transport-Key in flight
    assert_eq!(
        trust_center.issue_device_key(&security, JOINER, FIRST_KEY, AppliedKey::Global),
        FIRST_KEY
    );
    assert_eq!(
        trust_center.issue_device_key(&security, JOINER, SECOND_KEY, AppliedKey::Global),
        FIRST_KEY
    );

    // The device installed the first key it was sent and verifies that one
    assert_eq!(
        trust_center.verify_device_key(&mut security, JOINER, &verify_key_hash(&FIRST_KEY)),
        Some(true)
    );
    assert_eq!(trust_center.device_link_key(&security, JOINER), FIRST_KEY);
}

#[test]
fn test_pending_key_is_not_resent_under_another_key() {
    const THIRD_KEY: Key = Key([0x53; 16]);
    let mut trust_center = TrustCenter::new(None);
    let mut security = security();
    trust_center.set_provisional_key(&mut security, JOINER, Key([0x77; 16]));

    // Sent under the install-code key, so a request under the well-known key (which
    // anyone holding the network key can send) must not get the same key back
    assert_eq!(
        trust_center.issue_device_key(&security, JOINER, FIRST_KEY, AppliedKey::Device),
        FIRST_KEY
    );
    assert_eq!(
        trust_center.issue_device_key(&security, JOINER, SECOND_KEY, AppliedKey::Global),
        SECOND_KEY
    );

    // Nor does the device get back the key sent under the well-known key
    assert_eq!(
        trust_center.issue_device_key(&security, JOINER, THIRD_KEY, AppliedKey::Device),
        THIRD_KEY
    );
}

#[test]
fn test_different_provisional_key_drops_the_pending_key() {
    let mut trust_center = TrustCenter::new(None);
    let mut security = security();
    trust_center.set_provisional_key(&mut security, JOINER, Key([0x77; 16]));
    trust_center.issue_device_key(&security, JOINER, FIRST_KEY, AppliedKey::Device);

    // Registering the same install code again changes nothing
    trust_center.set_provisional_key(&mut security, JOINER, Key([0x77; 16]));
    assert_eq!(
        trust_center.issue_device_key(&security, JOINER, SECOND_KEY, AppliedKey::Device),
        FIRST_KEY
    );

    // Sent under the old install-code key, so not reissued under the new one
    trust_center.set_provisional_key(&mut security, JOINER, Key([0x78; 16]));
    assert_eq!(
        trust_center.issue_device_key(&security, JOINER, SECOND_KEY, AppliedKey::Device),
        SECOND_KEY
    );
}

#[test]
fn test_different_restored_key_drops_the_pending_key() {
    let mut trust_center = TrustCenter::new(None);
    let mut security = security();
    security.restore_device_key(JOINER, Key([0x77; 16]));
    trust_center.issue_device_key(&security, JOINER, FIRST_KEY, AppliedKey::Device);

    // Restoring the same key again changes nothing
    security.restore_device_key(JOINER, Key([0x77; 16]));
    assert_eq!(
        trust_center.issue_device_key(&security, JOINER, SECOND_KEY, AppliedKey::Device),
        FIRST_KEY
    );

    // Sent under the old key, so not reissued under the restored one
    security.restore_device_key(JOINER, Key([0x78; 16]));
    assert_eq!(
        trust_center.issue_device_key(&security, JOINER, SECOND_KEY, AppliedKey::Device),
        SECOND_KEY
    );
}

#[test]
fn test_fresh_join_drops_the_pending_key() {
    let mut trust_center = TrustCenter::new(None);
    let mut security = security();

    trust_center.issue_device_key(&security, JOINER, FIRST_KEY, AppliedKey::Global);
    assert_eq!(
        trust_center.reset_link_key_state(&mut security, JOINER),
        None
    );

    assert_eq!(
        trust_center.issue_device_key(&security, JOINER, SECOND_KEY, AppliedKey::Global),
        SECOND_KEY
    );
    assert_eq!(
        trust_center.verify_device_key(&mut security, JOINER, &verify_key_hash(&FIRST_KEY)),
        Some(false)
    );
}

#[test]
fn test_request_key_after_verification_issues_a_new_key() {
    let mut trust_center = TrustCenter::new(None);
    let mut security = security();

    trust_center.issue_device_key(&security, JOINER, FIRST_KEY, AppliedKey::Global);
    assert_eq!(
        trust_center.verify_device_key(&mut security, JOINER, &verify_key_hash(&FIRST_KEY)),
        Some(true)
    );

    assert_eq!(
        trust_center.issue_device_key(&security, JOINER, SECOND_KEY, AppliedKey::Global),
        SECOND_KEY
    );
}

#[test]
fn test_seed_derived_key_is_issued_on_every_request() {
    let mut trust_center = seeded(Key([0x5A; 16]));
    let derived = trust_center.tclk_seed().unwrap().derive(JOINER);
    let security = security();

    assert_eq!(
        trust_center.issue_device_key(&security, JOINER, FIRST_KEY, AppliedKey::Global),
        derived
    );
    assert_eq!(
        trust_center.issue_device_key(&security, JOINER, SECOND_KEY, AppliedKey::Global),
        derived
    );
}

const OLD_KEY: Key = Key([0x11; 16]);
const NEW_KEY: Key = Key([0x22; 16]);

fn device() -> Eui64 {
    Eui64::from_be_bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08])
}

/// Receive a command from `device()` secured with `key` and carrying `frame_counter`;
/// whether it was accepted.
fn receive(
    trust_center: &TrustCenter,
    security: &mut ApsSecurity,
    key: &Key,
    frame_counter: u32,
) -> bool {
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

    // The data key is the link key itself, not derived further
    let frame = command.encrypt(
        key,
        &ApsAuxHeader {
            security_control: NwkSecurityHeaderControlField {
                security_level: NwkSecurityLevel::NoSecurity,
                key_id: NwkSecurityHeaderKeyId::DataKey,
                extended_nonce: true,
                require_verified_frame_counter: false,
            },
            frame_counter,
            extended_source: Some(device()),
            key_sequence_number: None,
        },
    );
    let frame = EncryptedApsCommandFrame::from_bytes(&frame).unwrap();
    security
        .decrypt_command(device(), &frame, &Key([0xFF; 16]), |security| {
            trust_center.unkeyed_link_key(security, device())
        })
        .is_some()
}

/// A device with a verified key whose frames we have seen up to a high counter.
fn device_with_used_key() -> ApsSecurity {
    let mut security = security();
    security.restore_device_key(device(), OLD_KEY);
    security.restore_incoming_frame_counter(device(), 4097);
    security
}

// Spec 4.4.8.1.3 step 6: frames under a newly verified key start their own counter.
#[test]
fn test_verified_new_key_resets_incoming_counter() {
    let mut trust_center = TrustCenter::new(None);
    let mut security = device_with_used_key();

    trust_center.issue_device_key(&security, device(), NEW_KEY, AppliedKey::Global);
    assert_eq!(
        trust_center.verify_device_key(&mut security, device(), &verify_key_hash(&NEW_KEY)),
        Some(true)
    );
    assert_eq!(security.incoming_frame_counter(device()), None);

    assert!(receive(&trust_center, &mut security, &NEW_KEY, 5));
    assert!(!receive(&trust_center, &mut security, &NEW_KEY, 5));
}

// A factory-new device counts its frames from scratch.
#[test]
fn test_fresh_join_resets_incoming_counter() {
    let mut trust_center = TrustCenter::new(None);
    let mut security = device_with_used_key();

    assert_eq!(
        trust_center.reset_link_key_state(&mut security, device()),
        None
    );
    assert_eq!(security.incoming_frame_counter(device()), None);

    trust_center.issue_device_key(&security, device(), NEW_KEY, AppliedKey::Global);
    assert_eq!(
        trust_center.verify_device_key(&mut security, device(), &verify_key_hash(&NEW_KEY)),
        Some(true)
    );
    assert!(receive(&trust_center, &mut security, &NEW_KEY, 5));
}

// Verify-Key is sent unencrypted and its hash never changes for a key, so a replayed
// one must not reset the replay protection of the key it verifies.
#[test]
fn test_reverified_key_keeps_incoming_counter() {
    let mut trust_center = TrustCenter::new(None);
    let mut security = device_with_used_key();

    assert_eq!(
        trust_center.verify_device_key(&mut security, device(), &verify_key_hash(&OLD_KEY)),
        Some(true)
    );
    assert_eq!(security.incoming_frame_counter(device()), Some(4097));
    assert!(!receive(&trust_center, &mut security, &OLD_KEY, 5));
}

// A TCLK seed issues the same key again, so its frame counter carries on.
#[test]
fn test_reissued_seed_key_keeps_incoming_counter() {
    let mut trust_center = seeded(Key([0x33; 16]));
    let mut security = security();
    let seed_key = trust_center.device_link_key(&security, device());
    security.restore_incoming_frame_counter(device(), 4097);

    let issued = trust_center.issue_device_key(&security, device(), NEW_KEY, AppliedKey::Device);
    assert_eq!(issued, seed_key);
    assert_eq!(
        trust_center.verify_device_key(&mut security, device(), &verify_key_hash(&issued)),
        Some(true)
    );
    assert_eq!(security.incoming_frame_counter(device()), Some(4097));
    assert!(!receive(&trust_center, &mut security, &seed_key, 5));
}

// A provisional install-code key survives a fresh join, its frame counter does not.
#[test]
fn test_fresh_join_keeps_provisional_key_and_resets_incoming_counter() {
    let mut trust_center = TrustCenter::new(None);
    let mut security = security();
    trust_center.set_provisional_key(&mut security, device(), OLD_KEY);
    security.restore_incoming_frame_counter(device(), 4097);

    assert_eq!(
        trust_center.reset_link_key_state(&mut security, device()),
        Some(OLD_KEY)
    );
    assert_eq!(security.incoming_frame_counter(device()), None);
    assert!(receive(&trust_center, &mut security, &OLD_KEY, 5));
}

// A seed-derived key is not stored, so a fresh join leaves nothing to keep.
#[test]
fn test_fresh_join_prunes_seed_device_counter() {
    let mut trust_center = seeded(Key([0x33; 16]));
    let mut security = security();
    security.restore_incoming_frame_counter(device(), 4097);

    assert_eq!(
        trust_center.reset_link_key_state(&mut security, device()),
        None
    );
    assert!(security.device_key(device()).is_none());
    assert_eq!(security.incoming_frame_counter(device()), None);
}

// Our own child gets the network key at once, under the key a factory-new device holds.
// Its link key state changes only once it authenticates: a device that never does
// leaves the key it was issued before in place.
#[test]
fn test_own_child_changes_link_keys_only_once_admitted() {
    const PARENT: Nwk = Nwk(0x0000);
    const CHILD: Nwk = Nwk(0x1234);
    let mut trust_center = TrustCenter::new(None);
    let mut security = security();
    security.set_device_key(JOINER, FIRST_KEY, KeyAttributes::Verified);

    let key_transport = trust_center.key_for_unauthenticated_child(
        &security,
        &Tunables::default(),
        CHILD,
        JOINER,
        ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin,
    );
    assert_eq!(
        key_transport,
        Some(Action::SendNetworkKey {
            destination: CHILD,
            device: JOINER,
            link_key: Key([0; 16]),
        })
    );
    assert_eq!(security.device_key(JOINER).unwrap().key, FIRST_KEY);

    let actions = trust_center.admit_child(
        &mut security,
        PARENT,
        CHILD,
        JOINER,
        ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin,
        &Authenticated::for_tests(JOINER),
    );
    assert_eq!(
        actions,
        vec![
            Action::LinkKeyChanged { ieee: JOINER },
            Action::DeviceJoined {
                nwk: CHILD,
                ieee: JOINER,
                parent: PARENT,
            },
        ]
    );
    assert!(security.device_key(JOINER).is_none());
}

/// An install code registered for a device on the network with `key_in_use` takes effect
/// only once the device joins fresh.
fn check_provisional_key_waits_for_the_join(
    trust_center: &mut TrustCenter,
    security: &mut ApsSecurity,
    key_in_use: &Key,
) {
    const INSTALL_CODE_KEY: Key = Key([0x77; 16]);
    const OTHER_INSTALL_CODE_KEY: Key = Key([0x78; 16]);

    // The last install code entered counts
    trust_center.set_provisional_key(security, device(), OTHER_INSTALL_CODE_KEY);
    trust_center.set_provisional_key(security, device(), INSTALL_CODE_KEY);

    // The device was not reset: it still secures its frames with its own key, and
    // reads the network key under it when it rejoins
    assert!(receive(trust_center, security, key_in_use, 5000));
    assert_eq!(
        trust_center.link_key_for_network_key(security, device(), JoinKind::Rejoin),
        *key_in_use
    );

    // Once reset, it joins with its install code
    assert_eq!(
        trust_center.link_key_for_network_key(security, device(), JoinKind::New),
        INSTALL_CODE_KEY
    );
    trust_center.begin_join(security, device());
    assert_eq!(
        trust_center.link_key_for_network_key(security, device(), JoinKind::New),
        INSTALL_CODE_KEY
    );
    assert!(receive(trust_center, security, &INSTALL_CODE_KEY, 5));
    assert!(!receive(trust_center, security, key_in_use, 5001));

    // The first install code was used up: another one entered now replaces it
    trust_center.set_provisional_key(security, device(), OTHER_INSTALL_CODE_KEY);
    assert_eq!(
        trust_center.link_key_for_network_key(security, device(), JoinKind::New),
        OTHER_INSTALL_CODE_KEY
    );
}

#[test]
fn test_provisional_key_keeps_the_verified_key_until_the_join() {
    let mut trust_center = TrustCenter::new(None);
    let mut security = device_with_used_key();

    check_provisional_key_waits_for_the_join(&mut trust_center, &mut security, &OLD_KEY);
}

#[test]
fn test_provisional_key_keeps_the_seed_key_until_the_join() {
    let mut trust_center = seeded(Key([0x33; 16]));
    let mut security = security();
    let seed_key = trust_center.device_link_key(&security, device());

    check_provisional_key_waits_for_the_join(&mut trust_center, &mut security, &seed_key);
}
