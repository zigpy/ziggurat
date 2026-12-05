use crate::flat_map::FlatMap;

use ziggurat_ieee_802154::types::{Eui64, Key};
use ziggurat_ieee_802154::{MAX_PHY_PACKET_SIZE, write_frame};

use crate::aps::frame::{
    ApsAckFrame, ApsAuxHeader, ApsCommandFrame, ApsDataFrame, EncryptedApsAckFrame,
    EncryptedApsCommandFrame, EncryptedApsDataFrame, SecuredApsFrame,
};
use crate::crypto::{MIC_LENGTH, key_load_key, key_transport_key};
use crate::nwk::frame::{NwkSecurityHeaderControlField, NwkSecurityHeaderKeyId, NwkSecurityLevel};
use crate::nwk::security::{Exhausted, OutgoingFrameCounter};

#[cfg(test)]
mod tests;

/// The `KeyAttributes` of an `apsDeviceKeyPairSet` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAttributes {
    /// Provisioned out of band before the device joined, e.g. derived from an
    /// install code; replaces the well-known key for that device's join.
    Provisional = 0x00,
    /// Issued to the device but not yet proven via a Verify-Key exchange
    Unverified = 0x01,
    Verified = 0x02,
}

/// A single entry of the `apsDeviceKeyPairSet`: a link key shared with one device.
///
/// Devices start out sharing the well-known global link key (which is not stored here)
/// and request a unique key after joining.
#[derive(Debug, Clone)]
pub struct DeviceLinkKey {
    pub key: Key,
    pub attributes: KeyAttributes,
}

/// Which key decrypted an inbound APS frame. Lets a reply be secured with the same
/// key-pair entry (spec 4.7.3.8 step 2) without copying the key material out of here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppliedKey {
    Network,
    /// The device's key-pair entry: its stored key, or the key a TCLK seed derives
    /// for it.
    Device,
    /// The well-known global link key.
    Global,
}

impl AppliedKey {
    /// Whether the frame was secured with a link key of an `apsDeviceKeyPairSet` entry
    /// (the device's own or the well-known one) rather than the network key, which
    /// belongs to no key-pair entry.
    pub const fn is_link_key(self) -> bool {
        !matches!(self, Self::Network)
    }
}

/// What we track per peer device. The fields have independent lifetimes (a seed-derived
/// device has a counter but no stored key, and reissuing a key must not reset the
/// counter) so each is independently optional. The trust center restarts the counter
/// only with a different key or a fresh join.
#[derive(Debug, Default)]
struct DeviceState {
    /// The unique trust center link key negotiated with this device, if any. Absent
    /// when the device still uses the well-known key or a seed-derived one.
    key: Option<DeviceLinkKey>,
    /// Incoming security frame counter, spec 4.4.1.2 steps 4 and 9: a frame secured
    /// with a unique link key must carry a counter no smaller than this stored value,
    /// which is one past the last accepted counter. The client persists it along with
    /// stored keys; losing it merely suspends replay protection until the next valid
    /// frame.
    incoming_frame_counter: Option<u32>,
}

/// The APS security layer: the spec's `apsDeviceKeyPairSet` and APS frame
/// encryption/decryption (commands, data, and ACKs).
///
/// The key a peer with no stored key shares with us is the caller's decision. Methods
/// that may need it take `unkeyed`, which returns the key and the key-pair entry it
/// counts as. It is called only for a peer with no stored key.
#[derive(Debug)]
pub struct ApsSecurity {
    /// The well-known key devices join with (usually "ZigBeeAlliance09")
    global_link_key: Key,
    local_eui64: Eui64,
    /// Per-device link keys and replay counters, keyed by peer EUI64
    devices: FlatMap<Eui64, DeviceState>,
    /// The outgoing security frame counter shared by all frames encrypted with keys
    /// derived from link keys
    outgoing_frame_counter: OutgoingFrameCounter,
}

impl ApsSecurity {
    pub const fn new(global_link_key: Key, local_eui64: Eui64) -> Self {
        Self {
            global_link_key,
            local_eui64,
            devices: FlatMap::new(),
            outgoing_frame_counter: OutgoingFrameCounter::new(0),
        }
    }

    /// The trust center link key devices join with.
    pub const fn global_link_key(&self) -> &Key {
        &self.global_link_key
    }

    /// The unique link key on record for a device, if any.
    pub fn device_key(&self, eui64: Eui64) -> Option<&DeviceLinkKey> {
        self.devices.get(&eui64).and_then(|e| e.key.as_ref())
    }

    /// The link key shared with a device, with the key-pair entry it belongs to: its
    /// stored key, otherwise the one `unkeyed` returns.
    #[allow(clippy::option_if_let_else)]
    pub fn link_key(
        &self,
        eui64: Eui64,
        unkeyed: impl FnOnce(&Self) -> (Key, AppliedKey),
    ) -> (Key, AppliedKey) {
        match self.device_key(eui64) {
            // A stored key equal to the global key would also count as the device's
            // own. No device is ever issued the global key, so this never happens.
            Some(entry) => (entry.key.clone(), AppliedKey::Device),
            None => unkeyed(self),
        }
    }

    /// Restore a key negotiated in an earlier session and persisted by the client.
    pub fn restore_device_key(&mut self, eui64: Eui64, key: Key) {
        self.set_device_key(eui64, key, KeyAttributes::Verified);
    }

    /// Store a device's link key.
    pub fn set_device_key(&mut self, eui64: Eui64, key: Key, attributes: KeyAttributes) {
        self.devices.entry(eui64).or_default().key = Some(DeviceLinkKey { key, attributes });
    }

    /// BDB 9.2 step 3, on a joiner: the trust center sent us a unique link key. It
    /// replaces the key we joined with, but stays unverified until the trust center
    /// confirms it. The trust center's frames under it are counted from scratch.
    pub fn install_trust_center_link_key(&mut self, trust_center: Eui64, key: Key) {
        let entry = self.devices.entry(trust_center).or_default();
        entry.key = Some(DeviceLinkKey {
            key,
            attributes: KeyAttributes::Unverified,
        });
        entry.incoming_frame_counter = None;
    }

    /// BDB 9.2 step 5, on a joiner: the trust center confirmed the key we installed.
    pub fn trust_center_link_key_confirmed(&mut self, trust_center: Eui64) {
        let link_key = self
            .devices
            .get_mut(&trust_center)
            .and_then(|entry| entry.key.as_mut())
            .expect("the confirmed key was installed");
        link_key.attributes = KeyAttributes::Verified;
    }

    /// Forget everything on record for a device: its key and its incoming frame counter.
    pub fn forget_device(&mut self, eui64: Eui64) {
        self.devices.remove(&eui64);
    }

    /// Restore a device's incoming (replay) frame counter persisted by the client.
    pub fn restore_incoming_frame_counter(&mut self, eui64: Eui64, counter: u32) {
        self.devices
            .entry(eui64)
            .or_default()
            .incoming_frame_counter = Some(counter);
    }

    /// A device's incoming (replay) frame counter, for the client to persist.
    pub fn incoming_frame_counter(&self, eui64: Eui64) -> Option<u32> {
        self.devices.get(&eui64)?.incoming_frame_counter
    }

    /// Forget a device's incoming frame counter: its next frame starts a new count.
    pub fn reset_incoming_frame_counter(&mut self, eui64: Eui64) {
        if let Some(entry) = self.devices.get_mut(&eui64) {
            entry.incoming_frame_counter = None;
        }
    }

    /// The outgoing frame counter shared by all link-key-encrypted frames, for the
    /// client to persist.
    pub const fn outgoing_frame_counter(&self) -> u32 {
        self.outgoing_frame_counter.current()
    }

    /// Restore the shared outgoing frame counter persisted by the client. Never
    /// moves it backwards.
    pub fn restore_outgoing_frame_counter(&mut self, counter: u32) {
        self.outgoing_frame_counter.restore(counter);
    }

    pub fn device_key_count(&self) -> usize {
        self.devices.values().filter(|e| e.key.is_some()).count()
    }

    /// The link key to store for a device: its verified key, or, with no key of its own,
    /// the key `unkeyed` returns once the device has a replay floor, if that key is the
    /// device's own (one a TCLK seed derives). A key not yet verified is not stored.
    pub fn stored_link_key(
        &self,
        eui64: Eui64,
        unkeyed: impl FnOnce(&Self) -> (Key, AppliedKey),
    ) -> Option<Key> {
        match self.device_key(eui64) {
            Some(entry) => (entry.attributes == KeyAttributes::Verified).then(|| entry.key.clone()),
            None => {
                self.incoming_frame_counter(eui64)?;
                let (key, applied) = unkeyed(self);
                (applied == AppliedKey::Device).then_some(key)
            }
        }
    }

    /// The unique trust center link keys on record, for the client to persist.
    pub fn device_keys(&self) -> impl Iterator<Item = (Eui64, &DeviceLinkKey)> {
        self.devices
            .iter()
            .filter_map(|(eui64, entry)| entry.key.as_ref().map(|key| (*eui64, key)))
    }

    /// The encryption paths run under the core lock and cannot wait for a reservation,
    /// so an exhausted one is overrun.
    const fn next_outgoing_frame_counter(&mut self) -> u32 {
        match self.outgoing_frame_counter.take() {
            Ok(counter) => counter,
            Err(Exhausted) => self.outgoing_frame_counter.take_unreserved(),
        }
    }

    /// The next frame counter reservation to store, if one is due.
    #[must_use]
    pub const fn request_frame_counter_reservation(&mut self) -> Option<u32> {
        self.outgoing_frame_counter.request_reservation()
    }

    /// A frame counter reservation is stored.
    pub fn frame_counter_reservation_stored(&mut self, reservation: u32) {
        self.outgoing_frame_counter.stored(reservation);
    }

    /// The key a given key identifier selects, derived from a device link key.
    /// `NetworkKey` is NWK security material and is not derived from link keys.
    fn select_key(link_key: &Key, key_id: NwkSecurityHeaderKeyId) -> Option<Key> {
        match key_id {
            NwkSecurityHeaderKeyId::KeyTransportKey => Some(key_transport_key(link_key)),
            NwkSecurityHeaderKeyId::KeyLoadKey => Some(key_load_key(link_key)),
            NwkSecurityHeaderKeyId::DataKey => Some(link_key.clone()),
            NwkSecurityHeaderKeyId::NetworkKey => None,
        }
    }

    /// Encrypt an APS command for a device, with the key class selected by `key_id`
    /// derived from the device's current link key.
    pub fn encrypt_command<'f>(
        &mut self,
        destination: Eui64,
        key_id: NwkSecurityHeaderKeyId,
        command: &'f ApsCommandFrame,
        unkeyed: impl FnOnce(&Self) -> (Key, AppliedKey),
    ) -> SecuredApsFrame<'f, ApsCommandFrame> {
        let (link_key, _) = self.link_key(destination, unkeyed);
        self.encrypt_command_with_link_key(&link_key, key_id, command)
    }

    /// Encrypt an APS command with an explicitly provided link key. Needed when the
    /// command must be protected with a key other than the device's current one, e.g.
    /// delivering a new link key encrypted with the key it replaces.
    pub fn encrypt_command_with_link_key<'f>(
        &mut self,
        link_key: &Key,
        key_id: NwkSecurityHeaderKeyId,
        command: &'f ApsCommandFrame,
    ) -> SecuredApsFrame<'f, ApsCommandFrame> {
        let key = Self::select_key(link_key, key_id)
            .expect("APS commands are encrypted with link key classes, not the network key");
        let aux_header = self.next_aux_header(key_id);

        SecuredApsFrame::new(command, &key, &aux_header)
    }

    /// Encrypt a command reply with the same key-pair entry that decrypted the request
    /// (spec 4.7.3.8 step 2). `None` when `applied` is the network key, which can't secure
    /// a command reply.
    pub fn encrypt_command_with_applied_key<'f>(
        &mut self,
        source: Eui64,
        applied: AppliedKey,
        key_id: NwkSecurityHeaderKeyId,
        command: &'f ApsCommandFrame,
        unkeyed: impl FnOnce(&Self) -> (Key, AppliedKey),
    ) -> Option<SecuredApsFrame<'f, ApsCommandFrame>> {
        let link_key = match applied {
            AppliedKey::Network => return None,
            AppliedKey::Device => self.link_key(source, unkeyed).0,
            AppliedKey::Global => self.global_link_key.clone(),
        };

        Some(self.encrypt_command_with_link_key(&link_key, key_id, command))
    }

    /// The key allowed to APS-encrypt outgoing data frames and ACKs for a device.
    /// Spec 4.4.1.1 step 1a: only provisional or verified `apsDeviceKeyPairSet`
    /// entries may encrypt; a key issued to a device but not yet verified may not.
    fn data_link_key(
        &self,
        eui64: Eui64,
        unkeyed: impl FnOnce(&Self) -> (Key, AppliedKey),
    ) -> Option<Key> {
        match self.device_key(eui64) {
            Some(entry) if entry.attributes == KeyAttributes::Unverified => None,
            Some(entry) => Some(entry.key.clone()),
            None => Some(unkeyed(self).0),
        }
    }

    /// APS-encrypt a data frame for a device with its current link key (key identifier
    /// `DataKey`, spec 4.4.1.1 step 1a). `None` when the device's key may not be used
    /// for encryption yet.
    pub fn encrypt_data<'f>(
        &mut self,
        destination: Eui64,
        frame: &'f ApsDataFrame,
        unkeyed: impl FnOnce(&Self) -> (Key, AppliedKey),
    ) -> Option<SecuredApsFrame<'f, ApsDataFrame>> {
        let key = self.data_link_key(destination, unkeyed)?;
        let aux_header = self.next_aux_header(NwkSecurityHeaderKeyId::DataKey);

        Some(SecuredApsFrame::new(frame, &key, &aux_header))
    }

    /// APS-encrypt an acknowledgement; ACKs mirror the security of the frame they
    /// acknowledge. `None` when the device's key may not be used for encryption yet.
    pub fn encrypt_ack<'f>(
        &mut self,
        destination: Eui64,
        ack: &'f ApsAckFrame,
        unkeyed: impl FnOnce(&Self) -> (Key, AppliedKey),
    ) -> Option<SecuredApsFrame<'f, ApsAckFrame>> {
        let key = self.data_link_key(destination, unkeyed)?;
        let aux_header = self.next_aux_header(NwkSecurityHeaderKeyId::DataKey);

        Some(SecuredApsFrame::new(ack, &key, &aux_header))
    }

    /// The auxiliary header for the next outgoing link-key-secured frame.
    const fn next_aux_header(&mut self, key_id: NwkSecurityHeaderKeyId) -> ApsAuxHeader {
        let frame_counter = self.next_outgoing_frame_counter();
        self.aux_header(key_id, frame_counter)
    }

    const fn aux_header(&self, key_id: NwkSecurityHeaderKeyId, frame_counter: u32) -> ApsAuxHeader {
        ApsAuxHeader {
            security_control: NwkSecurityHeaderControlField {
                // The real security level is fixed network-wide and transmitted as 0
                security_level: NwkSecurityLevel::NoSecurity,
                key_id,
                extended_nonce: true,
                require_verified_frame_counter: false,
            },
            frame_counter,
            extended_source: Some(self.local_eui64),
            key_sequence_number: None,
        }
    }

    /// The bytes that link key security adds to a data frame we send: the auxiliary
    /// header and the MIC.
    pub fn data_overhead(&self) -> usize {
        let aux_header = write_frame::<MAX_PHY_PACKET_SIZE>(|writer| {
            self.aux_header(NwkSecurityHeaderKeyId::DataKey, 0)
                .serialize(writer)
        })
        .expect("an auxiliary header fits in a frame");

        aux_header.len() + MIC_LENGTH
    }

    /// Try the keys an inbound APS frame from a device may be secured with: the network
    /// key when the auxiliary header says so, otherwise the `key_id` derivative of the
    /// device's link key (`unkeyed` when none is stored), falling back to the well-known
    /// key (devices encrypt with the well-known key until their key exchange completes,
    /// so retried frames may still use it even when a unique key is on record). Frames secured with a unique link
    /// key are checked against the incoming frame counter to reject replays.
    ///
    /// Also returns which key it was secured under, so a reply can reuse the same
    /// key-pair entry (spec 4.7.3.8 step 2).
    fn decrypt_frame<T>(
        &mut self,
        source: Eui64,
        aux_header: &ApsAuxHeader,
        network_key: &Key,
        unkeyed: impl FnOnce(&Self) -> (Key, AppliedKey),
        decrypt: impl Fn(&Key) -> Option<T>,
    ) -> Option<(T, AppliedKey)> {
        // Spec 4.4.1.2 step 1: the maximum frame counter value is never valid
        if aux_header.frame_counter == u32::MAX {
            return None;
        }

        let key_id = aux_header.security_control.key_id;

        if key_id == NwkSecurityHeaderKeyId::NetworkKey {
            return decrypt(network_key).map(|frame| (frame, AppliedKey::Network));
        }

        let decrypt_with = |link_key: &Key| {
            decrypt(&Self::select_key(link_key, key_id).expect("NetworkKey is handled above"))
        };

        let (link_key, entry) = self.link_key(source, unkeyed);
        let (frame, applied) = match decrypt_with(&link_key) {
            Some(frame) => (frame, entry),
            // Devices encrypt with the well-known key until their key exchange completes
            None if entry == AppliedKey::Device => {
                (decrypt_with(&self.global_link_key)?, AppliedKey::Global)
            }
            None => return None,
        };

        // Spec 4.4.1.2 steps 4 and 9: replay protection applies to unique link keys
        if applied == AppliedKey::Device {
            if let Some(minimum) = self
                .devices
                .get(&source)
                .and_then(|e| e.incoming_frame_counter)
                && aux_header.frame_counter < minimum
            {
                tracing::warn!(
                    "Rejecting replayed APS frame counter {} from {source:?}",
                    aux_header.frame_counter
                );
                return None;
            }

            self.devices
                .entry(source)
                .or_default()
                .incoming_frame_counter = Some(aux_header.frame_counter + 1);
        }

        Some((frame, applied))
    }

    pub fn decrypt_command(
        &mut self,
        source: Eui64,
        frame: &EncryptedApsCommandFrame<'_>,
        network_key: &Key,
        unkeyed: impl FnOnce(&Self) -> (Key, AppliedKey),
    ) -> Option<(ApsCommandFrame, AppliedKey)> {
        self.decrypt_frame(source, &frame.aux_header, network_key, unkeyed, |key| {
            frame.decrypt(key).ok()
        })
    }

    pub fn decrypt_data(
        &mut self,
        source: Eui64,
        frame: &EncryptedApsDataFrame<'_>,
        network_key: &Key,
        unkeyed: impl FnOnce(&Self) -> (Key, AppliedKey),
    ) -> Option<(ApsDataFrame, AppliedKey)> {
        self.decrypt_frame(source, &frame.aux_header, network_key, unkeyed, |key| {
            frame.decrypt(key, source).ok()
        })
    }

    pub fn decrypt_ack(
        &mut self,
        source: Eui64,
        frame: &EncryptedApsAckFrame<'_>,
        network_key: &Key,
        unkeyed: impl FnOnce(&Self) -> (Key, AppliedKey),
    ) -> Option<(ApsAckFrame, AppliedKey)> {
        self.decrypt_frame(source, &frame.aux_header, network_key, unkeyed, |key| {
            frame.decrypt(key, source).ok()
        })
    }
}
