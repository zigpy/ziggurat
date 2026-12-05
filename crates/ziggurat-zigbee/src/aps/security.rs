use crate::flat_map::FlatMap;

use subtle::ConstantTimeEq;
use ziggurat_ieee_802154::types::{Eui64, Key};
use ziggurat_ieee_802154::{MAX_PHY_PACKET_SIZE, write_frame};

use crate::aps::frame::{
    ApsAckFrame, ApsAuxHeader, ApsCommandFrame, ApsDataFrame, EncryptedApsAckFrame,
    EncryptedApsCommandFrame, EncryptedApsDataFrame, SecuredApsFrame,
};
use crate::crypto::{
    MIC_LENGTH, ezsp_tclk, key_load_key, key_transport_key, verify_key_hash, zstack_tclk,
};
use crate::nwk::frame::{NwkSecurityHeaderControlField, NwkSecurityHeaderKeyId, NwkSecurityLevel};

#[cfg(test)]
mod tests;

/// Which stack's seed-to-key transformation a TCLK seed uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TclkFlavor {
    ZStack,
    Ezsp,
}

/// A trust center link key "seed" carried over from a microcontroller stack.
///
/// Both Z-Stack and EmberZNet derive unique link keys from a single seed plus the
/// device's EUI64 instead of storing random per-device keys, each with its own
/// transformation. Issuing keys from the same seed keeps the network migratable back
/// to the original stack.
#[derive(Debug, Clone)]
pub struct TclkSeed {
    pub seed: Key,
    pub flavor: TclkFlavor,
}

impl TclkSeed {
    /// The key this seed issues to a device.
    pub fn derive(&self, eui64: Eui64) -> Key {
        match self.flavor {
            TclkFlavor::ZStack => zstack_tclk(&self.seed, eui64, 0),
            TclkFlavor::Ezsp => ezsp_tclk(&self.seed, eui64),
        }
    }
}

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
    /// The device's key-pair entry (`device_link_key`).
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

/// What we track per peer device. The two have independent lifetimes (a seed-derived
/// device has a counter but no stored key, and reissuing a key
/// (`issue_device_key`) must not reset the counter) so each field is independently
/// optional. An entry with both fields empty is pruned. The counter restarts only
/// with a different key (`verify_device_key`) or a fresh join (`begin_join`).
#[derive(Debug, Default)]
struct DeviceState {
    /// The unique trust center link key negotiated with this device, if any. Absent
    /// when the device still uses the well-known key or a seed-derived one.
    key: Option<DeviceLinkKey>,
    /// A freshly issued unique key awaiting a Verify-Key exchange. The current `key`
    /// (a previously verified key, or the well-known/seed fallback) stays usable until
    /// this is promoted, so a device that never verifies is never stranded without a
    /// usable key (spec 4.7.3.3 / 4.7.3.8).
    pending_key: Option<Key>,
    /// The key that secured the Transport-Key carrying `pending_key`; meaningless
    /// while no key is pending. `AppliedKey::Device` names whatever `key` holds (the
    /// seed-derived key while it holds none), so setting a different `key` drops the
    /// pending key.
    pending_key_sent_under: Option<AppliedKey>,
    /// Incoming security frame counter, spec 4.4.1.2 steps 4 and 9: a frame secured
    /// with a unique link key must carry a counter no smaller than this stored value,
    /// which is one past the last accepted counter. The client persists it along with
    /// stored keys; losing it merely suspends replay protection until the next valid
    /// frame.
    incoming_frame_counter: Option<u32>,
}

/// The APS security layer: the spec's `apsDeviceKeyPairSet`, link-key derivation, and
/// APS frame encryption/decryption (commands, data, and ACKs).
#[derive(Debug)]
pub struct ApsSecurity {
    /// The well-known key devices join with (usually "ZigBeeAlliance09")
    global_link_key: Key,
    local_eui64: Eui64,
    /// Per-device link keys and replay counters, keyed by peer EUI64
    devices: FlatMap<Eui64, DeviceState>,
    /// When set, unique link keys are derived from this seed instead of generated
    /// randomly, mirroring the stack the network was taken over from
    tclk_seed: Option<TclkSeed>,
    /// The outgoing security frame counter shared by all frames encrypted with keys
    /// derived from link keys
    outgoing_frame_counter: u32,
    /// The counter asks to be persisted once it is this far past the last value the
    /// client was given
    persist_interval: u32,
    /// The last counter value the client was asked to persist. A rollback after a
    /// restart would make every device silently reject our frames.
    persisted_frame_counter: u32,
}

impl ApsSecurity {
    pub const fn new(
        global_link_key: Key,
        local_eui64: Eui64,
        tclk_seed: Option<TclkSeed>,
        persist_interval: u32,
    ) -> Self {
        Self {
            global_link_key,
            local_eui64,
            devices: FlatMap::new(),
            tclk_seed,
            outgoing_frame_counter: 0,
            persist_interval,
            persisted_frame_counter: 0,
        }
    }

    /// The trust center link key devices join with.
    pub const fn global_link_key(&self) -> &Key {
        &self.global_link_key
    }

    pub const fn tclk_seed(&self) -> Option<&TclkSeed> {
        self.tclk_seed.as_ref()
    }

    /// The unique link key on record for a device, if any.
    fn device_key(&self, eui64: Eui64) -> Option<&DeviceLinkKey> {
        self.devices.get(&eui64).and_then(|e| e.key.as_ref())
    }

    /// The key a device with no unique link key on record shares with us: the one a
    /// configured TCLK seed issues to it, otherwise the well-known global key.
    fn unkeyed_link_key(&self, eui64: Eui64) -> Key {
        self.tclk_seed
            .as_ref()
            .map_or_else(|| self.global_link_key.clone(), |seed| seed.derive(eui64))
    }

    /// Drop an entry that no longer holds either a key or a replay counter.
    fn prune_if_empty(&mut self, eui64: Eui64) {
        if let Some(entry) = self.devices.get(&eui64)
            && entry.key.is_none()
            && entry.pending_key.is_none()
            && entry.incoming_frame_counter.is_none()
        {
            self.devices.remove(&eui64);
        }
    }

    /// Restore a key negotiated in an earlier session and persisted by the client.
    pub fn restore_device_key(&mut self, eui64: Eui64, key: Key) {
        let entry = self.devices.entry(eui64).or_default();
        // A pending key went out under the key this replaces, so a request under this
        // one must not get it back (with a TCLK seed the derived key is issued anyway)
        if entry.key.as_ref().is_none_or(|old| old.key != key) {
            entry.pending_key = None;
        }
        entry.key = Some(DeviceLinkKey {
            key,
            attributes: KeyAttributes::Verified,
        });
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

    /// The outgoing frame counter shared by all link-key-encrypted frames, for the
    /// client to persist.
    pub const fn outgoing_frame_counter(&self) -> u32 {
        self.outgoing_frame_counter
    }

    /// Restore the shared outgoing frame counter persisted by the client. Never
    /// moves it backwards.
    pub fn restore_outgoing_frame_counter(&mut self, counter: u32) {
        self.outgoing_frame_counter = self.outgoing_frame_counter.max(counter);
    }

    /// Register a link key provisioned out of band (derived from an install code)
    /// for a device expected to join: an `apsDeviceKeyPairSet` entry with
    /// `PROVISIONAL_KEY` attributes, replacing the well-known key for that device.
    pub fn set_provisional_key(&mut self, eui64: Eui64, key: Key) {
        let entry = self.devices.entry(eui64).or_default();
        // A pending key went out under the key this replaces, so a request under this
        // one must not get it back (with a TCLK seed the derived key is issued anyway)
        if entry.key.as_ref().is_none_or(|old| old.key != key) {
            entry.pending_key = None;
        }
        entry.key = Some(DeviceLinkKey {
            key,
            attributes: KeyAttributes::Provisional,
        });
    }

    /// A device is joining fresh. A provisional (install-code) entry is its
    /// pre-configured link key and survives the join, returned for the client to
    /// persist; any other key on record is stale, since a factory-new device only
    /// knows the well-known link key.
    pub fn begin_join(&mut self, eui64: Eui64) -> Option<Key> {
        let entry = self.devices.get_mut(&eui64)?;

        // A key issued but not yet verified is stale once the device rejoins fresh.
        entry.pending_key = None;
        // So is its incoming frame counter: a factory-new device may count its frames
        // from scratch, and the old value would reject them all as replays. This also
        // holds when its key stays the same (a provisional key, or a TCLK seed): a
        // spoofed join while joins are permitted can then reopen replays under that
        // key, which needs the network key.
        entry.incoming_frame_counter = None;

        let provisional_key = match &entry.key {
            Some(link_key) if link_key.attributes == KeyAttributes::Provisional => {
                Some(link_key.key.clone())
            }
            Some(_) => {
                entry.key = None;
                None
            }
            None => None,
        };

        self.prune_if_empty(eui64);
        provisional_key
    }

    /// Whether a device shares a key with us other than the well-known one. With a
    /// TCLK seed configured every device implicitly does.
    pub fn has_unique_link_key(&self, eui64: Eui64) -> bool {
        self.device_key(eui64).is_some() || self.tclk_seed.is_some()
    }

    pub fn device_key_count(&self) -> usize {
        self.devices.values().filter(|e| e.key.is_some()).count()
    }

    /// The unique trust center link keys on record, for the client to persist.
    pub fn device_keys(&self) -> impl Iterator<Item = (Eui64, &DeviceLinkKey)> {
        self.devices
            .iter()
            .filter_map(|(eui64, entry)| entry.key.as_ref().map(|key| (*eui64, key)))
    }

    /// Issue a unique link key for a device, held as *pending* until the device proves
    /// possession via a Verify-Key exchange. The device's current key (if any) stays
    /// usable until then, so a device that never verifies is not stranded.
    /// `fresh_key` is caller-generated randomness, used only when no TCLK seed is
    /// configured.
    ///
    /// A key already pending is issued again if the request is secured with the key
    /// that carried it (`sent_under`, the key the reply goes out under): a device
    /// retrying its Request-Key, or one whose request crossed our Transport-Key, may
    /// have installed that key and will verify it, not a newer one. A request under
    /// any other key gets a fresh key, so a pending key never goes out under a key
    /// other than the one that first carried it (such as the well-known key, after an
    /// install-code key). A device whose Verify-Key was lost and that asks again
    /// under the same key is offered the key it already holds, as it always is with a
    /// TCLK seed. The key stays pending until it is verified, replaced by a request
    /// under another key, dropped when the device joins fresh (`begin_join`) or its
    /// `key` changes, or lost on a restart.
    pub fn issue_device_key(
        &mut self,
        eui64: Eui64,
        fresh_key: Key,
        sent_under: AppliedKey,
    ) -> Key {
        let seed = self.tclk_seed.as_ref();
        let entry = self.devices.entry(eui64).or_default();

        if let Some(pending) = &entry.pending_key
            && entry.pending_key_sent_under == Some(sent_under)
        {
            return pending.clone();
        }

        let key = seed.map_or(fresh_key, |seed| seed.derive(eui64));
        entry.pending_key = Some(key.clone());
        entry.pending_key_sent_under = Some(sent_under);

        key
    }

    /// The link key currently shared with an on-network device: its negotiated unique
    /// key, the key a configured TCLK seed issued to it (possibly before we took over
    /// the network — devices keep using their seed-derived keys across a trust center
    /// swap without ever rejoining), or the well-known global key.
    ///
    /// Only joining devices share the well-known key: fresh joins use
    /// [`Self::join_link_key`] instead.
    pub fn device_link_key(&self, eui64: Eui64) -> Key {
        self.device_link_key_with_entry(eui64).0
    }

    /// [`Self::device_link_key`], with the key-pair entry it belongs to.
    fn device_link_key_with_entry(&self, eui64: Eui64) -> (Key, AppliedKey) {
        match (self.device_key(eui64), &self.tclk_seed) {
            // A stored key equal to the global key would also count as the device's
            // own. No device is ever issued the global key, so this never happens.
            (Some(entry), _) => (entry.key.clone(), AppliedKey::Device),
            (None, Some(seed)) => (seed.derive(eui64), AppliedKey::Device),
            (None, None) => (self.global_link_key.clone(), AppliedKey::Global),
        }
    }

    /// The key a factory-new joiner shares with us before any key exchange: its
    /// provisional install-code key if one was registered, otherwise the well-known
    /// key. A joiner never holds a seed-derived key yet.
    pub fn join_link_key(&self, eui64: Eui64) -> Key {
        self.device_key(eui64).map_or_else(
            || self.global_link_key.clone(),
            |link_key| link_key.key.clone(),
        )
    }

    /// Zigbee spec 4.4.8.1: check a device's keyed hash proving possession of its link
    /// key, marking the key verified on success. `None` means no key is on record.
    pub fn verify_device_key(&mut self, eui64: Eui64, hash: &[u8; 16]) -> Option<bool> {
        let current_key = self.device_link_key(eui64);
        let entry = self.devices.get_mut(&eui64)?;

        // A just-issued pending key is verified first and, on success, promoted to the
        // device's active key; otherwise the device is re-verifying its current key.
        if let Some(pending) = entry.pending_key.clone() {
            if verify_key_hash(&pending).ct_eq(hash).into() {
                // Spec 4.4.8.1.3 step 6: the counter restarts with the confirmed key, as
                // the device may restart its own (BDB 9.2 step 3). Unlike step 6, not for
                // a re-issued identical key (from a TCLK seed), mirroring the same-key
                // exception of spec 4.6.3.5.3.1: Verify-Key is sent unencrypted, so a
                // replayed one must not reset replay protection.
                if pending != current_key {
                    entry.incoming_frame_counter = None;
                }
                entry.key = Some(DeviceLinkKey {
                    key: pending,
                    attributes: KeyAttributes::Verified,
                });
                entry.pending_key = None;
                return Some(true);
            }
            return Some(false);
        }

        let link_key = entry.key.as_mut()?;
        if verify_key_hash(&link_key.key).ct_eq(hash).into() {
            link_key.attributes = KeyAttributes::Verified;
            Some(true)
        } else {
            Some(false)
        }
    }

    /// Security frame counters must never wrap: that would reuse a CCM* nonce.
    const fn next_outgoing_frame_counter(&mut self) -> u32 {
        self.outgoing_frame_counter = self.outgoing_frame_counter.checked_add(1).unwrap();
        self.outgoing_frame_counter
    }

    /// The outgoing frame counter value the client should persist now, if it is far
    /// enough past the last one. The distance is checked, not an exact value, so no
    /// jump of the counter and no missed call can skip a persist: the next call owes it.
    #[must_use]
    pub const fn take_counter_to_persist(&mut self) -> Option<u32> {
        if self.outgoing_frame_counter - self.persisted_frame_counter < self.persist_interval {
            return None;
        }

        self.persisted_frame_counter = self.outgoing_frame_counter;
        Some(self.outgoing_frame_counter)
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
    ) -> SecuredApsFrame<'f, ApsCommandFrame> {
        let link_key = self.device_link_key(destination);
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
    ) -> Option<SecuredApsFrame<'f, ApsCommandFrame>> {
        let link_key = match applied {
            AppliedKey::Network => return None,
            AppliedKey::Device => self.device_link_key(source),
            AppliedKey::Global => self.global_link_key.clone(),
        };

        Some(self.encrypt_command_with_link_key(&link_key, key_id, command))
    }

    /// The key allowed to APS-encrypt outgoing data frames and ACKs for a device.
    /// Spec 4.4.1.1 step 1a: only provisional or verified `apsDeviceKeyPairSet`
    /// entries may encrypt; a key issued to a device but not yet verified may not.
    fn data_link_key(&self, eui64: Eui64) -> Option<Key> {
        match self.device_key(eui64) {
            Some(entry) if entry.attributes == KeyAttributes::Unverified => None,
            Some(entry) => Some(entry.key.clone()),
            None => Some(self.unkeyed_link_key(eui64)),
        }
    }

    /// APS-encrypt a data frame for a device with its current link key (key identifier
    /// `DataKey`, spec 4.4.1.1 step 1a). `None` when the device's key may not be used
    /// for encryption yet.
    pub fn encrypt_data<'f>(
        &mut self,
        destination: Eui64,
        frame: &'f ApsDataFrame,
    ) -> Option<SecuredApsFrame<'f, ApsDataFrame>> {
        let key = self.data_link_key(destination)?;
        let aux_header = self.next_aux_header(NwkSecurityHeaderKeyId::DataKey);

        Some(SecuredApsFrame::new(frame, &key, &aux_header))
    }

    /// APS-encrypt an acknowledgement; ACKs mirror the security of the frame they
    /// acknowledge. `None` when the device's key may not be used for encryption yet.
    pub fn encrypt_ack<'f>(
        &mut self,
        destination: Eui64,
        ack: &'f ApsAckFrame,
    ) -> Option<SecuredApsFrame<'f, ApsAckFrame>> {
        let key = self.data_link_key(destination)?;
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
    /// device's link key, falling back to the well-known key (devices encrypt with the
    /// well-known key until their key exchange completes, so retried frames may still
    /// use it even when a unique key is on record). Frames secured with a unique link
    /// key are checked against the incoming frame counter to reject replays.
    ///
    /// Also returns which key it was secured under, so a reply can reuse the same
    /// key-pair entry (spec 4.7.3.8 step 2).
    fn decrypt_frame<T>(
        &mut self,
        source: Eui64,
        aux_header: &ApsAuxHeader,
        network_key: &Key,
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

        let (link_key, entry) = self.device_link_key_with_entry(source);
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
    ) -> Option<(ApsCommandFrame, AppliedKey)> {
        self.decrypt_frame(source, &frame.aux_header, network_key, |key| {
            frame.decrypt(key).ok()
        })
    }

    pub fn decrypt_data(
        &mut self,
        source: Eui64,
        frame: &EncryptedApsDataFrame<'_>,
        network_key: &Key,
    ) -> Option<ApsDataFrame> {
        self.decrypt_frame(source, &frame.aux_header, network_key, |key| {
            frame.decrypt(key, source).ok()
        })
        .map(|(frame, _key)| frame)
    }

    pub fn decrypt_ack(
        &mut self,
        source: Eui64,
        frame: &EncryptedApsAckFrame<'_>,
        network_key: &Key,
    ) -> Option<ApsAckFrame> {
        self.decrypt_frame(source, &frame.aux_header, network_key, |key| {
            frame.decrypt(key, source).ok()
        })
        .map(|(frame, _key)| frame)
    }
}
