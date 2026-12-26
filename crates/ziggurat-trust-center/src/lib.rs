//! The trust center's key state and policy: unique link key issuance and verification,
//! keys awaiting verification, provisional install-code keys, the TCLK seed, and the
//! join window. It handles Update-Device, Request-Key and Verify-Key, and returns
//! [`Action`]s for its caller to carry out. The key pair table it works on stays in
//! [`ApsSecurity`], passed in by the caller.
#![no_std]

extern crate alloc;

use subtle::ConstantTimeEq;
use ziggurat_ieee_802154::types::{Eui64, Key};
use ziggurat_zigbee::Instant;
use ziggurat_zigbee::aps::security::{AppliedKey, ApsSecurity, KeyAttributes};
use ziggurat_zigbee::crypto::{ezsp_tclk, verify_key_hash, zstack_tclk};
use ziggurat_zigbee::flat_map::FlatMap;

mod handlers;
#[cfg(test)]
mod tests;

pub use handlers::{Action, UpdateDeviceSender};

/// Whether a device is attaching fresh or rejoining.
///
/// Selects the link key that protects the transported network key: a fresh joiner only
/// holds the well-known (or install-code) key, while a rejoining device holds the key it
/// was last issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinKind {
    New,
    Rejoin,
}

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

/// A freshly issued unique key awaiting a Verify-Key exchange. The device's current key
/// (a previously verified key, or the well-known/seed fallback) stays usable until this
/// is promoted, so a device that never verifies is never stranded without a usable key
/// (spec 4.7.3.3 / 4.7.3.8).
#[derive(Debug)]
struct PendingKey {
    key: Key,
    /// The key-pair entry of the key that secured the Transport-Key carrying `key`.
    /// `AppliedKey::Device` names whatever key the device has stored (the seed-derived
    /// key while it has none), so `stored_key` pins down which key that was.
    sent_under: AppliedKey,
    /// The device's stored key when `key` was issued
    stored_key: Option<Key>,
}

/// The trust center's own state. The key pair table it reads and writes is the
/// caller's [`ApsSecurity`].
#[derive(Debug)]
pub struct TrustCenter {
    /// When set, unique link keys are derived from this seed instead of generated
    /// randomly, mirroring the stack the network was taken over from
    tclk_seed: Option<TclkSeed>,
    /// Keys issued and not yet verified, keyed by device
    pending_keys: FlatMap<Eui64, PendingKey>,
    /// Install-code keys of devices that may still use another unique key, keyed by
    /// device. Each takes effect once its device joins fresh.
    provisional_keys: FlatMap<Eui64, Key>,
    /// Deadline until which new devices may join through a router. Opened on every
    /// permit, independent of the beacon window, so a steered join completes while the
    /// coordinator's own beacon stays closed. Rejoins are never gated by this.
    joins_until: Option<Instant>,
}

impl TrustCenter {
    pub const fn new(tclk_seed: Option<TclkSeed>) -> Self {
        Self {
            tclk_seed,
            pending_keys: FlatMap::new(),
            provisional_keys: FlatMap::new(),
            joins_until: None,
        }
    }

    /// The key pending for a device. An entry is stale once the device's stored key
    /// differs from the one it was issued under: it went out under the replaced key, so
    /// a request under the new one must not get it back (with a TCLK seed the derived
    /// key is issued anyway). A stale entry is dropped. A stored key rewritten with the
    /// same value keeps the pending key valid.
    fn pending_key(&mut self, aps_security: &ApsSecurity, eui64: Eui64) -> Option<&PendingKey> {
        let stored_key = aps_security.device_key(eui64).map(|link_key| &link_key.key);

        if self
            .pending_keys
            .get(&eui64)
            .is_some_and(|pending| pending.stored_key.as_ref() != stored_key)
        {
            self.pending_keys.remove(&eui64);
        }

        self.pending_keys.get(&eui64)
    }

    pub const fn tclk_seed(&self) -> Option<&TclkSeed> {
        self.tclk_seed.as_ref()
    }

    /// The key a device with no stored link key shares with us, with the key-pair
    /// entry it counts as: the key a configured TCLK seed issued to it (possibly
    /// before we took over the network: devices keep using their seed-derived keys
    /// across a trust center swap without ever rejoining), otherwise the well-known
    /// global key.
    #[allow(clippy::option_if_let_else)]
    pub fn unkeyed_link_key(&self, aps_security: &ApsSecurity, eui64: Eui64) -> (Key, AppliedKey) {
        match &self.tclk_seed {
            Some(seed) => (seed.derive(eui64), AppliedKey::Device),
            None => (aps_security.global_link_key().clone(), AppliedKey::Global),
        }
    }

    /// The link key currently shared with an on-network device: its negotiated unique
    /// key, otherwise [`Self::unkeyed_link_key`].
    ///
    /// Only joining devices share the well-known key: fresh joins use
    /// [`Self::join_link_key`] instead.
    pub fn device_link_key(&self, aps_security: &ApsSecurity, eui64: Eui64) -> Key {
        aps_security
            .link_key(eui64, |aps_security| {
                self.unkeyed_link_key(aps_security, eui64)
            })
            .0
    }

    /// The key a factory-new joiner shares with us before any key exchange: its
    /// provisional install-code key if one was registered, otherwise the well-known
    /// key. A joiner never holds a seed-derived key yet, nor a key it was issued before:
    /// those stay stored until the join is admitted.
    pub fn join_link_key(&self, aps_security: &ApsSecurity, eui64: Eui64) -> Key {
        if let Some(key) = self.provisional_keys.get(&eui64) {
            return key.clone();
        }

        aps_security
            .device_key(eui64)
            .filter(|link_key| link_key.attributes == KeyAttributes::Provisional)
            .map_or_else(
                || aps_security.global_link_key().clone(),
                |link_key| link_key.key.clone(),
            )
    }

    /// Whether a device shares a key with us other than the well-known one. With a
    /// TCLK seed configured every device implicitly does.
    pub fn has_unique_link_key(&self, aps_security: &ApsSecurity, eui64: Eui64) -> bool {
        aps_security.device_key(eui64).is_some() || self.tclk_seed.is_some()
    }

    /// Register a link key provisioned out of band (derived from an install code)
    /// for a device expected to join: an `apsDeviceKeyPairSet` entry with
    /// `PROVISIONAL_KEY` attributes, replacing the well-known key for that device.
    ///
    /// With a verified key on record, or a TCLK seed that derives one, the device may be
    /// on the network and keeps using that key unless it is reset. The provisional key
    /// then waits for the device's next fresh join.
    pub fn set_provisional_key(&mut self, aps_security: &mut ApsSecurity, eui64: Eui64, key: Key) {
        let has_other_unique_key = match aps_security.device_key(eui64) {
            Some(link_key) => link_key.attributes != KeyAttributes::Provisional,
            None => self.tclk_seed.is_some(),
        };

        if has_other_unique_key {
            self.provisional_keys.insert(eui64, key);
        } else {
            aps_security.set_device_key(eui64, key, KeyAttributes::Provisional);
        }
    }

    /// A device is joining fresh. A provisional (install-code) key is its
    /// pre-configured link key: one waiting for this join takes effect now, one already
    /// in the key table survives the join. It is returned for the client to persist; any
    /// other key on record is stale, since a factory-new device only knows the
    /// well-known link key.
    ///
    /// A key issued but not yet verified is stale too, and so is the device's incoming
    /// frame counter: a factory-new device may count its frames from scratch, and the
    /// old value would reject them all as replays. This also holds when its key stays
    /// the same (a provisional key, or a TCLK seed): a spoofed join while joins are
    /// permitted can then reopen replays under that key, which needs the network key.
    fn reset_link_key_state(
        &mut self,
        aps_security: &mut ApsSecurity,
        eui64: Eui64,
    ) -> Option<Key> {
        self.pending_keys.remove(&eui64);

        let provisional_key = self.provisional_keys.remove(&eui64).or_else(|| {
            aps_security
                .device_key(eui64)
                .filter(|link_key| link_key.attributes == KeyAttributes::Provisional)
                .map(|link_key| link_key.key.clone())
        });

        aps_security.forget_device(eui64);

        if let Some(key) = &provisional_key {
            aps_security.set_device_key(eui64, key.clone(), KeyAttributes::Provisional);
        }

        provisional_key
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
    /// stored key changes, or lost on a restart.
    pub fn issue_device_key(
        &mut self,
        aps_security: &ApsSecurity,
        eui64: Eui64,
        fresh_key: Key,
        sent_under: AppliedKey,
    ) -> Key {
        if let Some(pending) = self.pending_key(aps_security, eui64)
            && pending.sent_under == sent_under
        {
            return pending.key.clone();
        }

        let key = self
            .tclk_seed
            .as_ref()
            .map_or(fresh_key, |seed| seed.derive(eui64));
        self.pending_keys.insert(
            eui64,
            PendingKey {
                key: key.clone(),
                sent_under,
                stored_key: aps_security
                    .device_key(eui64)
                    .map(|link_key| link_key.key.clone()),
            },
        );

        key
    }

    /// Zigbee spec 4.4.8.1: check a device's keyed hash proving possession of its link
    /// key, marking the key verified on success. `None` means no key is on record.
    pub fn verify_device_key(
        &mut self,
        aps_security: &mut ApsSecurity,
        eui64: Eui64,
        hash: &[u8; 16],
    ) -> Option<bool> {
        let current_key = self.device_link_key(aps_security, eui64);

        // A just-issued pending key is verified first and, on success, promoted to the
        // device's active key; otherwise the device is re-verifying its current key.
        if let Some(pending) = self.pending_key(aps_security, eui64) {
            let pending = pending.key.clone();
            if !bool::from(verify_key_hash(&pending).ct_eq(hash)) {
                return Some(false);
            }

            // Spec 4.4.8.1.3 step 6: the counter restarts with the confirmed key, as the
            // device may restart its own (BDB 9.2 step 3). Unlike step 6, not for a
            // re-issued identical key (from a TCLK seed), mirroring the same-key
            // exception of spec 4.6.3.5.3.1: Verify-Key is sent unencrypted, so a
            // replayed one must not reset replay protection.
            if pending != current_key {
                aps_security.reset_incoming_frame_counter(eui64);
            }
            aps_security.set_device_key(eui64, pending, KeyAttributes::Verified);
            self.pending_keys.remove(&eui64);
            return Some(true);
        }

        let link_key = aps_security.device_key(eui64)?.key.clone();
        if !bool::from(verify_key_hash(&link_key).ct_eq(hash)) {
            return Some(false);
        }

        aps_security.set_device_key(eui64, link_key, KeyAttributes::Verified);
        Some(true)
    }
}
