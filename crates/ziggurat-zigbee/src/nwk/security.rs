use crate::flat_map::FlatMap;

use ziggurat_ieee_802154::types::{Eui64, Key};

#[derive(Debug)]
enum NetworkKeyType {
    Standard = 1,
}

#[derive(Debug)]
struct NwkSecurityDescriptor {
    key_seq_number: u8,
    outgoing_frame_counter: OutgoingFrameCounter,
    incoming_frame_counter_set: FlatMap<Eui64, u32>,
    key: Key,
    #[allow(dead_code)]
    network_key_type: NetworkKeyType,
}

/// Proof that a frame passed NWK security processing: its transmitter holds the network
/// key. Only decryption creates one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Authenticated {
    sender: Eui64,
}

impl Authenticated {
    pub(crate) const fn new(sender: Eui64) -> Self {
        Self { sender }
    }

    #[cfg(feature = "test-support")]
    pub const fn for_tests(sender: Eui64) -> Self {
        Self::new(sender)
    }

    /// The device that secured the frame: for a relayed frame, the last hop.
    pub const fn sender(&self) -> Eui64 {
        self.sender
    }
}

/// How many counters one reservation adds.
pub(crate) const RESERVATION_SIZE: u32 = 4096;
/// The next reservation is requested once this few reserved counters remain. Storing is
/// asynchronous, so half a block is left to cover a slow store.
pub(crate) const LOW_WATER_MARK: u32 = RESERVATION_SIZE / 2;

/// No counter is left below the stored reservation.
#[derive(Debug, PartialEq, Eq)]
pub struct Exhausted;

/// An outgoing security frame counter, used only below its reservation. A reservation is an
/// exclusive upper bound: the first counter the next boot may use.
#[derive(Debug)]
pub(crate) struct OutgoingFrameCounter {
    /// The last counter used, or the starting value.
    counter: u32,
    /// The last reservation known to be stored.
    limit: u32,
    /// A reservation requested but not yet stored.
    requested: Option<u32>,
}

impl OutgoingFrameCounter {
    /// Nothing is reserved yet: the first counter waits for a reservation.
    pub(crate) const fn new(counter: u32) -> Self {
        Self {
            counter,
            limit: counter,
            requested: None,
        }
    }

    pub(crate) const fn current(&self) -> u32 {
        self.counter
    }

    /// Never moves the counter backwards. Nothing is reserved past it.
    pub(crate) fn restore(&mut self, counter: u32) {
        self.counter = self.counter.max(counter);
        self.limit = self.counter;
    }

    /// The next counter, if it is below the stored reservation. The counter must never
    /// wrap: that would reuse a CCM* nonce. The spec's remedy near the end of the counter
    /// space is key rotation, which is not yet implemented.
    pub(crate) const fn take(&mut self) -> Result<u32, Exhausted> {
        let next = self.counter.checked_add(1).unwrap();
        if next >= self.limit {
            return Err(Exhausted);
        }

        self.counter = next;
        Ok(next)
    }

    /// The next counter even at or past the stored reservation, for a caller that cannot
    /// wait for one.
    pub(crate) const fn take_unreserved(&mut self) -> u32 {
        self.counter = self.counter.checked_add(1).unwrap();
        self.counter
    }

    /// The next reservation to store, once few reserved counters remain and none is
    /// requested yet.
    #[must_use]
    pub(crate) const fn request_reservation(&mut self) -> Option<u32> {
        if self.requested.is_some() || self.limit.saturating_sub(self.counter) > LOW_WATER_MARK {
            return None;
        }

        // Spec 4.3.1.2: the last counter, u32::MAX, is never used. Once it is reserved
        // up to, nothing is left to reserve
        let reservation = self.counter.saturating_add(RESERVATION_SIZE);
        if reservation <= self.limit {
            return None;
        }

        self.requested = Some(reservation);
        Some(reservation)
    }

    /// A reservation is stored: counters below it may be used.
    pub(crate) fn stored(&mut self, reservation: u32) {
        self.limit = self.limit.max(reservation);
        if self
            .requested
            .is_some_and(|requested| requested <= self.limit)
        {
            self.requested = None;
        }
    }
}

/// The NWK security material: the network key, its outgoing frame counter, and the
/// per-relayer incoming frame counters used for replay protection (spec 4.3.1.2).
#[derive(Debug)]
pub struct NwkSecurity {
    primary: NwkSecurityDescriptor,
    /// Key rotation is not yet implemented; the alternate material is a placeholder
    #[allow(dead_code)]
    alternate: NwkSecurityDescriptor,
    active_key_seq_number: u8,
    /// Indicates whether incoming NWK frames SHALL be all checked for freshness when
    /// the memory for incoming frame counts is exceeded.
    #[allow(dead_code)]
    all_fresh: bool,
}

impl NwkSecurity {
    pub fn new(key: Key, key_seq_number: u8) -> Self {
        Self {
            primary: NwkSecurityDescriptor {
                key_seq_number,
                outgoing_frame_counter: OutgoingFrameCounter::new(0),
                incoming_frame_counter_set: FlatMap::new(),
                key,
                network_key_type: NetworkKeyType::Standard,
            },
            alternate: NwkSecurityDescriptor {
                key_seq_number: 0,
                outgoing_frame_counter: OutgoingFrameCounter::new(0),
                incoming_frame_counter_set: FlatMap::new(),
                key: Key::from_hex("00000000000000000000000000000000"),
                network_key_type: NetworkKeyType::Standard,
            },
            active_key_seq_number: key_seq_number,
            all_fresh: false,
        }
    }

    pub fn network_key(&self) -> Key {
        self.primary.key.clone()
    }

    /// Take a network key the trust center sent us. The outgoing frame counter carries
    /// on; the incoming ones were counted under the old key.
    pub fn replace_network_key(&mut self, key: Key, key_seq_number: u8) {
        self.primary.key = key;
        self.primary.key_seq_number = key_seq_number;
        self.primary.incoming_frame_counter_set.clear();
        self.active_key_seq_number = key_seq_number;
    }

    pub const fn key_seq_number(&self) -> u8 {
        self.primary.key_seq_number
    }

    pub const fn active_key_seq_number(&self) -> u8 {
        self.active_key_seq_number
    }

    pub const fn outgoing_frame_counter(&self) -> u32 {
        self.primary.outgoing_frame_counter.current()
    }

    /// Restore the outgoing frame counter persisted by the client. Never moves it
    /// backwards.
    pub fn restore_outgoing_frame_counter(&mut self, counter: u32) {
        self.primary.outgoing_frame_counter.restore(counter);
    }

    /// Advance the outgoing security frame counter, if its reservation allows.
    pub const fn next_outgoing_frame_counter(&mut self) -> Result<u32, Exhausted> {
        self.primary.outgoing_frame_counter.take()
    }

    /// The next frame counter reservation to store, if one is due.
    #[must_use]
    pub const fn request_frame_counter_reservation(&mut self) -> Option<u32> {
        self.primary.outgoing_frame_counter.request_reservation()
    }

    /// A frame counter reservation is stored.
    pub fn frame_counter_reservation_stored(&mut self, reservation: u32) {
        self.primary.outgoing_frame_counter.stored(reservation);
    }

    /// Validate an inbound secured frame's auxiliary header against the active
    /// security material, returning the key to decrypt it with. `None` rejects the
    /// frame: an unknown key sequence number, or a frame counter that rolled
    /// backward for the relaying device (replay protection, spec 4.3.1.2).
    ///
    /// `joining` is set for the first secured frame of a device that joins us fresh, by
    /// association, and was sent the network key. A factory reset may have erased its
    /// counter (spec 4.3.4), so a lower one is accepted, although spec 4.3.1.2 has no
    /// such exception. A spoofed association while joins are permitted can then reopen
    /// replays of its old frames.
    pub fn inbound_network_key(
        &self,
        sender: Eui64,
        key_sequence_number: u8,
        frame_counter: u32,
        joining: bool,
    ) -> Option<Key> {
        if key_sequence_number != self.active_key_seq_number {
            tracing::debug!("Ignoring frame, key sequence number is unknown");
            return None;
        }

        // Spec 4.3.1.2 step 1: a frame counter at its maximum value is rejected
        // outright; the sender must rotate the network key before it wraps.
        if frame_counter == u32::MAX {
            tracing::debug!("Ignoring frame, frame counter is at its maximum value");
            return None;
        }

        match self.primary.incoming_frame_counter_set.get(&sender) {
            Some(_) if joining => {
                tracing::debug!("Sender joins fresh, not validating frame counter");
            }
            None => {
                tracing::debug!("Unknown sender, not validating frame counter");
            }
            Some(&last_stored_frame_counter) => {
                if frame_counter == last_stored_frame_counter {
                    tracing::debug!("Ignoring frame, duplicate frame counter {frame_counter}");
                    return None;
                }

                if frame_counter < last_stored_frame_counter {
                    tracing::debug!(
                        "Ignoring frame, frame counter has rolled backward from \
                         {last_stored_frame_counter} to {frame_counter}"
                    );
                    return None;
                }
            }
        }

        Some(self.primary.key.clone())
    }

    /// Store the security frame counter of a successfully decrypted frame for its
    /// relaying device, the baseline for future replay checks.
    pub fn note_inbound_frame_counter(&mut self, sender: Eui64, frame_counter: u32) -> Option<u32> {
        self.primary
            .incoming_frame_counter_set
            .insert(sender, frame_counter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh counter at `counter` with one reservation stored.
    fn reserved_at(counter: u32) -> NwkSecurity {
        let mut security = NwkSecurity::new(Key([0; 16]), 0);
        security.restore_outgoing_frame_counter(counter);
        assert_eq!(security.next_outgoing_frame_counter(), Err(Exhausted));

        let reservation = security.request_frame_counter_reservation().unwrap();
        assert_eq!(reservation, counter + RESERVATION_SIZE);
        security.frame_counter_reservation_stored(reservation);

        security
    }

    #[test]
    fn test_counters_are_taken_up_to_the_reservation() {
        let mut security = reserved_at(100);

        for expected in 101..100 + RESERVATION_SIZE {
            assert_eq!(security.next_outgoing_frame_counter(), Ok(expected));
        }
        assert_eq!(security.next_outgoing_frame_counter(), Err(Exhausted));
        assert_eq!(
            security.outgoing_frame_counter(),
            100 + RESERVATION_SIZE - 1
        );
    }

    #[test]
    fn test_reservation_is_requested_once_at_the_low_water_mark() {
        let mut security = reserved_at(0);

        while security.outgoing_frame_counter() < RESERVATION_SIZE - LOW_WATER_MARK - 1 {
            security.next_outgoing_frame_counter().unwrap();
            assert_eq!(security.request_frame_counter_reservation(), None);
        }

        let counter = security.next_outgoing_frame_counter().unwrap();
        assert_eq!(
            security.request_frame_counter_reservation(),
            Some(counter + RESERVATION_SIZE)
        );
        assert_eq!(security.request_frame_counter_reservation(), None);
    }

    #[test]
    fn test_stored_reservation_raises_the_limit() {
        let mut security = reserved_at(0);

        while security.next_outgoing_frame_counter().is_ok() {}
        let counter = security.outgoing_frame_counter();
        let reservation = security.request_frame_counter_reservation().unwrap();

        security.frame_counter_reservation_stored(reservation);
        assert_eq!(security.next_outgoing_frame_counter(), Ok(counter + 1));
        assert_eq!(security.request_frame_counter_reservation(), None);
    }

    #[test]
    fn test_only_a_joining_device_may_restart_its_frame_counter() {
        const DEVICE: Eui64 = Eui64([0xD1; 8]);

        let mut security = NwkSecurity::new(Key([0; 16]), 0);
        security.note_inbound_frame_counter(DEVICE, 100);

        assert_eq!(security.inbound_network_key(DEVICE, 0, 1, false), None);
        assert!(security.inbound_network_key(DEVICE, 0, 1, true).is_some());

        // The other checks still apply
        assert_eq!(security.inbound_network_key(DEVICE, 1, 1, true), None);
        assert_eq!(
            security.inbound_network_key(DEVICE, 0, u32::MAX, true),
            None
        );

        // Its new count is checked from the first frame on
        security.note_inbound_frame_counter(DEVICE, 1);
        assert_eq!(security.inbound_network_key(DEVICE, 0, 1, false), None);
        assert!(security.inbound_network_key(DEVICE, 0, 2, false).is_some());
    }

    #[test]
    fn test_restored_counter_has_nothing_reserved() {
        let mut security = reserved_at(0);
        security.restore_outgoing_frame_counter(12_345);

        assert_eq!(security.next_outgoing_frame_counter(), Err(Exhausted));
        assert_eq!(
            security.request_frame_counter_reservation(),
            Some(12_345 + RESERVATION_SIZE)
        );
    }
}
