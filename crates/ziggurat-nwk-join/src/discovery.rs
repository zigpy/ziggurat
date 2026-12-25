//! Network discovery (spec 3.6.1.5): the active scan, beacon filtering, and the
//! discovery table of potential parents. Joining and rejoining both start with it.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::cmp::Reverse;

use abstract_bits::AbstractBits;
use ziggurat_ieee_802154::types::{Eui64, Nwk, PanId};
use ziggurat_ieee_802154::{Ieee802154Address, Ieee802154BeaconFrame, Ieee802154Frame};
use ziggurat_zigbee::Instant;
use ziggurat_zigbee::beacon::ZigbeeBeacon;
use ziggurat_zigbee::constants::{PROTOCOL_VERSION, STACK_PROFILE};

use crate::{Action, BASE_SUPERFRAME_DURATION, NO_SHORT_ADDRESS, RadioSetup};

/// nwkDiscoveryTableSize default.
pub const DISCOVERY_TABLE_SIZE: usize = 6;

/// The values bdbcfScanDuration may take (BDB Table 4).
pub const SCAN_DURATIONS: core::ops::RangeInclusive<u8> = 0x03..=0x0E;

/// nwkGoodParentLQA: parents heard at or above this LQI are tried first.
pub const GOOD_PARENT_LQI: u8 = 75;

/// A set of channels on channel page 0 (the 2.4 GHz band), one bit per channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelMask(pub u32);

impl ChannelMask {
    /// bdbcfPrimaryChannelList default: channels 11, 15, 20 and 25.
    pub const BDB_PRIMARY: Self = Self(0x0210_8800);
    /// bdbcfSecondaryChannelList default: the other channels from 11 to 26.
    pub const BDB_SECONDARY: Self = Self(0x05EF_7000);

    pub fn channels(self) -> impl Iterator<Item = u8> {
        (11..=26).filter(move |channel| self.0 & (1 << channel) != 0)
    }
}

/// What a scan looks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanPurpose {
    /// Networks that permit joining, or only the one with this extended PAN ID. The radio
    /// has no PAN ID and no short address.
    Join { extended_pan_id: Option<Eui64> },
    /// Our own network, whether it permits joining or not. The radio keeps our PAN ID and
    /// short address.
    Rejoin {
        extended_pan_id: Eui64,
        pan_id: PanId,
        network_address: Nwk,
    },
}

/// An active scan: on each channel in turn, send a beacon request and collect the
/// beacons heard for the scan duration. It ends with the discovery table.
#[derive(Debug)]
pub struct Scan {
    channels: VecDeque<u8>,
    /// How long each channel is listened to
    dwell: core::time::Duration,
    purpose: ScanPurpose,
    dwell_until: Instant,
    table: DiscoveryTable,
}

impl Scan {
    /// `scan_duration` is the exponent n of spec 3.6.1.5: each channel is listened to
    /// for aBaseSuperframeDuration * (2^n + 1). The scan begins at the first
    /// `handle_timeout`, which is due at once.
    pub fn new(
        now: Instant,
        channels: ChannelMask,
        scan_duration: u8,
        purpose: ScanPurpose,
    ) -> Self {
        tracing::debug!("Scanning channels {:?}", channels.0);

        Self {
            channels: channels.channels().collect(),
            dwell: BASE_SUPERFRAME_DURATION * ((1 << scan_duration) + 1),
            purpose,
            dwell_until: now,
            table: DiscoveryTable::default(),
        }
    }

    pub const fn next_timeout(&self) -> Instant {
        self.dwell_until
    }

    /// Move on to the next channel once this one was listened to. Returns the discovery
    /// table once every channel was scanned.
    pub fn handle_timeout(
        &mut self,
        now: Instant,
        actions: &mut VecDeque<Action>,
    ) -> Option<DiscoveryTable> {
        if now < self.dwell_until {
            return None;
        }

        let Some(channel) = self.channels.pop_front() else {
            return Some(core::mem::take(&mut self.table));
        };

        let (pan_id, short_address) = match self.purpose {
            ScanPurpose::Join { .. } => (PanId(0xFFFF), NO_SHORT_ADDRESS),
            ScanPurpose::Rejoin {
                pan_id,
                network_address,
                ..
            } => (pan_id, network_address),
        };
        actions.push_back(Action::Radio(RadioSetup {
            channel,
            pan_id,
            short_address,
            promiscuous: true,
        }));
        actions.push_back(Action::SendBeaconRequest);
        self.dwell_until = now + self.dwell;
        None
    }

    /// The beacon request was sent. 802.15.4 6.3.1.3 listens to the channel from then on,
    /// so the time the radio took to change channel and send does not count.
    pub fn handle_transmitted(&mut self, now: Instant) {
        self.dwell_until = now + self.dwell;
    }

    /// A received frame, with the channel and LQI it was received with.
    pub fn handle_frame(&mut self, frame: &Ieee802154Frame<&[u8]>, channel: u8, lqi: u8) {
        let Ieee802154Frame::Beacon(beacon) = frame else {
            return;
        };
        if let Some(parent) = PotentialParent::from_beacon(beacon, channel, lqi, self.purpose) {
            self.table.insert(parent);
        }
    }
}

/// A discovery table entry (spec Table 3-74).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PotentialParent {
    pub extended_pan_id: Eui64,
    pub channel: u8,
    pub pan_id: PanId,
    pub address: Nwk,
    pub lqi: u8,
    pub update_id: u8,
    pub depth: u8,
}

impl PotentialParent {
    /// Spec 3.6.1.5.1: keep a beacon only from a device we can join or rejoin as a router.
    pub fn from_beacon(
        beacon: &Ieee802154BeaconFrame,
        channel: u8,
        lqi: u8,
        purpose: ScanPurpose,
    ) -> Option<Self> {
        let info = ZigbeeBeacon::from_abstract_bytes(&beacon.beacon_payload).ok()?;

        if info.protocol_id != 0
            || info.protocol_version != PROTOCOL_VERSION
            || info.stack_profile != STACK_PROFILE
        {
            return None;
        }

        // The spec filters on end device capacity, for end devices. We join and rejoin as a router.
        if !info.router_capacity {
            return None;
        }

        match purpose {
            ScanPurpose::Join { extended_pan_id } => {
                // BDB 9.1 asks for networks that permit joining
                if !beacon.superframe_specification.association_permit {
                    return None;
                }
                if extended_pan_id.is_some_and(|wanted| wanted != info.extended_pan_id) {
                    return None;
                }
            }
            // Spec 3.6.1.6.1: a device may rejoin a parent that does not permit joining
            ScanPurpose::Rejoin {
                extended_pan_id, ..
            } => {
                if extended_pan_id != info.extended_pan_id {
                    return None;
                }
            }
        }

        let Some(Ieee802154Address::Nwk(address)) = beacon.header.src_address else {
            return None;
        };
        let pan_id = beacon.header.src_pan_id?;

        Some(Self {
            extended_pan_id: info.extended_pan_id,
            channel,
            pan_id,
            address,
            lqi,
            update_id: info.update_id,
            depth: info.device_depth,
        })
    }

    fn is_same_device(&self, other: &Self) -> bool {
        self.extended_pan_id == other.extended_pan_id
            && self.channel == other.channel
            && self.pan_id == other.pan_id
            && self.address == other.address
    }
}

/// The potential parents heard during a scan (spec 3.6.1.6.1.4), ranked by the
/// parent selection rules of spec 3.6.1.5.2.
#[derive(Debug, Default)]
pub struct DiscoveryTable {
    entries: Vec<PotentialParent>,
}

impl DiscoveryTable {
    /// Add a parent, or refresh it from its newer beacon. A full table drops its lowest
    /// ranked parent for a better one.
    pub fn insert(&mut self, parent: PotentialParent) {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.is_same_device(&parent)) {
            *entry = parent;
            return;
        }

        self.entries.push(parent);
        if self.entries.len() > DISCOVERY_TABLE_SIZE {
            self.sort();
            self.entries.pop();
        }
    }

    /// The networks heard, the one with the best parent first.
    pub fn networks(&mut self) -> Vec<Eui64> {
        self.sort();

        let mut networks: Vec<Eui64> = Vec::new();
        for entry in &self.entries {
            if !networks.contains(&entry.extended_pan_id) {
                networks.push(entry.extended_pan_id);
            }
        }
        networks
    }

    /// The parents of one network, best first.
    pub fn parents(&mut self, extended_pan_id: Eui64) -> Vec<PotentialParent> {
        self.sort();

        self.entries
            .iter()
            .filter(|entry| entry.extended_pan_id == extended_pan_id)
            .cloned()
            .collect()
    }

    /// Best first. Spec 3.6.1.5.2 compares the NWK update ID with wrap, which is not a
    /// total order. Each network's update IDs are compared as signed distances from the
    /// first one in the table instead. That order is total, and it agrees with the
    /// wrapped comparison while the IDs are within 127 of each other.
    fn sort(&mut self) {
        let mut references: Vec<(Eui64, u8)> = Vec::new();
        for entry in &self.entries {
            if !references
                .iter()
                .any(|(id, _)| *id == entry.extended_pan_id)
            {
                references.push((entry.extended_pan_id, entry.update_id));
            }
        }

        self.entries.sort_by_cached_key(|entry| {
            let (_, reference) = references
                .iter()
                .find(|(id, _)| *id == entry.extended_pan_id)
                .expect("every network has a reference");
            Reverse(RankKey::new(
                entry,
                entry.update_id.wrapping_sub(*reference),
            ))
        });
    }
}

/// Spec 3.6.1.5.2, highest priority first. Hub connectivity, preferred parent and
/// uptime come from R23 beacon appendix TLVs, which are not parsed. The LQI decides
/// between otherwise equal parents (rule 6, manufacturer specific).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct RankKey {
    good_link: bool,
    update_id_distance: i8,
    lqi: u8,
}

impl RankKey {
    const fn new(parent: &PotentialParent, update_id_distance: u8) -> Self {
        Self {
            good_link: parent.lqi >= GOOD_PARENT_LQI,
            update_id_distance: update_id_distance.cast_signed(),
            lqi: parent.lqi,
        }
    }
}
