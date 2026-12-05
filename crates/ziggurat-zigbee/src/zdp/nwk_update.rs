//! Mgmt_NWK_Update_req on a router (spec 2.4.3.3.9.2): what the request asks for, or
//! why it is refused.

use alloc::vec::Vec;
use core::ops::RangeInclusive;
use core::time::Duration;
use ziggurat_ieee_802154::types::{Eui64, Nwk};

use super::{MgmtNwkUpdateNotify, MgmtNwkUpdateReq, ZdpStatus};

/// Channel page 0 holds the 2.4 GHz channels 11 to 26, one mask bit each (spec Table
/// 3-7). The five high bits of a mask hold the channel page.
const PAGE_0_CHANNELS: RangeInclusive<u8> = 11..=26;
const CHANNEL_PAGE_BITS: u32 = 0xF800_0000;
const CHANNEL_BITS: u32 = !CHANNEL_PAGE_BITS;

/// 802.15.4 `aBaseSuperframeDuration`, and the 2.4 GHz symbol period.
const BASE_SUPERFRAME_DURATION_SYMBOLS: u64 = 960;
const SYMBOL_PERIOD_MICROS: u64 = 16;

/// `apsTrustCenterAddress` in a distributed security network, which has no trust center.
const DISTRIBUTED_TRUST_CENTER_ADDRESS: Eui64 = Eui64([0xFF; 8]);

/// The largest ScanCount a request may carry. R23.2 allows one (spec 2.4.3.3.9), but
/// earlier revisions allow five.
const MAX_SCAN_COUNT: u8 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NwkUpdate {
    /// Switch to the channel once the request had time to reach the whole network.
    ChangeChannel { channel: u8, update_id: u8 },
    /// Store a new channel mask and network manager.
    UpdateManager { channel_mask: u32, manager: Nwk },
    /// Measure the energy on each channel, `count` times, reporting each pass.
    EnergyScan {
        channels: Vec<u8>,
        duration: Duration,
        count: u8,
    },
    /// Refuse the request, reporting the status in a Mgmt_NWK_Update_notify.
    Reject(ZdpStatus),
}

impl NwkUpdate {
    /// What the request asks for. Scans and refusals are only for a request unicast to
    /// us: a broadcast one is dropped instead (spec 2.4.3.3.9.3). A channel change is
    /// refused while an earlier one is still waiting to happen, as EmberZNet does, so a
    /// late request cannot undo a newer one.
    ///
    /// `next_channel_change` is `nwkNextChannelChange`; `trust_center_address` is
    /// `apsTrustCenterAddress`.
    pub fn from_request(
        request: &MgmtNwkUpdateReq,
        unicast: bool,
        channel_change_pending: bool,
        next_channel_change: u32,
        trust_center_address: Eui64,
    ) -> Option<Self> {
        let reject_with = |status| unicast.then_some(Self::Reject(status));
        let reject = || reject_with(ZdpStatus::InvRequestType);

        let channels: Vec<u8> = if request.scan_channels & CHANNEL_PAGE_BITS == 0 {
            PAGE_0_CHANNELS
                .filter(|channel| request.scan_channels & (1 << channel) != 0)
                .collect()
        } else {
            Vec::new()
        };

        match request.scan_duration {
            0xFE => {
                // Spec 2.4.3.3.9.2 step 3a: only the announced next channel
                if next_channel_change != 0 && request.scan_channels != next_channel_change {
                    return reject_with(ZdpStatus::NotAuthorized);
                }

                let requested = (request.scan_channels & CHANNEL_BITS).count_ones();

                // Exactly one channel, one we support (steps 3b and 3c), and no change
                // already pending. The pending check is an addition beyond the spec
                match channels[..] {
                    [channel] if requested == 1 && !channel_change_pending => {
                        Some(Self::ChangeChannel {
                            channel,
                            update_id: request
                                .nwk_update_id
                                .expect("a channel change carries an update id"),
                        })
                    }
                    _ => reject(),
                }
            }
            0xFF => {
                let manager = request
                    .nwk_manager_addr
                    .expect("a manager update carries the manager");

                // Spec 2.4.3.3.9.2 step 4a: in a network with a trust center, the
                // manager is the coordinator
                if trust_center_address != DISTRIBUTED_TRUST_CENTER_ADDRESS
                    && manager != Nwk(0x0000)
                {
                    return None;
                }

                Some(Self::UpdateManager {
                    channel_mask: request.scan_channels,
                    manager,
                })
            }
            exponent @ 0x00..=0x05 => {
                if !unicast {
                    return None;
                }

                let count = request
                    .scan_count
                    .expect("a scan request carries a scan count");

                if channels.is_empty() || count > MAX_SCAN_COUNT {
                    return reject();
                }

                let symbols = BASE_SUPERFRAME_DURATION_SYMBOLS * ((1 << exponent) + 1);
                Some(Self::EnergyScan {
                    channels,
                    duration: Duration::from_micros(symbols * SYMBOL_PERIOD_MICROS),
                    count,
                })
            }
            _ => reject(),
        }
    }
}

/// The notify refusing a request.
pub const fn rejection(status: ZdpStatus) -> MgmtNwkUpdateNotify {
    MgmtNwkUpdateNotify {
        status,
        scanned_channels: 0,
        total_transmissions: 0,
        transmission_failures: 0,
        energy_values: Vec::new(),
    }
}

/// The notify reporting one energy scan pass: one energy value per scanned channel,
/// in ascending channel order.
pub fn scan_report(
    channels: &[u8],
    energy_values: Vec<u8>,
    total_transmissions: u16,
) -> MgmtNwkUpdateNotify {
    MgmtNwkUpdateNotify {
        status: ZdpStatus::Success,
        scanned_channels: channels
            .iter()
            .fold(0, |mask, channel| mask | (1 << channel)),
        total_transmissions,
        // TODO: the spec sums the neighbor table's TransmitFailure counters here
        // (frequency agility annex). Ours are kept but never read, and zigpy ignores
        // this field: sum them, or drop the dead counters
        transmission_failures: 0,
        energy_values,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRUST_CENTER: Eui64 = Eui64([0x11; 8]);

    // Spec 2.4.3.3.9.2 steps 3a and 4a
    #[test]
    fn test_requests_refused_by_the_network_settings() {
        let channel_change = MgmtNwkUpdateReq {
            scan_channels: 1 << 15,
            scan_duration: 0xFE,
            scan_count: None,
            nwk_update_id: Some(1),
            nwk_manager_addr: None,
        };

        // A channel other than the announced next one is not authorized
        assert_eq!(
            NwkUpdate::from_request(&channel_change, true, false, 1 << 20, TRUST_CENTER),
            Some(NwkUpdate::Reject(ZdpStatus::NotAuthorized))
        );
        assert_eq!(
            NwkUpdate::from_request(&channel_change, true, false, 1 << 15, TRUST_CENTER),
            Some(NwkUpdate::ChangeChannel {
                channel: 15,
                update_id: 1,
            })
        );

        let manager_update = MgmtNwkUpdateReq {
            scan_channels: 1 << 15,
            scan_duration: 0xFF,
            scan_count: None,
            nwk_update_id: Some(0),
            nwk_manager_addr: Some(Nwk(0x1234)),
        };

        // With a trust center, only the coordinator can be the manager
        assert_eq!(
            NwkUpdate::from_request(&manager_update, true, false, 0, TRUST_CENTER),
            None
        );
        assert_eq!(
            NwkUpdate::from_request(
                &manager_update,
                true,
                false,
                0,
                DISTRIBUTED_TRUST_CENTER_ADDRESS
            ),
            Some(NwkUpdate::UpdateManager {
                channel_mask: 1 << 15,
                manager: Nwk(0x1234),
            })
        );
    }
}
