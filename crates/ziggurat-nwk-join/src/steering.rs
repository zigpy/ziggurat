//! Off-network steering (BDB 9.8): scan the primary channels, then the secondary
//! channels, and try to join each network found.

use alloc::collections::VecDeque;
use core::time::Duration;

use ziggurat_ieee_802154::Ieee802154Frame;
use ziggurat_ieee_802154::types::{Eui64, Key};
use ziggurat_zigbee::Instant;

use crate::attach::{Attach, AttachError};
use crate::discovery::{ChannelMask, DiscoveryTable, PotentialParent, Scan, ScanPurpose};
use crate::{Action, Joined};

#[derive(Debug, Clone)]
pub struct SteeringConfig {
    pub ieee_address: Eui64,
    /// The trust center link key the network key is encrypted with: the well-known key,
    /// or one derived from an install code.
    pub tc_link_key: Key,
    /// Join only this network, when set.
    pub extended_pan_id: Option<Eui64>,
    pub primary_channels: ChannelMask,
    pub secondary_channels: ChannelMask,
    /// bdbcfScanDuration: each channel is scanned for
    /// aBaseSuperframeDuration * (2^n + 1).
    pub scan_duration: u8,
}

/// How steering retries and waits.
#[derive(Debug, Clone, Copy)]
pub struct SteeringRetries {
    /// How many join attempts each network gets (BDB 9.8 step 7)
    pub same_network_join_attempts: u8,
    /// macResponseWaitTime: the wait for an association response
    pub mac_response_wait_time: Duration,
    /// How many more times steering runs after it ends without joining a network
    pub retries: u8,
    /// The longest random wait before each retry
    pub max_wait: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SteeringError {
    /// No network could be joined on either channel list.
    NoNetworks,
}

#[derive(Debug)]
enum Phase {
    Scanning(Scan),
    Joining {
        /// The networks still to try after this one
        networks: VecDeque<Eui64>,
        /// The parents of this network in the order they are tried, the next one first
        parents: VecDeque<PotentialParent>,
        /// How many more attempts this network gets after this one
        attempts_left: u8,
        attach: Attach,
    },
    /// Waiting for the caller to choose the wait before steering runs again
    AwaitingRetryWait,
    /// Waiting to run steering again
    Waiting {
        until: Instant,
    },
    Done,
}

/// The off-network steering procedure of BDB 9.8, up to the network key. The TC link
/// key update and the permit joining broadcast that follow need a running stack.
#[derive(Debug)]
pub struct Steering {
    config: SteeringConfig,
    /// The last scan's discovery table
    table: DiscoveryTable,
    retries: SteeringRetries,
    /// Whether the secondary channels were scanned (BDB vScansComplete)
    scans_complete: bool,
    phase: Phase,
    actions: VecDeque<Action>,
}

impl Steering {
    pub fn new(config: SteeringConfig, retries: SteeringRetries, now: Instant) -> Self {
        let primary_channels = config.primary_channels;
        let mut steering = Self {
            config,
            retries,
            table: DiscoveryTable::default(),
            scans_complete: false,
            phase: Phase::Done,
            actions: VecDeque::new(),
        };

        steering.start_scan(now, primary_channels);
        steering
    }

    pub fn poll_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }

    pub const fn next_timeout(&self) -> Option<Instant> {
        match &self.phase {
            Phase::Scanning(scan) => Some(scan.next_timeout()),
            Phase::Joining { attach, .. } => attach.next_timeout(),
            Phase::Waiting { until } => Some(*until),
            Phase::AwaitingRetryWait | Phase::Done => None,
        }
    }

    pub fn handle_timeout(&mut self, now: Instant) {
        match &mut self.phase {
            Phase::Scanning(scan) => {
                if let Some(table) = scan.handle_timeout(now, &mut self.actions) {
                    self.table = table;
                    let networks = self.table.networks().into();
                    self.join_next_network(now, networks);
                }
            }
            Phase::Joining { attach, .. } => {
                if let Some(result) = attach.handle_timeout(now, &mut self.actions) {
                    self.handle_attach_result(now, result);
                }
            }
            Phase::Waiting { until } if now >= *until => {
                let primary_channels = self.config.primary_channels;
                self.start_scan(now, primary_channels);
            }
            Phase::AwaitingRetryWait | Phase::Waiting { .. } | Phase::Done => {}
        }
    }

    /// Run steering again once `wait` has passed, after `Action::WaitBeforeRetry`.
    pub fn retry_after(&mut self, now: Instant, wait: Duration) {
        let Phase::AwaitingRetryWait = self.phase else {
            unreachable!("a retry wait comes only after Action::WaitBeforeRetry");
        };

        tracing::debug!("No network joined, steering again in {wait:?}");
        self.phase = Phase::Waiting { until: now + wait };
    }

    pub fn handle_transmitted(&mut self, now: Instant, acked: bool) {
        match &mut self.phase {
            Phase::Scanning(scan) => scan.handle_transmitted(now),
            Phase::Joining { attach, .. } => {
                if let Some(result) = attach.handle_transmitted(now, acked) {
                    self.handle_attach_result(now, result);
                }
            }
            Phase::AwaitingRetryWait | Phase::Waiting { .. } | Phase::Done => {}
        }
    }

    /// A received frame, with the channel and LQI it was received with.
    pub fn handle_frame(
        &mut self,
        now: Instant,
        frame: &Ieee802154Frame<&[u8]>,
        channel: u8,
        lqi: u8,
    ) {
        match &mut self.phase {
            Phase::Scanning(scan) => scan.handle_frame(frame, channel, lqi),
            Phase::Joining { attach, .. } => {
                if let Some(result) = attach.handle_frame(
                    now,
                    frame,
                    self.config.ieee_address,
                    &self.config.tc_link_key,
                    &mut self.actions,
                ) {
                    self.handle_attach_result(now, result);
                }
            }
            Phase::AwaitingRetryWait | Phase::Waiting { .. } | Phase::Done => {}
        }
    }

    fn start_scan(&mut self, now: Instant, channels: ChannelMask) {
        self.phase = Phase::Scanning(Scan::new(
            now,
            channels,
            self.config.scan_duration,
            ScanPurpose::Join {
                extended_pan_id: self.config.extended_pan_id,
            },
        ));
        self.handle_timeout(now);
    }

    /// BDB 9.8 step 5: try the next network found, from its best parent.
    fn join_next_network(&mut self, now: Instant, mut networks: VecDeque<Eui64>) {
        let Some(network) = networks.pop_front() else {
            self.no_network_joined(now);
            return;
        };

        let parents = self.table.parents(network).into();
        self.attempt_join(networks, parents, self.retries.same_network_join_attempts);
    }

    /// Attach to the next parent of the network. Each attempt tries the next parent, as
    /// spec 3.6.1.5.2 allows. Once every parent was tried, the best one is tried again.
    fn attempt_join(
        &mut self,
        networks: VecDeque<Eui64>,
        mut parents: VecDeque<PotentialParent>,
        attempts: u8,
    ) {
        let parent = parents
            .pop_front()
            .expect("a network in the table has a parent");
        parents.push_back(parent.clone());

        self.phase = Phase::Joining {
            networks,
            parents,
            attempts_left: attempts.saturating_sub(1),
            attach: Attach::start(
                parent,
                self.retries.mac_response_wait_time,
                &mut self.actions,
            ),
        };
    }

    fn handle_attach_result(&mut self, now: Instant, result: Result<Joined, AttachError>) {
        let error = match result {
            Ok(joined) => {
                tracing::info!("Joined {joined:?}");
                self.phase = Phase::Done;
                self.actions.push_back(Action::Done(Ok(joined)));
                return;
            }
            Err(error) => error,
        };

        tracing::debug!("Join attempt failed: {error:?}");

        let Phase::Joining {
            networks,
            parents,
            attempts_left,
            ..
        } = core::mem::replace(&mut self.phase, Phase::Done)
        else {
            unreachable!("attach results only come while joining");
        };

        // BDB 9.8 step 9 resets the network parameters after a failed join. The next
        // attempt or scan programs the radio afresh, so nothing is left to reset.
        if attempts_left > 0 {
            self.attempt_join(networks, parents, attempts_left);
        } else {
            self.join_next_network(now, networks);
        }
    }

    /// BDB 9.8 steps 10 and 11: after the primary channels, scan the secondary ones.
    fn no_network_joined(&mut self, now: Instant) {
        if !self.scans_complete {
            self.scans_complete = true;
            let secondary_channels = self.config.secondary_channels;
            self.start_scan(now, secondary_channels);
            return;
        }

        if self.retries.retries == 0 {
            self.phase = Phase::Done;
            self.actions
                .push_back(Action::Done(Err(SteeringError::NoNetworks)));
            return;
        }

        // BDB 9.8: "If the procedure fails, the joining node MAY retry the procedure up
        // to 3 further times". A random wait first keeps the retry clear of whatever
        // the last scan collided with, such as another joiner that retries too.
        self.retries.retries -= 1;
        self.scans_complete = false;
        self.phase = Phase::AwaitingRetryWait;
        self.actions.push_back(Action::WaitBeforeRetry {
            max_wait: self.retries.max_wait,
        });
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use ziggurat_ieee_802154::types::Nwk;

    use super::*;

    /// A beacon from router 0xABCD on PAN 0x1234, which permits joining.
    const BEACON: [u8; 26] = [
        0x00, 0x80, 0x01, 0x34, 0x12, 0xcd, 0xab, 0xff, 0x8f, 0x00, 0x00, 0x00, 0x22, 0x84, 0x93,
        0xcb, 0x3c, 0x0b, 0x01, 0x44, 0x9f, 0x3a, 0xff, 0xff, 0xff, 0x00,
    ];

    #[test]
    fn channel_is_listened_to_from_the_beacon_request() {
        let mut steering = Steering::new(
            SteeringConfig {
                ieee_address: Eui64([0x11; 8]),
                tc_link_key: Key([0x22; 16]),
                extended_pan_id: None,
                primary_channels: ChannelMask(1 << 15),
                secondary_channels: ChannelMask(0),
                scan_duration: 3,
            },
            SteeringRetries {
                same_network_join_attempts: 1,
                mac_response_wait_time: Duration::from_millis(500),
                retries: 0,
                max_wait: Duration::ZERO,
            },
            Instant::from_micros(0),
        );
        while steering.poll_action().is_some() {}

        // The radio took longer to change channel and send than the scan duration
        let sent = Instant::from_micros(200_000);
        steering.handle_transmitted(sent, true);
        steering.handle_timeout(sent);
        assert_eq!(steering.poll_action(), None);

        // The beacon that answers the request still counts
        let beacon = Ieee802154Frame::from_bytes_without_fcs(&BEACON).unwrap();
        let heard = sent + Duration::from_millis(20);
        steering.handle_frame(heard, &beacon, 15, 200);
        steering.handle_timeout(steering.next_timeout().unwrap());

        let actions: Vec<Action> = core::iter::from_fn(|| steering.poll_action()).collect();
        assert!(matches!(
            actions[..],
            [
                Action::Radio(_),
                Action::SendAssociationRequest {
                    parent: Nwk(0xABCD),
                    ..
                }
            ]
        ));
    }
}
