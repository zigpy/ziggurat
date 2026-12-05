//! Off-network steering (BDB 9.8): scan the primary channels, then the secondary
//! channels, and try to join each network found.

use alloc::collections::VecDeque;

use ziggurat_ieee_802154::Ieee802154Frame;
use ziggurat_ieee_802154::types::{Eui64, Key};
use ziggurat_zigbee::Instant;

use crate::attach::{Attach, AttachError};
use crate::discovery::{ChannelMask, DiscoveryTable, PotentialParent, Scan, ScanPurpose};
use crate::{Action, Joined};

/// How many parents of one network are tried before moving to the next network.
/// BDB 9.8 step 7 allows retrying the same network, and bdbcRecSameNetworkRetryAttempts
/// is 3. Each retry tries the next parent instead of the one that failed, as spec
/// 3.6.1.5.2 allows.
const SAME_NETWORK_ATTEMPTS: usize = 3;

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
        /// The parents of this network still to try after this one
        parents: VecDeque<PotentialParent>,
        attach: Attach,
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
    /// Whether the secondary channels were scanned (BDB vScansComplete)
    scans_complete: bool,
    phase: Phase,
    actions: VecDeque<Action>,
}

impl Steering {
    pub fn new(config: SteeringConfig, now: Instant) -> Self {
        let primary_channels = config.primary_channels;
        let mut steering = Self {
            config,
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
            Phase::Done => None,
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
            Phase::Done => {}
        }
    }

    pub fn handle_transmitted(&mut self, now: Instant, acked: bool) {
        if let Phase::Joining { attach, .. } = &mut self.phase
            && let Some(result) = attach.handle_transmitted(now, acked)
        {
            self.handle_attach_result(now, result);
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
            Phase::Done => {}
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

        let mut parents: VecDeque<PotentialParent> = self
            .table
            .parents(network)
            .into_iter()
            .take(SAME_NETWORK_ATTEMPTS)
            .collect();
        let parent = parents
            .pop_front()
            .expect("a network in the table has a parent");

        self.phase = Phase::Joining {
            networks,
            parents,
            attach: Attach::start(parent, &mut self.actions),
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
            mut parents,
            ..
        } = core::mem::replace(&mut self.phase, Phase::Done)
        else {
            unreachable!("attach results only come while joining");
        };

        // BDB 9.8 step 9 resets the network parameters after a failed join. The next
        // attempt or scan programs the radio afresh, so nothing is left to reset.
        match parents.pop_front() {
            Some(parent) => {
                self.phase = Phase::Joining {
                    networks,
                    parents,
                    attach: Attach::start(parent, &mut self.actions),
                };
            }
            None => self.join_next_network(now, networks),
        }
    }

    /// BDB 9.8 steps 10 and 11: after the primary channels, scan the secondary ones.
    fn no_network_joined(&mut self, now: Instant) {
        if self.scans_complete {
            self.phase = Phase::Done;
            self.actions
                .push_back(Action::Done(Err(SteeringError::NoNetworks)));
            return;
        }

        self.scans_complete = true;
        let secondary_channels = self.config.secondary_channels;
        self.start_scan(now, secondary_channels);
    }
}
