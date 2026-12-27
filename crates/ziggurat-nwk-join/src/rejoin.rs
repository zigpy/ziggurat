//! The rejoin procedure (BDB 10.1): find our network again, on the current channel and
//! then on the other channels, and rejoin it through a NWK rejoin request (spec
//! 3.6.1.6.1).
//!
//! A router keeps routing for its neighbors while it rejoins. So the procedure is a
//! series of short trips away from our network, each one scan of one channel or one
//! rejoin request, with a rest on our network after each.

use alloc::collections::VecDeque;
use core::time::Duration;

use ziggurat_ieee_802154::Ieee802154Frame;
use ziggurat_ieee_802154::types::{Eui64, Key, Nwk, PanId};
use ziggurat_zigbee::Instant;
use ziggurat_zigbee::constants::MAX_DEPTH;
use ziggurat_zigbee::nwk::commands::Nwk802154AssociationStatus;
use ziggurat_zigbee::nwk::frame::is_assignable;

use crate::discovery::{ChannelMask, PotentialParent, Scan, ScanPurpose};
use crate::{APS_SECURITY_TIMEOUT, Action, RadioSetup};

/// nwkMaxRejoinParentAttempts default: how many parents each kind of rejoin tries after
/// a scan.
const MAX_REJOIN_PARENT_ATTEMPTS: usize = 3;

#[derive(Debug, Clone)]
pub struct RejoinConfig {
    pub extended_pan_id: Eui64,
    pub pan_id: PanId,
    pub network_address: Nwk,
    /// The channel we were last on.
    pub channel: u8,
    /// The network has a trust center, and our link key with it is verified.
    pub centralized: bool,
    /// Contact with the trust center was lost (BDB 7.3).
    pub trust_center_lost: bool,
    pub primary_channels: ChannelMask,
    pub secondary_channels: ChannelMask,
    /// bdbcfScanDuration: each channel is scanned for
    /// aBaseSuperframeDuration * (2^n + 1).
    pub scan_duration: u8,
    /// macResponseWaitTime: the wait for a rejoin response
    pub mac_response_wait_time: Duration,
    /// How long we stay on our network after each trip away from it
    pub rest: Duration,
    /// How long we wait for the network key off our network, at most
    /// apsSecurityTimeOutPeriod. We wait for the rest of that period on our network, as
    /// we drop our neighbors' frames while we are off it.
    // Our first secured frame authenticates us with the parent, which may then no longer
    // relay the key. So this has to cover the time the key normally takes.
    pub network_key_trip: Duration,
}

impl RejoinConfig {
    /// BDB 10.1 step 1: a centralized network that lost its trust center skips secure
    /// rejoins.
    const fn secure_rejoins(&self) -> bool {
        !(self.centralized && self.trust_center_lost)
    }

    const fn includes(&self, step: Step) -> bool {
        match step {
            Step::CurrentChannelSecured => self.secure_rejoins(),
            Step::CurrentChannelTrustCenter => self.centralized,
            Step::PrimaryChannels | Step::SecondaryChannels => true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejoinError {
    /// No parent took us back, on any channel.
    NoParent,
}

/// Our identity on the network after a rejoin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejoined {
    pub channel: u8,
    pub pan_id: PanId,
    pub update_id: u8,
    pub network_address: Nwk,
    pub parent: Nwk,
    /// From the source of the parent's rejoin response.
    pub parent_ieee: Eui64,
    /// The LQI of the parent's beacon.
    pub parent_lqi: u8,
    pub depth: u8,
    /// The network key and its sequence number, sent by the trust center after a trust
    /// center rejoin.
    pub network_key: Option<(Key, u8)>,
}

/// The steps of BDB 10.1, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    /// Step 1: a secure rejoin on the current channel.
    CurrentChannelSecured,
    /// Step 2: a trust center rejoin on the current channel.
    CurrentChannelTrustCenter,
    /// Step 3: a rejoin on the primary channels.
    PrimaryChannels,
    /// Step 4: a rejoin on the secondary channels.
    SecondaryChannels,
}

const STEPS: [Step; 4] = [
    Step::CurrentChannelSecured,
    Step::CurrentChannelTrustCenter,
    Step::PrimaryChannels,
    Step::SecondaryChannels,
];

/// One rejoin request to one parent. A trust center rejoin is not secured.
#[derive(Debug, Clone)]
struct Attempt {
    parent: PotentialParent,
    secured: bool,
}

/// What an attempt waits for.
#[derive(Debug)]
enum Awaiting {
    /// The transmit result of the rejoin request. A response can come before it:
    /// `refused` holds a refusal until then, so the next attempt never takes this
    /// attempt's transmit result.
    Ack {
        refused: bool,
    },
    Response {
        deadline: Instant,
    },
    /// The network key from the trust center, after a trust center rejoin.
    NetworkKey {
        network_address: Nwk,
        parent_ieee: Eui64,
        /// When we go back to our network and wait there. `None` once we are back, or
        /// when the key could not reach us there: the parent is on another channel or
        /// PAN, or gave us another address.
        return_at: Option<Instant>,
        deadline: Instant,
    },
}

#[derive(Debug)]
enum Phase {
    /// A trip: one channel of the step
    Scanning(Scan),
    Requesting {
        attempt: Attempt,
        awaiting: Awaiting,
        /// The attempts still to make after this one
        next_attempts: VecDeque<Attempt>,
    },
    /// On our network until `until`, then the next attempt, or the next channel once
    /// `attempts` is empty
    Resting {
        until: Instant,
        attempts: VecDeque<Attempt>,
    },
    Done,
}

/// The rejoin procedure of BDB 10.1, steps 1 to 4.
// Each step scans its channels one at a time, and tries the best parents found on each
// channel before it scans the next. A network is on one channel only, so this finds the
// parents a scan of all the step's channels would. NWK security is the driver's: it
// secures the requests, and passes in rejoin responses and the network key decrypted.
#[derive(Debug)]
pub struct Rejoin {
    config: RejoinConfig,
    step: Step,
    /// The channels of the step still to scan
    channels: VecDeque<u8>,
    phase: Phase,
    actions: VecDeque<Action>,
}

impl Rejoin {
    pub fn new(config: RejoinConfig, now: Instant) -> Self {
        let step = STEPS
            .into_iter()
            .find(|step| config.includes(*step))
            .expect("every rejoin includes the primary channels");
        let mut rejoin = Self {
            config,
            step,
            channels: VecDeque::new(),
            phase: Phase::Done,
            actions: VecDeque::new(),
        };

        rejoin.start_step(now, step);
        rejoin
    }

    pub fn poll_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }

    pub const fn next_timeout(&self) -> Option<Instant> {
        match &self.phase {
            Phase::Scanning(scan) => Some(scan.next_timeout()),
            Phase::Requesting {
                awaiting:
                    Awaiting::NetworkKey {
                        return_at: Some(deadline),
                        ..
                    }
                    | Awaiting::Response { deadline }
                    | Awaiting::NetworkKey { deadline, .. },
                ..
            }
            | Phase::Resting {
                until: deadline, ..
            } => Some(*deadline),
            Phase::Requesting {
                awaiting: Awaiting::Ack { .. },
                ..
            }
            | Phase::Done => None,
        }
    }

    pub fn handle_timeout(&mut self, now: Instant) {
        match &mut self.phase {
            Phase::Scanning(scan) => {
                if let Some(mut table) = scan.handle_timeout(now, &mut self.actions) {
                    let parents = table.parents(self.config.extended_pan_id);
                    let attempts = self.attempts(&parents);
                    self.rest(now, attempts);
                }
            }
            Phase::Requesting {
                awaiting: Awaiting::Response { deadline } | Awaiting::NetworkKey { deadline, .. },
                ..
            } if now >= *deadline => {
                tracing::debug!("Rejoin attempt timed out");
                self.fail_attempt(now);
            }
            Phase::Requesting {
                awaiting: Awaiting::NetworkKey { return_at, .. },
                ..
            } if return_at.is_some_and(|return_at| now >= return_at) => {
                tracing::debug!("Waiting for the network key on our network");
                *return_at = None;
                self.actions.push_back(Action::ReturnToNetwork);
            }
            Phase::Resting { until, attempts } if now >= *until => {
                let attempts = core::mem::take(attempts);
                self.start_next_attempt(now, attempts);
            }
            Phase::Requesting { .. } | Phase::Resting { .. } | Phase::Done => {}
        }
    }

    pub fn handle_transmitted(&mut self, now: Instant, acked: bool) {
        let Phase::Requesting {
            awaiting: awaiting @ Awaiting::Ack { .. },
            ..
        } = &mut self.phase
        else {
            return;
        };

        if matches!(awaiting, Awaiting::Ack { refused: true }) {
            self.fail_attempt(now);
            return;
        }
        if !acked {
            tracing::debug!("Rejoin request was not acked");
            self.fail_attempt(now);
            return;
        }

        // Spec 3.6.1.6.1.2. We keep the receiver on, so no poll is needed.
        *awaiting = Awaiting::Response {
            deadline: now + self.config.mac_response_wait_time,
        };
    }

    /// A received frame, with the channel and LQI it was received with. Only beacons
    /// matter, while scanning.
    pub fn handle_frame(&mut self, frame: &Ieee802154Frame<&[u8]>, channel: u8, lqi: u8) {
        if let Phase::Scanning(scan) = &mut self.phase {
            scan.handle_frame(frame, channel, lqi);
        }
    }

    /// A rejoin response addressed to our extended address, from `source`. `secured`
    /// says whether it was NWK-secured.
    pub fn handle_rejoin_response(
        &mut self,
        now: Instant,
        source: Nwk,
        source_ieee: Eui64,
        network_address: Nwk,
        status: Nwk802154AssociationStatus,
        secured: bool,
    ) {
        let Phase::Requesting {
            attempt,
            awaiting: awaiting @ (Awaiting::Ack { .. } | Awaiting::Response { .. }),
            ..
        } = &mut self.phase
        else {
            return;
        };
        // Spec 3.4.7.2: the response is secured like the request. An unsecured response
        // to a secured request could come from anyone.
        if source != attempt.parent.address || secured != attempt.secured {
            return;
        }

        let refused = if status != Nwk802154AssociationStatus::AssociationSuccessful {
            tracing::debug!("Rejoin denied by {source:?}: {status:?}");
            true
        } else if !is_assignable(network_address) {
            tracing::warn!("Rejoin by {source:?} gave us an invalid address {network_address:?}");
            true
        } else {
            false
        };
        if refused {
            match awaiting {
                Awaiting::Ack { refused } => *refused = true,
                _ => self.fail_attempt(now),
            }
            return;
        }

        if attempt.secured {
            let rejoined = rejoined(&attempt.parent, network_address, source_ieee, None);
            self.finish(Ok(rejoined));
            return;
        }

        // Spec 3.6.1.6.1.1: after an unsecured rejoin, wait for the network key
        tracing::debug!("Rejoined {source:?} as {network_address:?}, waiting for the key");
        self.actions.push_back(Action::Radio(RadioSetup {
            channel: attempt.parent.channel,
            pan_id: attempt.parent.pan_id,
            short_address: network_address,
            promiscuous: false,
        }));
        let unchanged = attempt.parent.channel == self.config.channel
            && attempt.parent.pan_id == self.config.pan_id
            && network_address == self.config.network_address;
        *awaiting = Awaiting::NetworkKey {
            network_address,
            parent_ieee: source_ieee,
            return_at: unchanged.then(|| now + self.config.network_key_trip),
            deadline: now + APS_SECURITY_TIMEOUT,
        };
    }

    /// The network key, sent to us by our trust center.
    pub fn handle_network_key(&mut self, key: Key, sequence_number: u8) {
        let Phase::Requesting {
            attempt,
            awaiting:
                Awaiting::NetworkKey {
                    network_address,
                    parent_ieee,
                    ..
                },
            ..
        } = &self.phase
        else {
            return;
        };

        let rejoined = rejoined(
            &attempt.parent,
            *network_address,
            *parent_ieee,
            Some((key, sequence_number)),
        );
        self.finish(Ok(rejoined));
    }

    fn start_step(&mut self, now: Instant, step: Step) {
        tracing::debug!("Rejoin step {step:?}");

        let channels = match step {
            Step::CurrentChannelSecured | Step::CurrentChannelTrustCenter => {
                ChannelMask(1 << self.config.channel)
            }
            Step::PrimaryChannels => self.config.primary_channels,
            Step::SecondaryChannels => self.config.secondary_channels,
        };

        self.step = step;
        self.channels = channels.channels().collect();
        self.scan_next_channel(now);
    }

    /// A trip to scan the step's next channel, or the next step once every channel was
    /// scanned.
    fn scan_next_channel(&mut self, now: Instant) {
        let Some(channel) = self.channels.pop_front() else {
            self.start_next_step(now);
            return;
        };

        self.phase = Phase::Scanning(Scan::new(
            now,
            ChannelMask(1 << channel),
            self.config.scan_duration,
            ScanPurpose::Rejoin {
                extended_pan_id: self.config.extended_pan_id,
                pan_id: self.config.pan_id,
                network_address: self.config.network_address,
            },
        ));
        self.handle_timeout(now);
    }

    /// The attempts of this step, with the parents its scan found, best first. Steps 3
    /// and 4 may combine both kinds of rejoin: secure rejoins first, then trust center
    /// rejoins.
    fn attempts(&self, parents: &[PotentialParent]) -> VecDeque<Attempt> {
        let (secure, trust_center) = match self.step {
            Step::CurrentChannelSecured => (true, false),
            Step::CurrentChannelTrustCenter => (false, true),
            Step::PrimaryChannels | Step::SecondaryChannels => {
                (self.config.secure_rejoins(), self.config.centralized)
            }
        };

        let mut attempts = VecDeque::new();
        for (wanted, secured) in [(secure, true), (trust_center, false)] {
            if wanted {
                attempts.extend(
                    parents
                        .iter()
                        .take(MAX_REJOIN_PARENT_ATTEMPTS)
                        .map(|parent| Attempt {
                            parent: parent.clone(),
                            secured,
                        }),
                );
            }
        }
        attempts
    }

    /// Spec 3.4.6.1: the request goes from our network address, on the parent's PAN.
    fn start_next_attempt(&mut self, now: Instant, mut attempts: VecDeque<Attempt>) {
        let Some(attempt) = attempts.pop_front() else {
            self.scan_next_channel(now);
            return;
        };

        tracing::debug!(
            "Rejoining through {:?} (secured: {})",
            attempt.parent,
            attempt.secured
        );
        self.actions.push_back(Action::Radio(RadioSetup {
            channel: attempt.parent.channel,
            pan_id: attempt.parent.pan_id,
            short_address: self.config.network_address,
            promiscuous: false,
        }));
        self.actions.push_back(Action::SendRejoinRequest {
            pan_id: attempt.parent.pan_id,
            parent: attempt.parent.address,
            secured: attempt.secured,
        });
        self.phase = Phase::Requesting {
            attempt,
            awaiting: Awaiting::Ack { refused: false },
            next_attempts: attempts,
        };
    }

    fn fail_attempt(&mut self, now: Instant) {
        let Phase::Requesting { next_attempts, .. } =
            core::mem::replace(&mut self.phase, Phase::Done)
        else {
            unreachable!("only an attempt fails");
        };
        self.rest(now, next_attempts);
    }

    /// End a trip: back on our network, then `attempts` after the rest.
    fn rest(&mut self, now: Instant, attempts: VecDeque<Attempt>) {
        self.actions.push_back(Action::ReturnToNetwork);
        self.phase = Phase::Resting {
            until: now + self.config.rest,
            attempts,
        };
    }

    fn start_next_step(&mut self, now: Instant) {
        let next_step = STEPS
            .into_iter()
            .find(|step| *step > self.step && self.config.includes(*step));

        match next_step {
            Some(step) => self.start_step(now, step),
            None => self.finish(Err(RejoinError::NoParent)),
        }
    }

    fn finish(&mut self, result: Result<Rejoined, RejoinError>) {
        tracing::info!("Rejoin finished: {result:?}");
        self.phase = Phase::Done;
        self.actions.push_back(Action::RejoinDone(result));
    }
}

fn rejoined(
    parent: &PotentialParent,
    network_address: Nwk,
    parent_ieee: Eui64,
    network_key: Option<(Key, u8)>,
) -> Rejoined {
    Rejoined {
        channel: parent.channel,
        pan_id: parent.pan_id,
        update_id: parent.update_id,
        network_address,
        parent: parent.address,
        parent_ieee,
        parent_lqi: parent.lqi,
        depth: (parent.depth + 1).min(MAX_DEPTH),
        network_key,
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    const EXTENDED_PAN_ID: Eui64 = Eui64([0x93, 0xcb, 0x3c, 0x0b, 0x01, 0x44, 0x9f, 0x3a]);
    const OUR_PAN_ID: PanId = PanId(0x1111);
    const OUR_ADDRESS: Nwk = Nwk(0x2222);

    /// A beacon of our network from router 0xABCD on PAN 0x1234, which does not permit
    /// joining.
    const BEACON: [u8; 26] = [
        0x00, 0x80, 0x01, 0x34, 0x12, 0xcd, 0xab, 0xff, 0x0f, 0x00, 0x00, 0x00, 0x22, 0x84, 0x93,
        0xcb, 0x3c, 0x0b, 0x01, 0x44, 0x9f, 0x3a, 0xff, 0xff, 0xff, 0x00,
    ];

    fn config(trust_center_lost: bool) -> RejoinConfig {
        RejoinConfig {
            extended_pan_id: EXTENDED_PAN_ID,
            pan_id: OUR_PAN_ID,
            network_address: OUR_ADDRESS,
            channel: 15,
            centralized: true,
            trust_center_lost,
            primary_channels: ChannelMask(1 << 11),
            secondary_channels: ChannelMask(0),
            scan_duration: 3,
            mac_response_wait_time: crate::BASE_SUPERFRAME_DURATION * 32,
            rest: Duration::from_secs(1),
            network_key_trip: Duration::from_secs(1),
        }
    }

    fn drain(rejoin: &mut Rejoin) -> Vec<Action> {
        core::iter::from_fn(|| rejoin.poll_action()).collect()
    }

    const fn scan_radio(channel: u8) -> Action {
        Action::Radio(RadioSetup {
            channel,
            pan_id: OUR_PAN_ID,
            short_address: OUR_ADDRESS,
            promiscuous: true,
        })
    }

    const PARENT_RADIO: Action = Action::Radio(RadioSetup {
        channel: 11,
        pan_id: PanId(0x1234),
        short_address: OUR_ADDRESS,
        promiscuous: false,
    });

    const fn rejoin_request(secured: bool) -> Action {
        Action::SendRejoinRequest {
            pan_id: PanId(0x1234),
            parent: Nwk(0xABCD),
            secured,
        }
    }

    /// The end of a trip: back on our network until the rest is over.
    fn rest(rejoin: &mut Rejoin) {
        assert_eq!(drain(rejoin), [Action::ReturnToNetwork]);
        rejoin.handle_timeout(rejoin.next_timeout().unwrap());
    }

    /// Scan the current channel, then the primary channel, where the beacon is heard.
    fn scan_to_primary_channel(rejoin: &mut Rejoin, current_channel_scans: usize) {
        for _ in 0..current_channel_scans {
            assert_eq!(drain(rejoin), [scan_radio(15), Action::SendBeaconRequest]);
            rejoin.handle_timeout(rejoin.next_timeout().unwrap());
            rest(rejoin);
        }
        assert_eq!(drain(rejoin), [scan_radio(11), Action::SendBeaconRequest]);

        let beacon = Ieee802154Frame::from_bytes_without_fcs(&BEACON).unwrap();
        rejoin.handle_frame(&beacon, 11, 200);
        rejoin.handle_timeout(rejoin.next_timeout().unwrap());
        rest(rejoin);
    }

    #[test]
    fn lost_trust_center_skips_secure_rejoins() {
        let now = Instant::from_micros(0);
        let mut rejoin = Rejoin::new(config(true), now);

        // Step 1 is skipped: only step 2 scans the current channel
        scan_to_primary_channel(&mut rejoin, 1);
        assert_eq!(drain(&mut rejoin), [PARENT_RADIO, rejoin_request(false)]);

        rejoin.handle_transmitted(now, true);
        rejoin.handle_rejoin_response(
            now,
            Nwk(0xABCD),
            Eui64([1; 8]),
            Nwk(0x3333),
            Nwk802154AssociationStatus::AssociationSuccessful,
            false,
        );
        rejoin.handle_network_key(Key([7; 16]), 4);

        assert_eq!(
            drain(&mut rejoin),
            [
                Action::Radio(RadioSetup {
                    channel: 11,
                    pan_id: PanId(0x1234),
                    short_address: Nwk(0x3333),
                    promiscuous: false,
                }),
                Action::RejoinDone(Ok(Rejoined {
                    channel: 11,
                    pan_id: PanId(0x1234),
                    update_id: 0,
                    network_address: Nwk(0x3333),
                    parent: Nwk(0xABCD),
                    parent_ieee: Eui64([1; 8]),
                    parent_lqi: 200,
                    depth: 1,
                    network_key: Some((Key([7; 16]), 4)),
                })),
            ]
        );
    }

    #[test]
    fn other_channels_try_secure_then_trust_center_rejoins() {
        let now = Instant::from_micros(0);
        let mut rejoin = Rejoin::new(config(false), now);

        // Steps 1 and 2 both scan the current channel
        scan_to_primary_channel(&mut rejoin, 2);
        assert_eq!(drain(&mut rejoin), [PARENT_RADIO, rejoin_request(true)]);

        rejoin.handle_transmitted(now, false);
        rest(&mut rejoin);
        assert_eq!(drain(&mut rejoin), [PARENT_RADIO, rejoin_request(false)]);

        rejoin.handle_transmitted(now, false);
        rest(&mut rejoin);
        assert_eq!(
            drain(&mut rejoin),
            [Action::RejoinDone(Err(RejoinError::NoParent))]
        );
    }

    #[test]
    fn each_channel_is_its_own_trip() {
        let now = Instant::from_micros(0);
        let mut rejoin = Rejoin::new(
            RejoinConfig {
                primary_channels: ChannelMask((1 << 11) | (1 << 20)),
                ..config(true)
            },
            now,
        );

        assert_eq!(
            drain(&mut rejoin),
            [scan_radio(15), Action::SendBeaconRequest]
        );
        rejoin.handle_timeout(rejoin.next_timeout().unwrap());
        rest(&mut rejoin);
        assert_eq!(
            drain(&mut rejoin),
            [scan_radio(11), Action::SendBeaconRequest]
        );

        // Nothing heard on channel 11: back on our network before channel 20
        let dwell_end = rejoin.next_timeout().unwrap();
        rejoin.handle_timeout(dwell_end);
        assert_eq!(drain(&mut rejoin), [Action::ReturnToNetwork]);
        assert_eq!(
            rejoin.next_timeout(),
            Some(dwell_end + Duration::from_secs(1))
        );
        rejoin.handle_timeout(dwell_end);
        assert_eq!(drain(&mut rejoin), []);

        rejoin.handle_timeout(dwell_end + Duration::from_secs(1));
        assert_eq!(
            drain(&mut rejoin),
            [scan_radio(20), Action::SendBeaconRequest]
        );
    }

    #[test]
    fn unassignable_address_fails_the_attempt() {
        let now = Instant::from_micros(0);
        let mut rejoin = Rejoin::new(config(true), now);

        scan_to_primary_channel(&mut rejoin, 1);
        assert_eq!(drain(&mut rejoin), [PARENT_RADIO, rejoin_request(false)]);

        rejoin.handle_transmitted(now, true);
        rejoin.handle_rejoin_response(
            now,
            Nwk(0xABCD),
            Eui64([1; 8]),
            Nwk(0xFFFF),
            Nwk802154AssociationStatus::AssociationSuccessful,
            false,
        );
        rest(&mut rejoin);
        assert_eq!(
            drain(&mut rejoin),
            [Action::RejoinDone(Err(RejoinError::NoParent))]
        );
    }

    #[test]
    fn refusal_before_transmit_result_waits_for_it() {
        let now = Instant::from_micros(0);
        let mut rejoin = Rejoin::new(config(false), now);

        scan_to_primary_channel(&mut rejoin, 2);
        assert_eq!(drain(&mut rejoin), [PARENT_RADIO, rejoin_request(true)]);

        // The refusal lands before the radio reports the request's transmit result
        rejoin.handle_rejoin_response(
            now,
            Nwk(0xABCD),
            Eui64([1; 8]),
            Nwk(0xFFFF),
            Nwk802154AssociationStatus::PanAtCapacity,
            true,
        );
        assert_eq!(drain(&mut rejoin), []);

        // That result ends the refused attempt, not the trust center rejoin after it
        rejoin.handle_transmitted(now, false);
        rest(&mut rejoin);
        assert_eq!(drain(&mut rejoin), [PARENT_RADIO, rejoin_request(false)]);
    }

    /// The wait for the network key moves to our network only when the key can reach us
    /// there, and not when the trip is as long as the wait.
    #[test]
    fn waits_for_the_network_key_on_our_unchanged_network() {
        let now = Instant::from_micros(0);
        // Our network as the beacon describes it
        let unchanged = RejoinConfig {
            pan_id: PanId(0x1234),
            channel: 11,
            ..config(true)
        };
        let trip = unchanged.network_key_trip;

        let cases = [
            (unchanged.clone(), OUR_ADDRESS, true),
            (unchanged.clone(), Nwk(0x3333), false),
            (
                RejoinConfig {
                    pan_id: OUR_PAN_ID,
                    ..unchanged.clone()
                },
                OUR_ADDRESS,
                false,
            ),
            (
                RejoinConfig {
                    channel: 15,
                    ..unchanged.clone()
                },
                OUR_ADDRESS,
                false,
            ),
            (
                RejoinConfig {
                    network_key_trip: APS_SECURITY_TIMEOUT,
                    ..unchanged
                },
                OUR_ADDRESS,
                false,
            ),
        ];

        for ((config, network_address, returns), key_comes) in cases
            .into_iter()
            .flat_map(|case| [(case.clone(), true), (case, false)])
        {
            let current_channel_scans = usize::from(config.channel != 11);
            let mut rejoin = Rejoin::new(config, now);
            for _ in 0..current_channel_scans {
                rejoin.handle_timeout(rejoin.next_timeout().unwrap());
                rejoin.handle_timeout(rejoin.next_timeout().unwrap());
            }

            let beacon = Ieee802154Frame::from_bytes_without_fcs(&BEACON).unwrap();
            rejoin.handle_frame(&beacon, 11, 200);
            rejoin.handle_timeout(rejoin.next_timeout().unwrap());
            rejoin.handle_timeout(rejoin.next_timeout().unwrap());
            rejoin.handle_transmitted(now, true);
            rejoin.handle_rejoin_response(
                now,
                Nwk(0xABCD),
                Eui64([1; 8]),
                network_address,
                Nwk802154AssociationStatus::AssociationSuccessful,
                false,
            );
            drain(&mut rejoin);

            if returns {
                assert_eq!(rejoin.next_timeout(), Some(now + trip));
                rejoin.handle_timeout(now + trip);
                assert_eq!(drain(&mut rejoin), [Action::ReturnToNetwork]);
            }
            assert_eq!(rejoin.next_timeout(), Some(now + APS_SECURITY_TIMEOUT));

            if key_comes {
                rejoin.handle_network_key(Key([7; 16]), 4);
                assert!(matches!(
                    drain(&mut rejoin)[..],
                    [Action::RejoinDone(Ok(_))]
                ));
            } else {
                // The attempt ends, whether we are back already or not
                rejoin.handle_timeout(now + APS_SECURITY_TIMEOUT);
                assert_eq!(drain(&mut rejoin), [Action::ReturnToNetwork]);
                assert!(matches!(rejoin.phase, Phase::Resting { .. }));
            }
        }
    }
}
