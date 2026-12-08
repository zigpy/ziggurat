//! The simulated air, shared by every radio.

// A frame occupies its channel for its airtime and reaches each radio at the end of it,
// unless it was lost to noise or to the other frames on air at the same time. Radios
// filter by their own channel and receive state.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use rand::RngExt;
use ziggurat_ieee_802154::Psdu;
use ziggurat_runtime::sync::Mutex;

use crate::executor::{self, SimInstant};
use crate::radio::Node;
use crate::topology::{NodeId, Params, Topology, lqi, success_probability};

/// The preamble, SFD and PHY header before the PSDU
const PHY_HEADER_LENGTH: usize = 6;

/// Received frames are stamped at the end of the SFD.
pub const SFD_END: Duration = Duration::from_micros(5 * 32);

/// The FCS is on air, though left out of the PSDUs the medium carries
const FCS_LENGTH: usize = 2;

/// Two 16 µs symbols
const BYTE_DURATION: Duration = Duration::from_micros(32);

/// How long a transmission is remembered, for collisions and energy detection
const AIR_HISTORY: Duration = Duration::from_secs(1);

/// One frame on air.
struct Transmission {
    id: u64,
    sender: NodeId,
    channel: u8,
    tx_power: i8,
    start: SimInstant,
    end: SimInstant,
    psdu: Psdu,
}

impl Transmission {
    fn overlaps(&self, start: SimInstant, end: SimInstant) -> bool {
        self.start < end && start < self.end
    }
}

/// A frame put on air, for tests that look at the traffic itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AirFrame {
    pub start: SimInstant,
    pub sender: NodeId,
    pub channel: u8,
    pub psdu: Psdu,
}

struct Air {
    topology: Topology,
    /// Indexed by node
    nodes: Vec<Arc<Node>>,
    /// Oldest first
    transmissions: VecDeque<Transmission>,
    next_transmission: u64,
    log: Option<Vec<AirFrame>>,
}

impl Air {
    fn forget_old_transmissions(&mut self, now: SimInstant) {
        while self
            .transmissions
            .front()
            .is_some_and(|transmission| transmission.end + AIR_HISTORY < now)
        {
            self.transmissions.pop_front();
        }
    }

    /// The strongest power `listener` hears from others on `channel` in the interval.
    fn heard_energy(
        &self,
        listener: NodeId,
        channel: u8,
        start: SimInstant,
        end: SimInstant,
    ) -> Option<f64> {
        self.transmissions
            .iter()
            .filter(|transmission| {
                transmission.channel == channel
                    && transmission.sender != listener
                    && transmission.overlaps(start, end)
            })
            .filter_map(|transmission| {
                self.topology
                    .rssi(transmission.sender, listener, transmission.tx_power)
            })
            .reduce(f64::max)
    }
}

pub struct Medium {
    air: Mutex<Air>,
}

impl Medium {
    pub fn new(params: Params) -> Arc<Self> {
        Arc::new(Self {
            air: Mutex::new(Air {
                topology: Topology::new(params),
                nodes: Vec::new(),
                transmissions: VecDeque::new(),
                next_transmission: 0,
                log: None,
            }),
        })
    }

    /// Add a radio to the air and the topology.
    pub(crate) fn attach(&self, node: impl FnOnce(NodeId) -> Arc<Node>) -> Arc<Node> {
        let mut air = self.air.lock();
        let id = air.topology.add_node();
        let node = node(id);
        air.nodes.push(node.clone());
        node
    }

    /// Read the topology.
    pub fn topology<T>(&self, read: impl FnOnce(&Topology) -> T) -> T {
        read(&self.air.lock().topology)
    }

    /// Change the topology: frames put on air from now on follow the change.
    pub fn change_topology(&self, change: impl FnOnce(&mut Topology)) {
        change(&mut self.air.lock().topology);
    }

    /// Start keeping every frame put on air.
    pub fn record(&self) {
        self.air.lock().log.get_or_insert_with(Vec::new);
    }

    /// The frames put on air since the last call, if recording.
    pub fn take_log(&self) -> Vec<AirFrame> {
        self.air
            .lock()
            .log
            .as_mut()
            .map(std::mem::take)
            .expect("the medium is not recording")
    }

    /// Whether `sender` hears less than `threshold` dBm on `channel` right now.
    // TODO: a real CCA listens for 8 symbols (128 µs), and the frame starts a 192 µs
    // turnaround after it. Here both take no time, so a frame that starts in that gap
    // is never heard and cannot collide.
    pub(crate) fn clear_channel(&self, sender: NodeId, channel: u8, threshold: f64) -> bool {
        let now = executor::now();

        !self
            .air
            .lock()
            .heard_energy(sender, channel, now, now)
            .is_some_and(|energy| energy >= threshold)
    }

    /// Put a frame on air now and return when its airtime ends.
    pub(crate) fn transmit(
        self: &Arc<Self>,
        sender: NodeId,
        channel: u8,
        psdu: Psdu,
        tx_power: i8,
    ) -> SimInstant {
        let mut air = self.air.lock();
        let now = executor::now();
        air.forget_old_transmissions(now);

        let airtime = BYTE_DURATION * (PHY_HEADER_LENGTH + psdu.len() + FCS_LENGTH) as u32;
        let end = now + airtime;
        let id = air.next_transmission;
        air.next_transmission += 1;

        if let Some(log) = air.log.as_mut() {
            log.push(AirFrame {
                start: now,
                sender,
                channel,
                psdu: psdu.clone(),
            });
        }

        air.transmissions.push_back(Transmission {
            id,
            sender,
            channel,
            tx_power,
            start: now,
            end,
            psdu,
        });
        drop(air);

        let medium = self.clone();
        executor::spawn(async move {
            executor::sleep_until(end).await;
            medium.deliver(id);
        });

        end
    }

    /// Hand a frame to every radio that received it intact.
    fn deliver(self: &Arc<Self>, id: u64) {
        let air = self.air.lock();
        let params = &air.topology.params;

        let transmission = air
            .transmissions
            .iter()
            .find(|t| t.id == id)
            .expect("a frame is remembered until it is delivered");
        let (sender, channel, tx_power, start, end) = (
            transmission.sender,
            transmission.channel,
            transmission.tx_power,
            transmission.start,
            transmission.end,
        );
        let psdu = transmission.psdu.clone();
        let length = psdu.len() + FCS_LENGTH;

        let overlapping: Vec<&Transmission> = air
            .transmissions
            .iter()
            .filter(|other| other.id != id && other.overlaps(start, end))
            .collect();

        let mut received = Vec::new();

        for receiver in (0..air.nodes.len()).map(NodeId) {
            if receiver == sender {
                continue;
            }

            let Some(rssi) = air.topology.rssi(sender, receiver, tx_power) else {
                continue;
            };

            if rssi < params.sensitivity_dbm {
                continue;
            }

            // A radio cannot receive while it transmits itself
            if overlapping.iter().any(|other| other.sender == receiver) {
                continue;
            }

            // Every other frame on the channel adds to the noise
            let interference_mw: f64 = overlapping
                .iter()
                .filter(|other| other.channel == channel)
                .filter_map(|other| air.topology.rssi(other.sender, receiver, other.tx_power))
                .map(dbm_to_mw)
                .sum();

            let sinr_db = rssi - mw_to_dbm(dbm_to_mw(params.noise_floor_dbm) + interference_mw);

            if executor::rng(|rng| rng.random::<f64>()) >= success_probability(sinr_db, length) {
                tracing::trace!(
                    "{} -> {}: lost at {sinr_db:.1} dB SINR",
                    air.nodes[sender.0].name,
                    air.nodes[receiver.0].name
                );
                continue;
            }

            received.push((
                air.nodes[receiver.0].clone(),
                rssi.round().clamp(-128.0, 127.0) as i8,
                lqi(sinr_db),
            ));
        }

        drop(air);

        for (node, rssi, lqi) in received {
            node.receive(self, &psdu, channel, rssi, lqi, start + SFD_END);
        }
    }

    /// The strongest energy a radio heard on a channel over the last `window`.
    pub(crate) fn energy(&self, node: NodeId, channel: u8, window: Duration) -> i8 {
        let air = self.air.lock();
        let now = executor::now();
        let start = SimInstant(now.as_micros().saturating_sub(window.as_micros() as u64));

        air.heard_energy(node, channel, start, now)
            .unwrap_or(air.topology.params.noise_floor_dbm)
            .round()
            .clamp(-128.0, 127.0) as i8
    }
}

fn dbm_to_mw(dbm: f64) -> f64 {
    10f64.powf(dbm / 10.0)
}

fn mw_to_dbm(mw: f64) -> f64 {
    10.0 * mw.log10()
}
