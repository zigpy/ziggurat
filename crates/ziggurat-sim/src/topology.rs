//! The radio links between nodes, set by hand or from where nodes stand.

// The formulas read as the models write them
#![allow(clippy::suboptimal_flops)]

use std::collections::VecDeque;
use std::f64::consts::TAU;

use rand::rngs::Xoshiro256PlusPlus;
use rand::{RngExt, SeedableRng};

/// A node, by the order it was added in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub usize);

/// The propagation and receiver model.
#[derive(Debug, Clone)]
pub struct Params {
    /// Path loss at 1 m, in dB
    pub reference_loss_db: f64,
    /// 2 in free space, about 3 indoors
    pub path_loss_exponent: f64,
    /// Standard deviation of the shadowing of each link direction, in dB
    pub shadowing_db: f64,
    pub noise_floor_dbm: f64,
    /// Weaker frames are not detected at all
    pub sensitivity_dbm: f64,
    /// Seeds placement and shadowing
    pub seed: u64,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            reference_loss_db: 40.2,
            path_loss_exponent: 3.0,
            shadowing_db: 4.0,
            noise_floor_dbm: -100.0,
            sensitivity_dbm: -103.0,
            seed: 1,
        }
    }
}

/// One direction between two nodes.
#[derive(Debug, Clone, Copy)]
enum Direction {
    /// Follows from positions, if both nodes have one
    FromPositions,
    Cut,
    /// Heard at this RSSI
    Set(f64),
}

/// A link is usable when both directions clear the sensitivity by this much.
const USABLE_MARGIN_DB: f64 = 6.0;

#[derive(Debug, Clone)]
pub struct Topology {
    pub params: Params,
    rng: Xoshiro256PlusPlus,
    positions: Vec<Option<(f64, f64)>>,
    /// A standard normal value per direction, indexed by sender then receiver
    shadowing: Vec<Vec<f64>>,
    /// Indexed by sender then receiver
    directions: Vec<Vec<Direction>>,
}

impl Topology {
    pub fn new(params: Params) -> Self {
        Self {
            rng: Xoshiro256PlusPlus::seed_from_u64(params.seed),
            params,
            positions: Vec::new(),
            shadowing: Vec::new(),
            directions: Vec::new(),
        }
    }

    pub(crate) fn add_node(&mut self) -> NodeId {
        let id = self.positions.len();

        let mut row = Vec::with_capacity(id + 1);
        for from in 0..id {
            let to_new = self.standard_normal();
            let from_new = self.standard_normal();
            self.shadowing[from].push(to_new);
            row.push(from_new);
        }
        row.push(0.0);
        self.shadowing.push(row);

        for row in &mut self.directions {
            row.push(Direction::FromPositions);
        }
        self.directions.push(vec![Direction::FromPositions; id + 1]);
        self.positions.push(None);

        NodeId(id)
    }

    /// Place every node at random over `width` by `height` metres, all reaching node 0.
    pub fn scatter(&mut self, width: f64, height: f64) {
        loop {
            for node in 0..self.positions.len() {
                let x = self.rng.random::<f64>() * width;
                let y = self.rng.random::<f64>() * height;
                self.positions[node] = Some((x, y));
            }

            if self.connected() {
                return;
            }
        }
    }

    /// Place a node at `x` and `y` metres.
    pub fn place(&mut self, node: NodeId, x: f64, y: f64) -> &mut Self {
        self.positions[node.0] = Some((x, y));
        self
    }

    pub fn position(&self, node: NodeId) -> (f64, f64) {
        self.positions[node.0].expect("the node is placed")
    }

    /// Set both directions of a link.
    pub fn link(&mut self, a: NodeId, b: NodeId, rssi: f64) -> &mut Self {
        self.directions[a.0][b.0] = Direction::Set(rssi);
        self.directions[b.0][a.0] = Direction::Set(rssi);
        self
    }

    /// Link every pair of `nodes` both ways.
    pub fn link_all(&mut self, nodes: &[NodeId], rssi: f64) -> &mut Self {
        for (i, &a) in nodes.iter().enumerate() {
            for &b in &nodes[i + 1..] {
                self.link(a, b, rssi);
            }
        }
        self
    }

    /// Cut both directions of a link.
    pub fn cut(&mut self, a: NodeId, b: NodeId) -> &mut Self {
        self.directions[a.0][b.0] = Direction::Cut;
        self.directions[b.0][a.0] = Direction::Cut;
        self
    }

    /// Undo `cut` and `link` on both directions of a link.
    pub fn restore(&mut self, a: NodeId, b: NodeId) -> &mut Self {
        self.directions[a.0][b.0] = Direction::FromPositions;
        self.directions[b.0][a.0] = Direction::FromPositions;
        self
    }

    /// The power at `to` of a frame `from` sends at `tx_power`, if `to` hears it.
    pub fn rssi(&self, from: NodeId, to: NodeId, tx_power: i8) -> Option<f64> {
        match self.directions[from.0][to.0] {
            Direction::Cut => None,
            Direction::Set(rssi) => Some(rssi),
            Direction::FromPositions => {
                let (x1, y1) = self.positions[from.0]?;
                let (x2, y2) = self.positions[to.0]?;
                // Closer than the 1 m reference distance is as strong as 1 m
                let distance = (x1 - x2).hypot(y1 - y2).max(1.0);
                let params = &self.params;

                let path_loss = params.reference_loss_db
                    + 10.0 * params.path_loss_exponent * distance.log10()
                    + params.shadowing_db * self.shadowing[from.0][to.0];

                Some(f64::from(tx_power) - path_loss)
            }
        }
    }

    /// Whether `a` and `b` hear each other at 0 dBm with a margin to spare.
    pub fn usable(&self, a: NodeId, b: NodeId) -> bool {
        let floor = self.params.sensitivity_dbm + USABLE_MARGIN_DB;
        let hears = |from, to| self.rssi(from, to, 0).is_some_and(|rssi| rssi >= floor);
        hears(a, b) && hears(b, a)
    }

    /// Whether every node has a path of usable links to node 0.
    fn connected(&self) -> bool {
        let count = self.positions.len();
        let mut reached = vec![false; count];
        reached[0] = true;
        let mut queue = VecDeque::from([0]);

        while let Some(node) = queue.pop_front() {
            for (other, seen) in reached.iter_mut().enumerate() {
                if !*seen && self.usable(NodeId(node), NodeId(other)) {
                    *seen = true;
                    queue.push_back(other);
                }
            }
        }

        reached.iter().all(|&reached| reached)
    }

    fn standard_normal(&mut self) -> f64 {
        // Box-Muller
        let u1: f64 = self.rng.random();
        let u2: f64 = self.rng.random();
        (-2.0 * u1.max(f64::MIN_POSITIVE).ln()).sqrt() * (TAU * u2).cos()
    }
}

/// The probability that a PSDU of `length` bytes arrives intact at `sinr_db`.
pub fn success_probability(sinr_db: f64, length: usize) -> f64 {
    // The O-QPSK bit error rate of IEEE 802.15.4 Annex E
    let sinr = 10f64.powf(sinr_db / 10.0);

    let sum: f64 = (2..=16)
        .map(|k| {
            let sign = if k % 2 == 0 { 1.0 } else { -1.0 };
            sign * binomial(16, k) * (20.0 * sinr * (1.0 / f64::from(k) - 1.0)).exp()
        })
        .sum();
    let bit_error_rate = ((8.0 / 15.0) * (1.0 / 16.0) * sum).clamp(0.0, 1.0);

    (1.0 - bit_error_rate).powf(8.0 * length as f64)
}

/// The LQI of a frame received at `sinr_db`: 0 at 0 dB, 255 from 12 dB, in steps of 32.
pub fn lqi(sinr_db: f64) -> u8 {
    const FULL_LQI_SINR_DB: f64 = 12.0;

    let steps = ((FULL_LQI_SINR_DB - sinr_db) * 8.0 / FULL_LQI_SINR_DB)
        .ceil()
        .clamp(0.0, 8.0);

    (255.0 - 32.0 * steps).max(0.0) as u8
}

fn binomial(n: u32, k: u32) -> f64 {
    (0..k).fold(1.0, |product, i| {
        product * f64::from(n - i) / f64::from(i + 1)
    })
}
