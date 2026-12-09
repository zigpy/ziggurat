//! The simulated medium and the PHY of every radio on it, as a state machine.

// A frame occupies its channel for its airtime and reaches each radio at the end of it,
// unless it was lost to noise or to the other frames on air at the same time. A radio
// receives a frame only if it listened on the frame's channel for all of its airtime.
// The caller passes in the time and the random source, and runs the queued events when
// they fall due.

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use rand::{Rng, RngExt};
use ziggurat_ieee_802154::types::{Eui64, Nwk, PanId};
use ziggurat_ieee_802154::{
    Ieee802154AckFrame, Ieee802154Address, Ieee802154AddressingMode, Ieee802154CommandId,
    Ieee802154Frame, Ieee802154FrameControl, Ieee802154FrameHeader, Ieee802154FrameType,
    Ieee802154FrameVersion, Psdu,
};
use ziggurat_phy::{RadioConfig, RxFrame};

use crate::executor::SimInstant;
use crate::topology::{NodeId, Params, Topology, lqi, success_probability};

/// The preamble, SFD and PHY header before the PSDU
const PHY_HEADER_LENGTH: usize = 6;

/// Received frames are stamped at the end of the SFD.
pub const SFD_END: Duration = Duration::from_micros(5 * 32);

/// The FCS is on air, though left out of the PSDUs the air carries
const FCS_LENGTH: usize = 2;

/// Two 16 µs symbols
const BYTE_DURATION: Duration = Duration::from_micros(32);

/// How long a transmission is remembered, for collisions and energy detection
const AIR_HISTORY: Duration = Duration::from_secs(1);

/// `aTurnaroundTime`: 12 symbols from the end of a frame to its ACK
const TURNAROUND: Duration = Duration::from_micros(192);

/// CCA energy detect threshold
const CCA_THRESHOLD_DBM: f64 = -75.0;

const BROADCAST_PAN_ID: u16 = 0xFFFF;
const BROADCAST_ADDRESS: u16 = 0xFFFF;

/// How long `psdu` occupies the air, with its PHY header and FCS.
fn airtime(psdu: &Psdu) -> Duration {
    BYTE_DURATION * (PHY_HEADER_LENGTH + psdu.len() + FCS_LENGTH) as u32
}

/// An ACK to put on air at `start`.
#[derive(Debug)]
struct PendingAck {
    start: SimInstant,
    channel: u8,
    psdu: Psdu,
}

/// One radio: what the driver programs, and what a transmit under way left. A reset or
/// power-off returns it to the defaults.
#[derive(Debug)]
struct RadioState {
    configured: bool,
    channel: u8,
    tx_power: i8,
    pan_id: PanId,
    short_address: Nwk,
    extended_address: Eui64,
    promiscuous: bool,
    rx_on_when_idle: bool,
    frame_pending_short: Vec<Nwk>,
    frame_pending_extended: Vec<Eui64>,
    /// The channel of a transmit or energy scan under way. The radio listens there
    /// meanwhile.
    operation_channel: Option<u8>,
    /// The sequence number the ACK must carry
    awaiting_ack: Option<u8>,
    acked: bool,
    /// An ACK of ours waiting out its turnaround
    pending_ack: Option<PendingAck>,
    /// When our last ACK leaves the air
    ack_end: SimInstant,
    /// When the radio last started or stopped listening on a channel
    retuned_at: SimInstant,
}

impl Default for RadioState {
    fn default() -> Self {
        Self {
            configured: false,
            channel: 11,
            tx_power: 0,
            pan_id: PanId(BROADCAST_PAN_ID),
            short_address: Nwk(0xFFFE),
            extended_address: Eui64([0; 8]),
            promiscuous: false,
            rx_on_when_idle: true,
            frame_pending_short: Vec::new(),
            frame_pending_extended: Vec::new(),
            operation_channel: None,
            awaiting_ack: None,
            acked: false,
            pending_ack: None,
            ack_end: SimInstant(0),
            retuned_at: SimInstant(0),
        }
    }
}

impl RadioState {
    /// The channel the radio receives on, if it receives at all.
    fn listening(&self) -> Option<u8> {
        if !self.configured || (!self.rx_on_when_idle && self.operation_channel.is_none()) {
            return None;
        }

        Some(self.operation_channel.unwrap_or(self.channel))
    }

    /// The 802.15.4 receive filter.
    fn accepts(&self, header: &Ieee802154FrameHeader) -> bool {
        match (header.dest_pan_id, header.dest_address) {
            (Some(dest_pan_id), Some(dest_address)) => {
                let pan_matches = dest_pan_id.0 == BROADCAST_PAN_ID || dest_pan_id == self.pan_id;
                let address_matches = match dest_address {
                    Ieee802154Address::Nwk(nwk) => {
                        nwk.0 == BROADCAST_ADDRESS || nwk == self.short_address
                    }
                    Ieee802154Address::Eui64(eui64) => eui64 == self.extended_address,
                };

                pan_matches && address_matches
            }
            // Without a destination, a frame is for the coordinator of its source PAN.
            // A beacon also reaches a radio on no PAN, which is how scans hear networks.
            _ => {
                header.src_pan_id == Some(self.pan_id)
                    || (header.frame_control.frame_type == Ieee802154FrameType::Beacon
                        && self.pan_id.0 == BROADCAST_PAN_ID)
            }
        }
    }

    fn is_addressed_to_us(&self, header: &Ieee802154FrameHeader) -> bool {
        match header.dest_address {
            Some(Ieee802154Address::Nwk(nwk)) => {
                nwk.0 != BROADCAST_ADDRESS && nwk == self.short_address
            }
            Some(Ieee802154Address::Eui64(eui64)) => eui64 == self.extended_address,
            None => false,
        }
    }

    /// The frame pending bit of the ACK to a data request from a poller in the tables.
    fn frame_pending(&self, frame: &Ieee802154Frame<&[u8]>) -> bool {
        let Ieee802154Frame::Command(command) = frame else {
            return false;
        };

        if command.command_payload.command_id() != Some(Ieee802154CommandId::DataRequest) {
            return false;
        }

        match command.header.src_address {
            Some(Ieee802154Address::Nwk(nwk)) => self.frame_pending_short.contains(&nwk),
            Some(Ieee802154Address::Eui64(eui64)) => self.frame_pending_extended.contains(&eui64),
            None => false,
        }
    }
}

fn ack(sequence: u8, frame_pending: bool) -> Psdu {
    let frame: Ieee802154Frame = Ieee802154Frame::Ack(Ieee802154AckFrame {
        header: Ieee802154FrameHeader {
            frame_control: Ieee802154FrameControl {
                frame_type: Ieee802154FrameType::Ack,
                security_enabled: false,
                frame_pending,
                ack_request: false,
                pan_id_compression: false,
                reserved1: false,
                sequence_number_suppression: false,
                information_elements_present: false,
                dest_addr_mode: Ieee802154AddressingMode::None,
                frame_version: Ieee802154FrameVersion::Ieee2003,
                src_addr_mode: Ieee802154AddressingMode::None,
            },
            sequence_number: Some(sequence),
            dest_pan_id: None,
            dest_address: None,
            src_pan_id: None,
            src_address: None,
        },
        fcs: 0,
    });

    frame.to_bytes_without_fcs()
}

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

enum Event {
    /// The airtime of a transmission ends
    Deliver(u64),
    /// A radio's ACK turnaround ends
    SendAck(NodeId),
}

/// What a radio's driver must hear of.
pub(crate) enum Output {
    Received(NodeId, RxFrame),
    /// The ACK to the radio's transmit arrived
    Acked(NodeId),
}

pub(crate) struct Medium {
    pub topology: Topology,
    /// Indexed by node, for logs
    names: Vec<String>,
    /// Indexed by node
    radios: Vec<RadioState>,
    /// Oldest first
    transmissions: VecDeque<Transmission>,
    next_transmission: u64,
    /// Keyed by when they fall due, then by the order they were queued in
    events: BTreeMap<(SimInstant, u64), Event>,
    next_event: u64,
    log: Option<Vec<AirFrame>>,
}

impl Medium {
    pub(crate) fn new(params: Params) -> Self {
        Self {
            topology: Topology::new(params),
            names: Vec::new(),
            radios: Vec::new(),
            transmissions: VecDeque::new(),
            next_transmission: 0,
            events: BTreeMap::new(),
            next_event: 0,
            log: None,
        }
    }

    /// Add a radio to the medium and the topology.
    pub(crate) fn attach(&mut self, name: &str) -> NodeId {
        let id = self.topology.add_node();
        self.names.push(name.to_string());
        self.radios.push(RadioState::default());
        id
    }

    /// Change a radio's state, and note when it starts or stops listening on a channel.
    fn update<T>(
        &mut self,
        now: SimInstant,
        node: NodeId,
        change: impl FnOnce(&mut RadioState) -> T,
    ) -> T {
        let radio = &mut self.radios[node.0];
        let listening = radio.listening();
        let result = change(radio);

        if radio.listening() != listening {
            radio.retuned_at = now;
        }

        result
    }

    pub(crate) fn configure(&mut self, now: SimInstant, node: NodeId, config: &RadioConfig) {
        self.update(now, node, |radio| {
            radio.configured = true;
            radio.channel = config.channel;
            radio.short_address = config.short_address;
            radio.extended_address = config.extended_address;
            radio.pan_id = config.pan_id;
            radio.promiscuous = config.promiscuous;
            radio.rx_on_when_idle = config.rx_on_when_idle;
            radio
                .frame_pending_short
                .clone_from(&config.frame_pending_short);
            radio
                .frame_pending_extended
                .clone_from(&config.frame_pending_extended);
        });
    }

    /// Return a radio to the defaults, dropping any ACK it was about to send.
    pub(crate) fn reset(&mut self, now: SimInstant, node: NodeId) {
        self.update(now, node, |radio| *radio = RadioState::default());
    }

    pub(crate) fn channel(&self, node: NodeId) -> u8 {
        self.radios[node.0].channel
    }

    pub(crate) fn set_channel(&mut self, now: SimInstant, node: NodeId, channel: u8) {
        self.update(now, node, |radio| radio.channel = channel);
    }

    pub(crate) fn set_promiscuous(&mut self, node: NodeId, promiscuous: bool) {
        self.radios[node.0].promiscuous = promiscuous;
    }

    pub(crate) fn set_tx_power(&mut self, node: NodeId, dbm: i8) {
        self.radios[node.0].tx_power = dbm;
    }

    pub(crate) fn set_frame_pending_table(
        &mut self,
        node: NodeId,
        short: &[Nwk],
        extended: &[Eui64],
    ) {
        let radio = &mut self.radios[node.0];
        radio.frame_pending_short = short.to_vec();
        radio.frame_pending_extended = extended.to_vec();
    }

    /// Tune a radio to `channel` for a transmit or an energy scan.
    pub(crate) fn start_operation(&mut self, now: SimInstant, node: NodeId, channel: u8) {
        self.update(now, node, |radio| radio.operation_channel = Some(channel));
    }

    /// End a transmit or an energy scan, finished or not.
    pub(crate) fn end_operation(&mut self, now: SimInstant, node: NodeId) {
        self.update(now, node, |radio| {
            radio.operation_channel = None;
            radio.awaiting_ack = None;
            radio.acked = false;
        });
    }

    /// When no ACK of the radio's own is pending or on air any more.
    pub(crate) fn ack_end(&self, node: NodeId) -> SimInstant {
        self.radios[node.0].ack_end
    }

    /// Whether the ACK to the radio's last transmit arrived.
    pub(crate) fn acked(&self, node: NodeId) -> bool {
        self.radios[node.0].acked
    }

    /// Whether `node` hears less than the CCA threshold on `channel` at `now`.
    // TODO: a real CCA listens for 8 symbols (128 µs), and the frame starts a 192 µs
    // turnaround after it. Here both take no time, so a frame that starts in that gap
    // is never heard and cannot collide.
    pub(crate) fn clear_channel(&self, now: SimInstant, node: NodeId, channel: u8) -> bool {
        !self
            .heard_energy(node, channel, now, now)
            .is_some_and(|energy| energy >= CCA_THRESHOLD_DBM)
    }

    /// The strongest energy a radio heard on a channel over the `window` before `now`.
    pub(crate) fn energy(
        &self,
        now: SimInstant,
        node: NodeId,
        channel: u8,
        window: Duration,
    ) -> i8 {
        let start = SimInstant(now.as_micros().saturating_sub(window.as_micros() as u64));

        self.heard_energy(node, channel, start, now)
            .unwrap_or(self.topology.params.noise_floor_dbm)
            .round()
            .clamp(-128.0, 127.0) as i8
    }

    /// Put a radio's frame on air and return when its airtime ends. With
    /// `ack_sequence`, the radio waits for the ACK carrying it.
    pub(crate) fn transmit(
        &mut self,
        now: SimInstant,
        node: NodeId,
        channel: u8,
        psdu: Psdu,
        ack_sequence: Option<u8>,
    ) -> SimInstant {
        let radio = &mut self.radios[node.0];
        radio.awaiting_ack = ack_sequence;
        radio.acked = false;
        let tx_power = radio.tx_power;

        self.put_on_air(now, node, channel, psdu, tx_power)
    }

    /// Start keeping every frame put on air.
    pub(crate) fn record(&mut self) {
        self.log.get_or_insert_with(Vec::new);
    }

    /// The frames put on air since the last call, if recording.
    pub(crate) fn take_log(&mut self) -> Vec<AirFrame> {
        self.log
            .as_mut()
            .map(std::mem::take)
            .expect("the medium is not recording")
    }

    /// When the next event falls due.
    pub(crate) fn next_event(&self) -> Option<SimInstant> {
        self.events.first_key_value().map(|(&(at, _), _)| at)
    }

    /// Run every event due by `now`.
    pub(crate) fn handle_events(&mut self, now: SimInstant, rng: &mut impl Rng) -> Vec<Output> {
        let mut outputs = Vec::new();

        while let Some(entry) = self.events.first_entry()
            && entry.key().0 <= now
        {
            let ((at, _), event) = entry.remove_entry();

            match event {
                Event::Deliver(id) => self.deliver(at, id, rng, &mut outputs),
                Event::SendAck(node) => self.send_ack(at, node),
            }
        }

        outputs
    }

    fn schedule(&mut self, at: SimInstant, event: Event) {
        self.events.insert((at, self.next_event), event);
        self.next_event += 1;
    }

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

    fn put_on_air(
        &mut self,
        now: SimInstant,
        sender: NodeId,
        channel: u8,
        psdu: Psdu,
        tx_power: i8,
    ) -> SimInstant {
        self.forget_old_transmissions(now);

        let end = now + airtime(&psdu);
        let id = self.next_transmission;
        self.next_transmission += 1;

        if let Some(log) = self.log.as_mut() {
            log.push(AirFrame {
                start: now,
                sender,
                channel,
                psdu: psdu.clone(),
            });
        }

        self.transmissions.push_back(Transmission {
            id,
            sender,
            channel,
            tx_power,
            start: now,
            end,
            psdu,
        });
        self.schedule(end, Event::Deliver(id));

        end
    }

    /// Hand a frame to every radio that listened for all of it and received it intact.
    fn deliver(&mut self, now: SimInstant, id: u64, rng: &mut impl Rng, outputs: &mut Vec<Output>) {
        let transmission = self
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

        // Sender, channel and power of every other frame on air meanwhile
        let overlapping: Vec<(NodeId, u8, i8)> = self
            .transmissions
            .iter()
            .filter(|other| other.id != id && other.overlaps(start, end))
            .map(|other| (other.sender, other.channel, other.tx_power))
            .collect();

        let params = &self.topology.params;
        let mut received = Vec::new();

        for receiver in (0..self.radios.len()).map(NodeId) {
            if receiver == sender {
                continue;
            }

            let radio = &self.radios[receiver.0];
            if radio.listening() != Some(channel) || radio.retuned_at > start {
                continue;
            }

            let Some(rssi) = self.topology.rssi(sender, receiver, tx_power) else {
                continue;
            };

            if rssi < params.sensitivity_dbm {
                continue;
            }

            // A radio cannot receive while it transmits itself
            if overlapping.iter().any(|&(other, _, _)| other == receiver) {
                continue;
            }

            // Every other frame on the channel adds to the noise
            let interference_mw: f64 = overlapping
                .iter()
                .filter(|&&(_, other_channel, _)| other_channel == channel)
                .filter_map(|&(other, _, other_power)| {
                    self.topology.rssi(other, receiver, other_power)
                })
                .map(dbm_to_mw)
                .sum();

            let sinr_db = rssi - mw_to_dbm(dbm_to_mw(params.noise_floor_dbm) + interference_mw);

            if rng.random::<f64>() >= success_probability(sinr_db, length) {
                tracing::trace!(
                    "{} -> {}: lost at {sinr_db:.1} dB SINR",
                    self.names[sender.0],
                    self.names[receiver.0]
                );
                continue;
            }

            received.push((
                receiver,
                rssi.round().clamp(-128.0, 127.0) as i8,
                lqi(sinr_db),
            ));
        }

        for (receiver, rssi, lqi) in received {
            let frame = RxFrame {
                psdu: psdu.clone(),
                channel,
                rssi,
                lqi,
                timestamp_us: (start + SFD_END).as_micros(),
                acked_frame_pending: false,
            };
            self.receive(now, receiver, frame, outputs);
        }
    }

    /// A frame reached a listening radio intact: filter it, and ACK it or take it as
    /// the ACK the radio waits for.
    fn receive(
        &mut self,
        now: SimInstant,
        node: NodeId,
        mut received: RxFrame,
        outputs: &mut Vec<Output>,
    ) {
        let radio = &mut self.radios[node.0];

        let Ok(frame) = Ieee802154Frame::from_bytes_without_fcs(&received.psdu) else {
            return;
        };
        let header = frame.header();

        if header.frame_control.frame_type == Ieee802154FrameType::Ack {
            if radio.awaiting_ack.is_some() && radio.awaiting_ack == header.sequence_number {
                radio.awaiting_ack = None;
                radio.acked = true;
                outputs.push(Output::Acked(node));
            }

            if !radio.promiscuous {
                return;
            }
        }

        let accepted = radio.accepts(header);
        if !radio.promiscuous && !accepted {
            return;
        }

        // The radio sends one ACK at a time, and only to frames that pass its filter
        if header.frame_control.ack_request
            && accepted
            && radio.is_addressed_to_us(header)
            && radio.pending_ack.is_none()
            && let Some(sequence) = header.sequence_number
        {
            received.acked_frame_pending = radio.frame_pending(&frame);
            let psdu = ack(sequence, received.acked_frame_pending);
            let ack_start = now + TURNAROUND;
            radio.ack_end = ack_start + airtime(&psdu);
            radio.pending_ack = Some(PendingAck {
                start: ack_start,
                channel: received.channel,
                psdu,
            });
            self.schedule(ack_start, Event::SendAck(node));
        }

        outputs.push(Output::Received(node, received));
    }

    /// Put the ACK due at `at` on air, unless a reset dropped it.
    fn send_ack(&mut self, at: SimInstant, node: NodeId) {
        let radio = &mut self.radios[node.0];
        let Some(ack) = radio.pending_ack.take_if(|ack| ack.start == at) else {
            return;
        };
        let tx_power = radio.tx_power;

        self.put_on_air(at, node, ack.channel, ack.psdu, tx_power);
    }
}

fn dbm_to_mw(dbm: f64) -> f64 {
    10f64.powf(dbm / 10.0)
}

fn mw_to_dbm(mw: f64) -> f64 {
    10.0 * mw.log10()
}
