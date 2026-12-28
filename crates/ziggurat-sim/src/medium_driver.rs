//! The medium shared by every radio, and the task that runs its events.

use std::sync::Arc;

use ziggurat_ieee_802154::Psdu;
use ziggurat_runtime::runtime::Runtime;
use ziggurat_runtime::sync::{Mutex, Notify};

use crate::executor::{self, SimInstant, SimRuntime};
use crate::medium::{AirFrame, Medium, Output};
use crate::radio::Port;
use crate::topology::{NodeId, Params, Topology};

pub struct MediumDriver {
    medium: Mutex<Medium>,
    /// Indexed by node
    ports: Mutex<Vec<Arc<Port>>>,
    /// Wakes `run` when a transmit queues an event
    wake: Notify,
}

impl MediumDriver {
    pub fn new(params: Params) -> Arc<Self> {
        Arc::new(Self {
            medium: Mutex::new(Medium::new(params)),
            ports: Mutex::new(Vec::new()),
            wake: Notify::new(),
        })
    }

    /// Add a radio to the medium and the topology.
    pub(crate) fn attach(&self, name: &str, port: Arc<Port>) -> NodeId {
        let id = self.medium.lock().attach(name);
        self.ports.lock().push(port);
        id
    }

    /// Read the topology.
    pub fn topology<T>(&self, read: impl FnOnce(&Topology) -> T) -> T {
        read(&self.medium.lock().topology)
    }

    /// Change the topology: frames put on air from now on follow the change.
    pub fn change_topology(&self, change: impl FnOnce(&mut Topology)) {
        change(&mut self.medium.lock().topology);
    }

    /// Start keeping every frame put on air.
    pub fn record(&self) {
        self.medium.lock().record();
    }

    /// The frames put on air since the last call, if recording.
    pub fn take_log(&self) -> Vec<AirFrame> {
        self.medium.lock().take_log()
    }

    pub(crate) fn medium<T>(&self, use_medium: impl FnOnce(&mut Medium) -> T) -> T {
        use_medium(&mut self.medium.lock())
    }

    /// Put a radio's frame on air now and return when its airtime ends.
    pub(crate) fn transmit(
        &self,
        node: NodeId,
        channel: u8,
        psdu: Psdu,
        ack_sequence: Option<u8>,
    ) -> SimInstant {
        let end = self
            .medium
            .lock()
            .transmit(executor::now(), node, channel, psdu, ack_sequence);
        self.wake.notify_one();
        end
    }

    /// Run the medium's events that are due, and hand their outputs to the radios.
    pub(crate) fn run_due_events(&self) {
        let now = executor::now();
        let outputs = executor::rng(|rng| self.medium.lock().handle_events(now, rng));

        let ports = self.ports.lock();
        for output in outputs {
            match output {
                Output::Received(node, frame) => ports[node.0].rx.push(&frame),
                Output::Acked(node) => ports[node.0].ack.notify_one(),
            }
        }
    }

    /// Run the medium's events as they fall due. The network spawns it once; it never
    /// returns.
    pub async fn run(&self) {
        loop {
            self.run_due_events();

            let next = self.medium.lock().next_event();
            match next {
                Some(at) => {
                    // Either way, the events are run again
                    let _ = SimRuntime::timeout_at(at, self.wake.notified()).await;
                }
                None => self.wake.notified().await,
            }
        }
    }
}
