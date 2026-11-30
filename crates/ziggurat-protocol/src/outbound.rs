//! The bounded queue of encoded frames bound for the client. The dispatcher and the
//! stack's tasks fill it; the transport drains it with [`Outbound::recv`].

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use ziggurat_driver::sync::{Mutex, Notify};

const OUTBOUND_DEPTH: usize = 64;

/// Encoded frames waiting for the transport, oldest first.
///
/// Each wake admits one waiter: only the dispatcher may wait in [`send`](Self::send),
/// and only the transport may wait in [`recv`](Self::recv).
pub struct Outbound {
    frames: Mutex<VecDeque<Vec<u8>>>,
    readable: Notify,
    writable: Notify,
}

impl Outbound {
    pub fn new() -> Self {
        Self {
            frames: Mutex::new(VecDeque::with_capacity(OUTBOUND_DEPTH)),
            readable: Notify::new(),
            writable: Notify::new(),
        }
    }

    /// Queue a frame, dropping the oldest queued frame when full. For real-time traffic
    /// that must never block the stack; state-transfer streams use [`send`](Self::send).
    pub fn push(&self, frame: Vec<u8>) {
        let mut frames = self.frames.lock();
        if frames.len() >= OUTBOUND_DEPTH {
            frames.pop_front();
        }
        frames.push_back(frame);
        drop(frames);

        self.readable.notify_one();
    }

    /// Queue a frame, waiting until there is room. Lossless; used by table scans, which
    /// iterate snapshots and can afford to wait for a slow client.
    pub async fn send(&self, mut frame: Vec<u8>) {
        loop {
            match self.try_push(frame) {
                Ok(()) => return,
                Err(full) => frame = full,
            }

            self.writable.notified().await;
        }
    }

    /// Queue a frame if there is room, handing it back otherwise.
    fn try_push(&self, frame: Vec<u8>) -> Result<(), Vec<u8>> {
        let mut frames = self.frames.lock();
        if frames.len() >= OUTBOUND_DEPTH {
            return Err(frame);
        }
        frames.push_back(frame);
        drop(frames);

        self.readable.notify_one();
        Ok(())
    }

    /// Drop every queued frame.
    pub fn clear(&self) {
        self.frames.lock().clear();
        self.writable.notify_one();
    }

    /// The oldest queued frame, waiting for one if none is queued.
    pub async fn recv(&self) -> Vec<u8> {
        loop {
            let frame = self.frames.lock().pop_front();
            if let Some(frame) = frame {
                self.writable.notify_one();
                return frame;
            }

            self.readable.notified().await;
        }
    }
}

impl Default for Outbound {
    fn default() -> Self {
        Self::new()
    }
}
