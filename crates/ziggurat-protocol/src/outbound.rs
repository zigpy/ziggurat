//! A session's bounded queue of frames bound for its client. Every source in the
//! session (replies, confirmations, network events, captured packets) waits here for
//! room, so nothing queued is lost; one writer drains it to the connection.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::task::{Poll, Waker};

use ziggurat_driver::sync::Mutex;

const OUTBOUND_DEPTH: usize = 64;

/// The sources and the writer all run in the session's one task, so one waker each
/// for the waiting sources and for the writer wakes everyone that waits.
pub struct Outbound {
    state: Mutex<State>,
}

struct State {
    /// Oldest first.
    frames: VecDeque<Vec<u8>>,
    /// No frame follows: `recv` returns `None` once the queue is empty.
    closed: bool,
    /// Woken when a frame is queued or the queue closes.
    writer: Option<Waker>,
    /// Woken when a frame is taken.
    sources: Option<Waker>,
}

impl Outbound {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State {
                frames: VecDeque::with_capacity(OUTBOUND_DEPTH),
                closed: false,
                writer: None,
                sources: None,
            }),
        }
    }

    /// Queue a frame, waiting until there is room. A frame sent after `close` is
    /// dropped: nobody reads it.
    pub async fn send(&self, frame: Vec<u8>) {
        let mut frame = Some(frame);

        poll_fn(|cx| {
            let mut state = self.state.lock();
            if state.closed {
                return Poll::Ready(());
            }
            if state.frames.len() >= OUTBOUND_DEPTH {
                state.sources = Some(cx.waker().clone());
                return Poll::Pending;
            }

            state
                .frames
                .push_back(frame.take().expect("queued once, then ready"));
            let writer = state.writer.take();
            drop(state);

            if let Some(writer) = writer {
                writer.wake();
            }
            Poll::Ready(())
        })
        .await;
    }

    /// Queue nothing more. The frames already queued are still received.
    pub fn close(&self) {
        let mut state = self.state.lock();
        state.closed = true;
        let writer = state.writer.take();
        drop(state);

        if let Some(writer) = writer {
            writer.wake();
        }
    }

    /// The oldest queued frame, waiting for one. `None` once closed and empty.
    pub async fn recv(&self) -> Option<Vec<u8>> {
        poll_fn(|cx| {
            let mut state = self.state.lock();
            let Some(frame) = state.frames.pop_front() else {
                if state.closed {
                    return Poll::Ready(None);
                }
                state.writer = Some(cx.waker().clone());
                return Poll::Pending;
            };

            let sources = state.sources.take();
            drop(state);

            if let Some(sources) = sources {
                sources.wake();
            }
            Poll::Ready(Some(frame))
        })
        .await
    }
}

impl Default for Outbound {
    fn default() -> Self {
        Self::new()
    }
}
