//! The client's byte stream: protocol frames, COBS-encoded and each ended by a zero byte.
//! The glue carries it over a virtual UART that ESPHome's serial proxy forwards.

use alloc::vec::Vec;
use core::future::poll_fn;
use core::task::Poll;

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_sync::waitqueue::AtomicWaker;
use ziggurat_protocol::dispatch::{Closed, Frames, Requests};

use crate::platform;

static RX_WAKER: AtomicWaker = AtomicWaker::new();

/// The glue has room for more bytes to the client.
static TX_READY: Signal<CriticalSectionRawMutex, ()> = Signal::new();

pub fn rx_ready() {
    RX_WAKER.wake();
}

pub fn tx_ready() {
    TX_READY.signal(());
}

async fn read(buf: &mut [u8]) -> usize {
    poll_fn(|cx| {
        RX_WAKER.register(cx.waker());
        match unsafe { platform::ziggurat_platform_host_read(buf.as_mut_ptr(), buf.len()) } {
            0 => Poll::Pending,
            read => Poll::Ready(read),
        }
    })
    .await
}

/// Decodes the client's frames from the virtual UART.
pub struct HostRequests {
    buffer: [u8; 256],
    /// The bytes of `buffer` not decoded yet.
    filled: core::ops::Range<usize>,
    accumulator: Vec<u8>,
}

impl HostRequests {
    pub const fn new() -> Self {
        Self {
            buffer: [0; 256],
            filled: 0..0,
            accumulator: Vec::new(),
        }
    }
}

impl Requests for HostRequests {
    async fn recv(&mut self) -> Option<Vec<u8>> {
        loop {
            for index in self.filled.clone() {
                let byte = self.buffer[index];
                self.filled.start = index + 1;
                if byte != 0 {
                    self.accumulator.push(byte);
                    continue;
                }
                if self.accumulator.is_empty() {
                    continue;
                }
                let decoded = cobs::decode_vec(&self.accumulator);
                self.accumulator.clear();
                match decoded {
                    Ok(frame) => return Some(frame),
                    Err(e) => tracing::warn!("COBS decode failed: {e:?}"),
                }
            }

            let read = read(&mut self.buffer).await;
            self.filled = 0..read;
        }
    }
}

/// Writes frames to the client, waiting while the glue is full.
pub struct HostFrames;

impl Frames for HostFrames {
    async fn send(&mut self, frame: Vec<u8>) -> Result<(), Closed> {
        let mut encoded = cobs::encode_vec(&frame);
        encoded.push(0);
        loop {
            TX_READY.reset();
            if unsafe { platform::ziggurat_platform_host_write(encoded.as_ptr(), encoded.len()) } {
                return Ok(());
            }
            TX_READY.wait().await;
        }
    }
}
