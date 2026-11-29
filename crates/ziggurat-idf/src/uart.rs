//! The RCP UART as `embedded-io-async`. The glue's UART event task notifies the Ziggurat
//! task when bytes arrive, which wakes the waiting read through `ziggurat_uart_ready`.

use core::convert::Infallible;
use core::future::poll_fn;
use core::task::Poll;

use embassy_sync::waitqueue::AtomicWaker;
use embedded_io_async::{ErrorType, Read, Write};

use crate::platform;

static WAKER: AtomicWaker = AtomicWaker::new();

pub fn ready() {
    WAKER.wake();
}

pub struct UartRx;
pub struct UartTx;

impl ErrorType for UartRx {
    type Error = Infallible;
}

impl ErrorType for UartTx {
    type Error = Infallible;
}

impl Read for UartRx {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Infallible> {
        poll_fn(|cx| {
            WAKER.register(cx.waker());
            match unsafe { platform::ziggurat_platform_uart_read(buf.as_mut_ptr(), buf.len()) } {
                0 => Poll::Pending,
                read => Poll::Ready(Ok(read)),
            }
        })
        .await
    }
}

impl Write for UartTx {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Infallible> {
        unsafe { platform::ziggurat_platform_uart_write(buf.as_ptr(), buf.len()) };
        Ok(buf.len())
    }

    /// The UART driver drains its buffer by itself.
    async fn flush(&mut self) -> Result<(), Infallible> {
        Ok(())
    }
}
