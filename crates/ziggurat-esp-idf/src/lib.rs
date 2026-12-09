//! Ziggurat as a C staticlib for an ESP-IDF app: a router that drives an OpenThread RCP
//! over Spinel on a UART.
//!
//! The glue (see `include/ziggurat_esp_idf.h`) implements the `ziggurat_platform_*` functions
//! and runs one FreeRTOS task. That task calls `ziggurat_start` once, then waits for
//! notification bits and calls `ziggurat_timer_fired`, `ziggurat_uart_ready`,
//! `ziggurat_host_ready` or `ziggurat_host_send_ready` for each, followed by
//! `ziggurat_process`. All Rust code runs on that task, so every waker fires there, and
//! the pender only needs to flag the executor for the next `ziggurat_process`.
//!
//! A client speaks the binary control protocol over the glue's virtual UART (see
//! `host.rs`). A client's `Configure` seeds the network, which is kept in NVS (see
//! `nvs.rs`); after that, the router starts the stored network at boot by itself.

#![no_std]

extern crate alloc;

mod crypto;
mod host;
mod logger;
mod nvs;
mod platform;
mod router;
mod time_driver;
mod uart;

use alloc::boxed::Box;
use alloc::sync::Arc;

use ziggurat_driver::runtime::{EmbassyRuntime, install_random_source};
use ziggurat_phy_spinel::SpinelPhy;

use uart::{UartRx, UartTx};

type Radio = SpinelPhy<EmbassyRuntime>;

// The staticlib links into the IDF app, so allocate from its heap, pinned to internal RAM.
//
/// cbindgen:ignore
mod heap {
    use core::alloc::{GlobalAlloc, Layout};
    use core::ffi::c_void;
    use core::ptr;

    const MALLOC_CAP_8BIT: u32 = 1 << 2;
    const MALLOC_CAP_INTERNAL: u32 = 1 << 11;
    const CAPS: u32 = MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT;

    unsafe extern "C" {
        fn heap_caps_aligned_alloc(alignment: usize, size: usize, caps: u32) -> *mut c_void;
        fn heap_caps_realloc(ptr: *mut c_void, size: usize, caps: u32) -> *mut c_void;
        fn heap_caps_free(ptr: *mut c_void);
    }

    struct IdfHeap;

    unsafe impl GlobalAlloc for IdfHeap {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            unsafe { heap_caps_aligned_alloc(layout.align(), layout.size(), CAPS).cast() }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
            unsafe { heap_caps_free(ptr.cast()) }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            // TLSF can grow a block in place, but a moved block only gets the heap's
            // default (word) alignment, so over-aligned layouts take the copying path.
            if layout.align() > core::mem::align_of::<usize>() {
                let new_layout =
                    unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
                let out = unsafe { self.alloc(new_layout) };
                if !out.is_null() {
                    unsafe {
                        ptr::copy_nonoverlapping(ptr, out, layout.size().min(new_size));
                        self.dealloc(ptr, layout);
                    }
                }
                return out;
            }
            unsafe { heap_caps_realloc(ptr.cast(), new_size, CAPS).cast() }
        }
    }

    #[global_allocator]
    static HEAP: IdfHeap = IdfHeap;
}

/// The S3 has two cores: a critical section takes the glue's FreeRTOS spinlock.
///
/// cbindgen:ignore
mod critical {
    use crate::platform;

    struct IdfCriticalSection;
    critical_section::set_impl!(IdfCriticalSection);

    unsafe impl critical_section::Impl for IdfCriticalSection {
        unsafe fn acquire() -> critical_section::RawRestoreState {
            unsafe { platform::ziggurat_platform_critical_enter() }
        }

        unsafe fn release(_restore: critical_section::RawRestoreState) {
            unsafe { platform::ziggurat_platform_critical_exit() }
        }
    }
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    use core::fmt::Write;

    struct Buf {
        bytes: [u8; 256],
        len: usize,
    }
    impl Write for Buf {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let n = s.len().min(self.bytes.len() - self.len);
            self.bytes[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
            self.len += n;
            Ok(())
        }
    }

    let mut buf = Buf {
        bytes: [0; 256],
        len: 0,
    };
    let _ = write!(buf, "{info}");
    unsafe { platform::ziggurat_platform_panic(buf.bytes.as_ptr(), buf.len) };
    loop {}
}

/// cbindgen:ignore
mod executor {
    use core::mem::MaybeUninit;
    use core::sync::atomic::{AtomicBool, Ordering};

    use crate::platform;

    static mut EXECUTOR: MaybeUninit<embassy_executor::raw::Executor> = MaybeUninit::uninit();
    static PENDING: AtomicBool = AtomicBool::new(false);

    /// The custom pender embassy-executor requires when no arch feature is selected.
    /// Every waker fires on the Ziggurat task, which polls again before it waits.
    #[unsafe(export_name = "__pender")]
    fn pender(_context: *mut ()) {
        assert!(unsafe { platform::ziggurat_platform_on_task() });
        PENDING.store(true, Ordering::Release);
    }

    pub fn init() -> embassy_executor::Spawner {
        unsafe {
            (*core::ptr::addr_of_mut!(EXECUTOR))
                .write(embassy_executor::raw::Executor::new(core::ptr::null_mut()));
            (*core::ptr::addr_of!(EXECUTOR)).assume_init_ref().spawner()
        }
    }

    /// Poll the executor until no task is ready.
    pub fn process() {
        while PENDING.swap(false, Ordering::AcqRel) {
            unsafe { (*core::ptr::addr_of!(EXECUTOR)).assume_init_ref().poll() }
        }
    }
}

#[embassy_executor::task]
async fn spinel_link(phy: Arc<Radio>) {
    let error = phy.run(UartRx, UartTx).await;
    panic!("RCP link ended: {error:?}");
}

#[embassy_executor::task]
async fn ziggurat_main(spawner: embassy_executor::SendSpawner, phy: Arc<Radio>) {
    router::run(phy, spawner).await;
}

/// Initialize and start Ziggurat. Call once on the Ziggurat task.
#[unsafe(no_mangle)]
pub extern "C" fn ziggurat_start() {
    logger::init();
    install_random_source(Box::new(|buf: &mut [u8]| unsafe {
        platform::ziggurat_platform_entropy(buf.as_mut_ptr(), buf.len());
    }));
    crypto::init();

    let phy = Arc::new(Radio::new());

    let spawner = executor::init();
    spawner.spawn(spinel_link(phy.clone()).unwrap());
    spawner.spawn(ziggurat_main(spawner.make_send(), phy).unwrap());
}

/// Poll the executor. Call after `ziggurat_start` and after each of the other exports.
#[unsafe(no_mangle)]
pub extern "C" fn ziggurat_process() {
    executor::process();
}

/// The one-shot timer armed via `ziggurat_platform_timer_arm` fired.
#[unsafe(no_mangle)]
pub extern "C" fn ziggurat_timer_fired() {
    time_driver::timer_fired();
}

/// The RCP UART received bytes.
#[unsafe(no_mangle)]
pub extern "C" fn ziggurat_uart_ready() {
    uart::ready();
}

/// The client wrote bytes to the virtual UART.
#[unsafe(no_mangle)]
pub extern "C" fn ziggurat_host_ready() {
    host::rx_ready();
}

/// The virtual UART has room for more bytes to the client.
#[unsafe(no_mangle)]
pub extern "C" fn ziggurat_host_send_ready() {
    host::tx_ready();
}
