//! Ziggurat as a C staticlib embedded inside OpenThread RCP firmware.
//!
//! The firmware glue (see `include/ziggurat.h`) implements the `ziggurat_platform_*`
//! functions, calls `ziggurat_start` once, then `ziggurat_process` from the OpenThread
//! superloop whenever `ziggurat_platform_wake` requested it. Radio completions, timer
//! expiry, and host tunnel frames enter through the other `ziggurat_*` exports — all
//! from OpenThread's main-loop context, never an ISR.
//!
//! Everything above the FFI boundary is the same machinery as the standalone ESP
//! firmware: `ziggurat-driver` on the embassy runtime, the `ziggurat-protocol`
//! dispatcher, and a `RadioPhy` (here `ziggurat-phy-otlink` over `otLinkRaw*`).

#![no_std]

extern crate alloc;

#[cfg(all(
    target_os = "none",
    not(any(feature = "efr32", feature = "esp-idf", feature = "nrf52"))
))]
compile_error!("ziggurat-ot needs a platform feature: `efr32`, `esp-idf` or `nrf52`");

#[cfg(any(
    all(feature = "efr32", feature = "esp-idf"),
    all(feature = "efr32", feature = "nrf52"),
    all(feature = "esp-idf", feature = "nrf52")
))]
compile_error!("the `efr32`, `esp-idf` and `nrf52` features are mutually exclusive");

#[cfg(feature = "efr32")]
mod target {
    // Provides the critical-section implementation (PRIMASK, single-core).
    use cortex_m as _;

    pub const PLATFORM_INFO: &str = "EFR32";
}

#[cfg(feature = "nrf52")]
mod target {
    // Provides the critical-section implementation (PRIMASK, single-core).
    use cortex_m as _;

    pub const PLATFORM_INFO: &str = "nRF52";
}

#[cfg(feature = "esp-idf")]
mod target {
    // Provides the critical-section implementation (mstatus.MIE, single-hart).
    use riscv as _;

    pub const PLATFORM_INFO: &str = "ESP-IDF";
}

#[cfg(test)]
mod target {
    pub const PLATFORM_INFO: &str = "test";
}

use target::PLATFORM_INFO;

mod crypto;
mod link_ops;
// The tests have no panic handler, the only caller of `ziggurat_platform_panic`
#[cfg_attr(test, allow(dead_code))]
mod platform;
#[cfg(test)]
mod tests;
mod time_driver;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::signal::Signal;

use ziggurat_driver::runtime::{install_random_source, EmbassyRuntime, EmbassySpawner, Spawn};
use ziggurat_driver::virtual_nvram::VirtualNvram;
use ziggurat_driver::ziggurat::{StartError, Ziggurat};
use ziggurat_phy::TxResult;
use ziggurat_phy_otlink::OtLinkPhy;
use ziggurat_protocol::dispatch::{Closed, Frames, Requests, Server};
use ziggurat_zigbee::zcl::application::Application;

use link_ops::LINK_OPS;

/// Complete inbound request lines from the host tunnel. A full queue drops the next
/// request without a reply, and a scan holds up every request behind it for seconds. So
/// there is room for the client's 32 concurrent sends, next to its other requests.
const INBOUND_DEPTH: usize = 64;
static INBOUND: Channel<CriticalSectionRawMutex, Vec<u8>, INBOUND_DEPTH> = Channel::new();

/// NCP buffer space became available; retry a failed `ziggurat_platform_host_send`.
static HOST_READY: Signal<CriticalSectionRawMutex, ()> = Signal::new();

// Silabs: the SDK memory manager owns all RAM left after .bss and the stack, and
// `sl_main_init` sets it up before the application runs. Allocating from it instead
// of a fixed arena lets the stack use whatever the firmware does not.
//
/// cbindgen:ignore
#[cfg(feature = "efr32")]
mod heap {
    use core::alloc::{GlobalAlloc, Layout};
    use core::ffi::c_void;
    use core::ptr;

    const BLOCK_TYPE_LONG_TERM: u8 = 0;
    const SL_STATUS_OK: u32 = 0;
    // `SLI_BLOCK_ALLOC_MIN_ALIGN`: what a block gets when it is moved by realloc.
    const DEFAULT_ALIGN: usize = 8;

    unsafe extern "C" {
        fn sl_memory_alloc_advanced(
            size: usize,
            align: usize,
            block_type: u8,
            block: *mut *mut c_void,
        ) -> u32;
        fn sl_memory_realloc(ptr: *mut c_void, size: usize, block: *mut *mut c_void) -> u32;
        fn sl_memory_free(block: *mut c_void) -> u32;
    }

    struct SilabsHeap;

    unsafe impl GlobalAlloc for SilabsHeap {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let mut block: *mut c_void = ptr::null_mut();
            let status = unsafe {
                sl_memory_alloc_advanced(
                    layout.size(),
                    layout.align(),
                    BLOCK_TYPE_LONG_TERM,
                    &mut block,
                )
            };
            if status != SL_STATUS_OK {
                return ptr::null_mut();
            }
            block.cast()
        }

        unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
            unsafe { sl_memory_free(ptr.cast()) };
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            // The SDK grows a block in place when its neighbour is free, but a moved
            // block only gets the default alignment, so over-aligned layouts copy.
            if layout.align() > DEFAULT_ALIGN {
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
            let mut block: *mut c_void = ptr::null_mut();
            let status = unsafe { sl_memory_realloc(ptr.cast(), new_size, &mut block) };
            if status != SL_STATUS_OK {
                return ptr::null_mut();
            }
            block.cast()
        }
    }

    #[global_allocator]
    static HEAP: SilabsHeap = SilabsHeap;

    pub fn init() {}
}

// ESP-IDF: the staticlib links into the IDF app, so allocate from its capability-aware
// heap instead of a fixed arena. Pinned to internal RAM; PSRAM (MALLOC_CAP_SPIRAM) is
// reserved for an explicitly tagged slow heap.
//
/// cbindgen:ignore
#[cfg(feature = "esp-idf")]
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

    pub fn init() {}
}

// nRF52: ot-nrf528xx has no SDK heap. Its linker script places newlib's `.heap` after
// `.bss` and the main stack at the top of RAM. The RAM between them is otherwise unused,
// so the arena takes all of it.
//
/// cbindgen:ignore
#[cfg(feature = "nrf52")]
mod heap {
    use embedded_alloc::TlsfHeap;

    unsafe extern "C" {
        static __HeapLimit: u8;
        static __StackLimit: u8;
    }

    #[global_allocator]
    static HEAP: TlsfHeap = TlsfHeap::empty();

    pub fn init() {
        let start = core::ptr::addr_of!(__HeapLimit) as usize;
        let end = core::ptr::addr_of!(__StackLimit) as usize;
        unsafe { HEAP.init(start, end - start) };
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

mod executor {
    use core::mem::MaybeUninit;
    use core::sync::atomic::{AtomicBool, Ordering};

    static mut EXECUTOR: MaybeUninit<embassy_executor::raw::Executor> = MaybeUninit::uninit();
    static PENDING: AtomicBool = AtomicBool::new(false);

    /// The custom pender embassy-executor requires when no arch feature is selected.
    /// Runs whenever a task is readied — possibly from within `poll` itself.
    #[unsafe(export_name = "__pender")]
    fn pender(_context: *mut ()) {
        PENDING.store(true, Ordering::Release);
        unsafe { crate::platform::ziggurat_platform_wake() };
    }

    pub fn init() -> embassy_executor::Spawner {
        unsafe {
            (*core::ptr::addr_of_mut!(EXECUTOR))
                .write(embassy_executor::raw::Executor::new(core::ptr::null_mut()));
            (*core::ptr::addr_of!(EXECUTOR)).assume_init_ref().spawner()
        }
    }

    /// Poll the executor if any task was readied since the last poll.
    pub fn process() {
        if PENDING.swap(false, Ordering::AcqRel) {
            unsafe { (*core::ptr::addr_of!(EXECUTOR)).assume_init_ref().poll() }
        }
    }
}

/// Reboot the MCU: the transport drops and the client reconnects.
fn reboot() -> ! {
    unsafe { platform::ziggurat_platform_hard_reset() };
    loop {
        core::hint::spin_loop();
    }
}

#[embassy_executor::task]
async fn ziggurat_main(spawner: embassy_executor::SendSpawner) {
    let phy = Arc::new(OtLinkPhy::new(&LINK_OPS));

    // The client answers ZCL for the coordinator: the stack serves no endpoints
    let spawner = EmbassySpawner::new(spawner);
    let ziggurat = Arc::new(Ziggurat::<_, EmbassyRuntime, _>::new(
        phy,
        spawner,
        Application::default,
        // The client keeps the network's state and writes it in before each start
        VirtualNvram::new,
    ));
    let run = ziggurat.clone();
    spawner.spawn(Box::pin(async move { run.run().await }));
    // The NVRAM starts empty: no network starts until a client writes one in
    match ziggurat.start().await {
        Ok(_) | Err(StartError::NoNetwork) => {}
        Err(e) => panic!("The stored network failed to start: {e}"),
    }
    let server = Server::new(ziggurat, PLATFORM_INFO, Some(reboot));

    let mut reset_info = [0u8; 512];
    let len = unsafe {
        platform::ziggurat_platform_last_reset(reset_info.as_mut_ptr(), reset_info.len())
    };
    if let Ok(message) = core::str::from_utf8(&reset_info[..len]) {
        if !message.is_empty() {
            server.set_last_reset(message);
        }
    }

    // The tunnel never closes: one session for the firmware's lifetime
    server.serve(TunnelRequests, &mut TunnelFrames).await;
}

/// Requests from the host tunnel.
struct TunnelRequests;

impl Requests for TunnelRequests {
    async fn recv(&mut self) -> Option<Vec<u8>> {
        Some(INBOUND.receive().await)
    }
}

/// Frames into the host tunnel, honoring NCP-buffer backpressure.
struct TunnelFrames;

impl Frames for TunnelFrames {
    async fn send(&mut self, frame: Vec<u8>) -> Result<(), Closed> {
        loop {
            HOST_READY.reset();
            if unsafe { platform::ziggurat_platform_host_send(frame.as_ptr(), frame.len()) } {
                return Ok(());
            }
            HOST_READY.wait().await;
        }
    }
}

static STARTED: AtomicBool = AtomicBool::new(false);

/// Initialize and start the embedded stack. Called once, after OpenThread's instance
/// and the NCP exist — there is no stop; switching the firmware back to plain-RCP use
/// is an MCU reset. Idle until the first host frame arrives.
#[unsafe(no_mangle)]
pub extern "C" fn ziggurat_start() {
    assert!(!STARTED.swap(true, Ordering::AcqRel));

    #[cfg(target_os = "none")]
    heap::init();

    install_random_source(Box::new(|buf: &mut [u8]| unsafe {
        platform::ziggurat_platform_entropy(buf.as_mut_ptr(), buf.len());
    }));
    crypto::init();

    let spawner = executor::init();
    let send_spawner = spawner.make_send();
    spawner.spawn(ziggurat_main(send_spawner).unwrap());
}

/// Poll the executor. Call from the superloop whenever `ziggurat_platform_wake` was
/// requested (extra calls are harmless).
#[unsafe(no_mangle)]
pub extern "C" fn ziggurat_process() {
    executor::process();
}

/// One inbound control-protocol frame from the host tunnel.
///
/// # Safety
/// `data` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ziggurat_host_frame(data: *const u8, len: usize) {
    let line = unsafe { core::slice::from_raw_parts(data, len) }.to_vec();
    let _ = INBOUND.try_send(line);
}

/// NCP buffer space became available (VendorHandleFrameRemovedFromNcpBuffer).
#[unsafe(no_mangle)]
pub extern "C" fn ziggurat_host_send_ready() {
    HOST_READY.signal(());
}

/// The one-shot timer armed via `ziggurat_platform_timer_arm` fired.
#[unsafe(no_mangle)]
pub extern "C" fn ziggurat_timer_fired() {
    time_driver::timer_fired();
}

/// A frame was received on Ziggurat's instance (PSDU without FCS).
///
/// # Safety
/// `psdu` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ziggurat_radio_rx(
    psdu: *const u8,
    len: usize,
    channel: u8,
    rssi: i8,
    lqi: u8,
    timestamp_us: u64,
    acked_frame_pending: bool,
) {
    let psdu = unsafe { core::slice::from_raw_parts(psdu, len) };
    ziggurat_phy_otlink::deliver_rx(psdu, channel, rssi, lqi, timestamp_us, acked_frame_pending);
}

/// The in-flight transmit finished.
#[unsafe(no_mangle)]
pub extern "C" fn ziggurat_radio_tx_done(status: platform::ZigguratTxStatus) {
    let result = match status {
        platform::ZigguratTxStatus::Acked => TxResult::Acked,
        platform::ZigguratTxStatus::NoAck => TxResult::NoAck,
        platform::ZigguratTxStatus::ChannelAccessFailure => TxResult::ChannelAccessFailure,
        platform::ZigguratTxStatus::Aborted => TxResult::Aborted,
        platform::ZigguratTxStatus::Failed => TxResult::Failed,
    };
    ziggurat_phy_otlink::deliver_tx_result(result);
}

/// The energy scan finished with this peak RSSI.
#[unsafe(no_mangle)]
pub extern "C" fn ziggurat_radio_energy_scan_done(max_rssi_dbm: i8) {
    ziggurat_phy_otlink::deliver_energy_result(max_rssi_dbm);
}
