//! The platform layer: everything Ziggurat needs from the ESP-IDF app, as directly-linked
//! `ziggurat_platform_*` C functions. The glue defines them; a missing implementation is a
//! link error. `include/ziggurat_esp_idf.h` is generated from this file and `lib.rs` by
//! cbindgen.
//!
//! Every `ziggurat_*` export runs on the one FreeRTOS task the glue runs Ziggurat on.
//! Other tasks (the esp_timer task, the UART reader, ESPHome's main loop) only set
//! notification bits on that task.

use core::ffi::{c_char, c_void};

unsafe extern "C" {
    /// Monotonic microseconds (esp_timer_get_time).
    pub fn ziggurat_platform_time_now_us() -> u64;

    /// Arm the one-shot timer for an absolute deadline in the time_now_us domain;
    /// UINT64_MAX cancels. Expiry must call `ziggurat_timer_fired`.
    pub fn ziggurat_platform_timer_arm(deadline_us: u64);

    /// Whether the caller runs on the Ziggurat task.
    pub fn ziggurat_platform_on_task() -> bool;

    /// Enter and leave a critical section that excludes both cores. Nests.
    pub fn ziggurat_platform_critical_enter();
    pub fn ziggurat_platform_critical_exit();

    /// Fill `buf` with `len` random bytes (esp_fill_random).
    pub fn ziggurat_platform_entropy(buf: *mut u8, len: usize);

    /// AES-128 ECB encrypt of one 16-byte `block` in place, on the AES accelerator.
    pub fn ziggurat_platform_aes128_ecb(key: *const u8, block: *mut u8);

    /// AES-128 CBC encrypt of `len` bytes (a multiple of 16) with a zero IV, on the AES
    /// accelerator.
    pub fn ziggurat_platform_aes128_cbc(
        key: *const u8,
        input: *const u8,
        output: *mut u8,
        len: usize,
    );

    /// AES-128 CTR of `len` bytes from the 16-byte initial `counter` block, on the AES
    /// accelerator.
    pub fn ziggurat_platform_aes128_ctr(
        key: *const u8,
        counter: *const u8,
        input: *const u8,
        output: *mut u8,
        len: usize,
    );

    /// Read up to `cap` bytes already received from the RCP UART without blocking.
    /// Received bytes must call `ziggurat_uart_ready`.
    pub fn ziggurat_platform_uart_read(buf: *mut u8, cap: usize) -> usize;

    /// Write all `len` bytes to the RCP UART, blocking while its buffer is full.
    pub fn ziggurat_platform_uart_write(data: *const u8, len: usize);

    /// Read up to `cap` bytes the client wrote to the virtual UART without blocking.
    /// Written bytes must call `ziggurat_host_ready`.
    pub fn ziggurat_platform_host_read(buf: *mut u8, cap: usize) -> usize;

    /// Queue all `len` bytes for the client to read from the virtual UART, or none and
    /// return false if they do not fit. Bytes the client reads must call
    /// `ziggurat_host_send_ready`.
    pub fn ziggurat_platform_host_write(data: *const u8, len: usize) -> bool;

    /// Restart the chip. Must not return.
    pub fn ziggurat_platform_hard_reset() -> !;

    /// Read the value stored under `key` into `buf`: its length, or 0 if there is none.
    pub fn ziggurat_platform_store_read(key: *const c_char, buf: *mut u8, cap: usize) -> usize;

    /// Store `len` bytes under `key`, blocking until they are in flash.
    pub fn ziggurat_platform_store_write(key: *const c_char, data: *const u8, len: usize);

    /// Remove every stored value, blocking until they are gone from flash.
    pub fn ziggurat_platform_store_erase();

    /// Remove the value stored under `key`, if there is one, blocking until it is gone
    /// from flash.
    pub fn ziggurat_platform_store_erase_key(key: *const c_char);

    /// Call `found` with `context` and each key that holds a value. `found` must not
    /// store or erase values.
    pub fn ziggurat_platform_store_keys(
        found: unsafe extern "C" fn(context: *mut c_void, key: *const c_char),
        context: *mut c_void,
    );

    /// Log one line at `level` (1 error, 2 warning, 3 info, 4 debug).
    pub fn ziggurat_platform_log(level: u8, msg: *const u8, len: usize);

    /// Fatal error: log `msg` and abort. Must not return.
    pub fn ziggurat_platform_panic(msg: *const u8, len: usize);
}
