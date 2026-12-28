//! Host tests: the firmware's entry points, over a platform layer in memory.
//!
//! `cargo test --target x86_64-unknown-linux-gnu`

extern crate std;

use core::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::vec::Vec;

use crate::platform::ZigguratRadioConfig;

/// Every frame the firmware sent to the host.
static TO_HOST: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
static SCANNING: AtomicBool = AtomicBool::new(false);

#[unsafe(no_mangle)]
extern "C" fn ziggurat_platform_time_now_us() -> u64 {
    1
}

#[unsafe(no_mangle)]
extern "C" fn ziggurat_platform_timer_arm(_deadline_us: u64) {}

#[unsafe(no_mangle)]
extern "C" fn ziggurat_platform_wake() {}

#[unsafe(no_mangle)]
unsafe extern "C" fn ziggurat_platform_entropy(buf: *mut u8, len: usize) {
    unsafe { core::slice::from_raw_parts_mut(buf, len) }.fill(0x5A);
}

#[unsafe(no_mangle)]
extern "C" fn ziggurat_platform_aes128_encrypt_block(_key: *const u8, _block: *mut u8) {
    unimplemented!()
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
extern "C" fn ziggurat_platform_ccm_crypt(
    _encrypt: bool,
    _key: *const u8,
    _nonce: *const u8,
    _auth: *const u8,
    _auth_len: usize,
    _input: *const u8,
    _output: *mut u8,
    _len: usize,
    _tag: *mut u8,
    _tag_len: usize,
) -> i32 {
    unimplemented!()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ziggurat_platform_host_send(data: *const u8, len: usize) -> bool {
    let frame = unsafe { core::slice::from_raw_parts(data, len) }.to_vec();
    TO_HOST.lock().unwrap().push(frame);
    true
}

#[unsafe(no_mangle)]
extern "C" fn ziggurat_platform_radio_configure(_config: *const ZigguratRadioConfig) -> i32 {
    0
}

#[unsafe(no_mangle)]
extern "C" fn ziggurat_platform_radio_set_channel(_channel: u8) -> i32 {
    0
}

#[unsafe(no_mangle)]
extern "C" fn ziggurat_platform_radio_set_promiscuous(_promiscuous: bool) -> i32 {
    0
}

#[unsafe(no_mangle)]
extern "C" fn ziggurat_platform_radio_set_tx_power(_dbm: i8) -> i32 {
    0
}

#[unsafe(no_mangle)]
extern "C" fn ziggurat_platform_radio_src_match_clear() {}

#[unsafe(no_mangle)]
extern "C" fn ziggurat_platform_radio_src_match_add_short(_address: u16) -> i32 {
    0
}

#[unsafe(no_mangle)]
extern "C" fn ziggurat_platform_radio_src_match_add_ext(_address: *const u8) -> i32 {
    0
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
extern "C" fn ziggurat_platform_radio_transmit(
    _psdu: *const u8,
    _len: usize,
    _channel: u8,
    _rx_channel: u8,
    _csma_ca: bool,
    _max_frame_retries: u8,
    _max_csma_backoffs: u8,
    _tx_delay: u32,
    _tx_delay_base_time: u32,
) -> i32 {
    unimplemented!()
}

#[unsafe(no_mangle)]
extern "C" fn ziggurat_platform_radio_energy_scan(_channel: u8, _duration_ms: u16) -> i32 {
    SCANNING.store(true, Ordering::Relaxed);
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ziggurat_platform_hw_eui64(out: *mut u8) {
    unsafe { core::slice::from_raw_parts_mut(out, 8) }.fill(0x11);
}

#[unsafe(no_mangle)]
extern "C" fn ziggurat_platform_hard_reset() {
    unimplemented!()
}

#[unsafe(no_mangle)]
extern "C" fn ziggurat_platform_panic(_msg: *const u8, _len: usize) {
    unimplemented!()
}

#[unsafe(no_mangle)]
extern "C" fn ziggurat_platform_last_reset(_buf: *mut u8, _cap: usize) -> usize {
    0
}

const REQUEST: u16 = 0;
const RESPONSE: u16 = 1;
const GET_FIRMWARE_INFO: u8 = 0x01;
const ENERGY_SCAN: u8 = 0x40;

fn send_request(command: u8, request_id: u16, payload: &[u8]) {
    let mut frame = Vec::from([command]);
    frame.extend((request_id << 2 | REQUEST).to_le_bytes());
    frame.extend(payload);
    unsafe { crate::ziggurat_host_frame(frame.as_ptr(), frame.len()) };
}

/// The request IDs the firmware answered, in order.
fn responses() -> Vec<u16> {
    TO_HOST
        .lock()
        .unwrap()
        .iter()
        .map(|frame| u16::from_le_bytes([frame[1], frame[2]]))
        .filter(|id_and_type| id_and_type & 0b11 == RESPONSE)
        .map(|id_and_type| id_and_type >> 2)
        .collect()
}

/// Run the main loop until the stack is idle.
fn run() {
    for _ in 0..1000 {
        crate::ziggurat_process();
    }
}

/// The client has up to 32 sends in flight, next to its other requests. All of them wait
/// in the queue while an energy scan runs.
#[test]
fn requests_during_an_energy_scan_are_all_answered() {
    const WAITING: u16 = 40;

    crate::ziggurat_start();
    run();

    let channels = 11..=26u8;
    let mut scan = Vec::from(16u16.to_le_bytes());
    scan.extend(channels.clone());
    scan.extend(261u16.to_le_bytes());
    send_request(ENERGY_SCAN, 1, &scan);
    run();
    assert!(SCANNING.load(Ordering::Relaxed));

    for request_id in 2..2 + WAITING {
        send_request(GET_FIRMWARE_INFO, request_id, &[]);
        run();
    }
    assert_eq!(responses(), []);

    for _ in channels {
        assert!(SCANNING.swap(false, Ordering::Relaxed));
        crate::ziggurat_radio_energy_scan_done(-80);
        run();
    }

    assert_eq!(responses(), (1..2 + WAITING).collect::<Vec<_>>());
}
