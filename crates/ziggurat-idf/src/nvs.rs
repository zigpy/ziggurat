//! The router's state in NVS, one blob per piece, integers little endian.
//!
//! Stored frame counters are reservations: the stack never uses the stored value or
//! anything above, so a boot resumes at exactly the stored values.

use alloc::borrow::ToOwned;
use alloc::ffi::CString;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::{CStr, c_char, c_void};
use core::time::Duration;

use ziggurat_driver::zigbee_stack::{NetworkParams, Nvram, NwkDeviceType, Persisted, PersistedKey};
use ziggurat_ieee_802154::types::{Eui64, Key, Nwk, PanId};
use ziggurat_zigbee::aps::security::{TclkFlavor, TclkSeed};

use crate::platform;

/// The network's identity: role `u8` (the NWK device type), PAN ID `u16`, extended PAN ID
/// `[u8; 8]`, NWK address `u16`, IEEE address `[u8; 8]`, network key `[u8; 16]`, key
/// sequence number `u8`, TC link key `[u8; 16]`, TCLK seed flavor `u8` (0 none, 1 Z-Stack,
/// 2 EmberZNet), TCLK seed `[u8; 16]` (zeros if none), depth `u8`
const NETWORK: &CStr = c"network";
const NETWORK_LEN: usize = 72;
/// `u32`
const NWK_FRAME_COUNTER: &CStr = c"nwk_counter";
/// `u32`
const APS_FRAME_COUNTER: &CStr = c"aps_counter";
// Before each setting had its own entry, "channel" held the channel and the update ID,
// and "nwk_manager" the manager and the channel mask. The new keys never read those.
/// `u8`
const CHANNEL: &CStr = c"logical_chan";
/// `u8`
const UPDATE_ID: &CStr = c"update_id";
/// `i8`
const TX_POWER: &CStr = c"tx_power";
/// `u16`
const NETWORK_MANAGER: &CStr = c"manager_addr";
/// `u32`
const CHANNEL_MASK: &CStr = c"channel_mask";
/// Each end device child is stored under this prefix and its IEEE address, big endian, in
/// unpadded URL-safe base64: 13 characters, within NVS's 15. The value is its IEEE
/// address `[u8; 8]`, NWK address `u16`, device type `u8` (the NWK device type), receiver
/// on when idle `u8`, whether it negotiated a timeout `u8`, and the timeout in
/// milliseconds `u32` (0 if none).
const CHILD_PREFIX: &str = "c:";
const CHILD_LEN: usize = 17;

const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn read<const N: usize>(key: &CStr) -> Option<[u8; N]> {
    let mut value = [0; N];
    let len =
        unsafe { platform::ziggurat_platform_store_read(key.as_ptr(), value.as_mut_ptr(), N) };
    if len == 0 {
        return None;
    }
    // A shorter blob would read as smaller values, and could reuse frame counters
    assert_eq!(len, N, "{key:?} holds {len} bytes");
    Some(value)
}

fn write(key: &CStr, value: &[u8]) {
    unsafe { platform::ziggurat_platform_store_write(key.as_ptr(), value.as_ptr(), value.len()) };
}

/// Every key that holds a value.
fn stored_keys() -> Vec<CString> {
    unsafe extern "C" fn found(context: *mut c_void, key: *const c_char) {
        let keys = unsafe { &mut *context.cast::<Vec<CString>>() };
        keys.push(unsafe { CStr::from_ptr(key) }.to_owned());
    }

    let mut keys: Vec<CString> = Vec::new();
    unsafe { platform::ziggurat_platform_store_keys(found, (&raw mut keys).cast()) };
    keys
}

/// Where the router stores `key`, `None` for state it does not keep.
fn location(key: PersistedKey) -> Option<CString> {
    let fixed = match key {
        PersistedKey::Network => NETWORK,
        PersistedKey::Channel => CHANNEL,
        PersistedKey::UpdateId => UPDATE_ID,
        PersistedKey::TxPower => TX_POWER,
        PersistedKey::NetworkManager => NETWORK_MANAGER,
        PersistedKey::ChannelMask => CHANNEL_MASK,
        PersistedKey::NwkFrameCounter => NWK_FRAME_COUNTER,
        PersistedKey::ApsFrameCounter => APS_FRAME_COUNTER,
        PersistedKey::Child(ieee) => {
            let mut key = String::from(CHILD_PREFIX);
            base64url(&ieee.to_be_bytes(), &mut key);
            return Some(CString::new(key).expect("base64 has no NUL"));
        }
        // Only a trust center keeps link keys. A router relearns addresses and routes.
        PersistedKey::LinkKey(_)
        | PersistedKey::Address(_)
        | PersistedKey::Route(_)
        | PersistedKey::SourceRoute(_) => return None,
    };

    Some(fixed.to_owned())
}

/// Append `bytes` to `out` in unpadded URL-safe base64 (RFC 4648 section 5).
fn base64url(bytes: &[u8], out: &mut String) {
    for chunk in bytes.chunks(3) {
        let mut group = [0; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, group[0], group[1], group[2]]);
        for sextet in 0..=chunk.len() {
            let index = (bits >> (18 - 6 * sextet)) & 0x3F;
            out.push(char::from(BASE64URL[index as usize]));
        }
    }
}

/// The stored form of `persisted`, which the router keeps (see [`location`]).
fn encode(persisted: &Persisted) -> Vec<u8> {
    match persisted {
        Persisted::Network(params) => encode_network(params),
        Persisted::NwkFrameCounter(counter) | Persisted::ApsFrameCounter(counter) => {
            counter.to_le_bytes().to_vec()
        }
        Persisted::Channel(channel) => alloc::vec![*channel],
        Persisted::UpdateId(update_id) => alloc::vec![*update_id],
        Persisted::TxPower(dbm) => dbm.to_le_bytes().to_vec(),
        Persisted::NetworkManager(manager) => manager.0.to_le_bytes().to_vec(),
        Persisted::ChannelMask(channel_mask) => channel_mask.to_le_bytes().to_vec(),
        Persisted::Child {
            ieee,
            nwk,
            device_type,
            rx_on_when_idle,
            timeout,
        } => {
            let timeout_ms = timeout.map_or(0, |timeout| {
                u32::try_from(timeout.as_millis()).expect("a keepalive timeout fits in u32 ms")
            });

            let mut value = Vec::with_capacity(CHILD_LEN);
            value.extend_from_slice(&ieee.0);
            value.extend_from_slice(&nwk.0.to_le_bytes());
            value.push(*device_type as u8);
            value.push(u8::from(*rx_on_when_idle));
            value.push(u8::from(timeout.is_some()));
            value.extend_from_slice(&timeout_ms.to_le_bytes());
            value
        }
        Persisted::LinkKey { .. }
        | Persisted::Address { .. }
        | Persisted::Route { .. }
        | Persisted::SourceRoute { .. } => unreachable!("{:?} is not kept", persisted.key()),
    }
}

/// Store `persisted` if the router keeps it.
fn store(persisted: &Persisted) {
    if let Some(location) = location(persisted.key()) {
        write(&location, &encode(persisted));
    }
}

fn decode_child(value: &[u8; CHILD_LEN]) -> Persisted {
    let mut bytes = &value[..];
    let ieee = take(&mut bytes);
    let nwk = take(&mut bytes);
    let [device_type] = take(&mut bytes);
    let [rx_on_when_idle] = take(&mut bytes);
    let [has_timeout] = take(&mut bytes);
    let timeout_ms = take(&mut bytes);

    Persisted::Child {
        ieee: Eui64(ieee),
        nwk: Nwk(u16::from_le_bytes(nwk)),
        device_type: decode_device_type(device_type),
        rx_on_when_idle: rx_on_when_idle != 0,
        timeout: (has_timeout != 0)
            .then(|| Duration::from_millis(u64::from(u32::from_le_bytes(timeout_ms)))),
    }
}

fn decode_device_type(device_type: u8) -> NwkDeviceType {
    match device_type {
        0x00 => NwkDeviceType::Coordinator,
        0x01 => NwkDeviceType::Router,
        0x02 => NwkDeviceType::EndDevice,
        _ => panic!("unknown device type {device_type}"),
    }
}

/// The next `N` bytes of `bytes`.
fn take<const N: usize>(bytes: &mut &[u8]) -> [u8; N] {
    let (head, rest) = bytes.split_first_chunk().unwrap();
    *bytes = rest;
    *head
}

fn encode_network(params: &NetworkParams) -> Vec<u8> {
    let (flavor, seed) = match &params.tclk_seed {
        None => (0, [0; 16]),
        Some(TclkSeed {
            seed,
            flavor: TclkFlavor::ZStack,
        }) => (1, seed.0),
        Some(TclkSeed {
            seed,
            flavor: TclkFlavor::Ezsp,
        }) => (2, seed.0),
    };

    let mut value = Vec::with_capacity(NETWORK_LEN);
    value.push(params.role as u8);
    value.extend_from_slice(&params.pan_id.0.to_le_bytes());
    value.extend_from_slice(&params.extended_pan_id.0);
    value.extend_from_slice(&params.network_address.0.to_le_bytes());
    value.extend_from_slice(&params.ieee_address.0);
    value.extend_from_slice(&params.network_key.0);
    value.push(params.network_key_seq_number);
    value.extend_from_slice(&params.tc_link_key.0);
    value.push(flavor);
    value.extend_from_slice(&seed);
    value.push(params.depth);
    value
}

fn decode_network(value: &[u8; NETWORK_LEN]) -> NetworkParams {
    let mut bytes = &value[..];
    let [role] = take(&mut bytes);
    let pan_id = take(&mut bytes);
    let extended_pan_id = take(&mut bytes);
    let network_address = take(&mut bytes);
    let ieee_address = take(&mut bytes);
    let network_key = take(&mut bytes);
    let [network_key_seq_number] = take(&mut bytes);
    let tc_link_key = take(&mut bytes);
    let [flavor] = take(&mut bytes);
    let seed = take(&mut bytes);
    let [depth] = take(&mut bytes);

    NetworkParams {
        role: decode_device_type(role),
        pan_id: PanId(u16::from_le_bytes(pan_id)),
        extended_pan_id: Eui64(extended_pan_id),
        network_address: Nwk(u16::from_le_bytes(network_address)),
        ieee_address: Eui64(ieee_address),
        network_key: Key(network_key),
        network_key_seq_number,
        tc_link_key: Key(tc_link_key),
        tclk_seed: match flavor {
            0 => None,
            1 => Some(TclkSeed {
                seed: Key(seed),
                flavor: TclkFlavor::ZStack,
            }),
            2 => Some(TclkSeed {
                seed: Key(seed),
                flavor: TclkFlavor::Ezsp,
            }),
            _ => panic!("unknown TCLK seed flavor {flavor}"),
        },
        depth,
    }
}

/// Keeps state in NVS. `commit` returns once the state is in flash.
pub struct Nvs;

impl Nvram for Nvs {
    async fn commit(&mut self, persisted: Persisted) {
        store(&persisted);
    }

    async fn write(&mut self, persisted: Persisted) {
        store(&persisted);
    }

    async fn load(&mut self) -> Vec<Persisted> {
        let mut persisted = Vec::new();
        if let Some(value) = read(NETWORK) {
            persisted.push(Persisted::Network(decode_network(&value)));
        }
        if let Some(value) = read(NWK_FRAME_COUNTER) {
            persisted.push(Persisted::NwkFrameCounter(u32::from_le_bytes(value)));
        }
        if let Some(value) = read(APS_FRAME_COUNTER) {
            persisted.push(Persisted::ApsFrameCounter(u32::from_le_bytes(value)));
        }
        if let Some([channel]) = read(CHANNEL) {
            persisted.push(Persisted::Channel(channel));
        }
        if let Some([update_id]) = read(UPDATE_ID) {
            persisted.push(Persisted::UpdateId(update_id));
        }
        if let Some(value) = read(TX_POWER) {
            persisted.push(Persisted::TxPower(i8::from_le_bytes(value)));
        }
        if let Some(value) = read(NETWORK_MANAGER) {
            persisted.push(Persisted::NetworkManager(Nwk(u16::from_le_bytes(value))));
        }
        if let Some(value) = read(CHANNEL_MASK) {
            persisted.push(Persisted::ChannelMask(u32::from_le_bytes(value)));
        }
        for key in stored_keys() {
            if key.to_bytes().starts_with(CHILD_PREFIX.as_bytes()) {
                let value = read(&key).expect("a listed key holds a value");
                persisted.push(decode_child(&value));
            }
        }
        persisted
    }

    async fn erase(&mut self, key: PersistedKey) {
        if let Some(location) = location(key) {
            unsafe { platform::ziggurat_platform_store_erase_key(location.as_ptr()) };
        }
    }

    async fn erase_all(&mut self) {
        unsafe { platform::ziggurat_platform_store_erase() };
    }
}
