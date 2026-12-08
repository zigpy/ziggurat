//! The router's state in NVS, one blob per piece, integers little endian.
//!
//! Stored frame counters are reservations: the stack never uses the stored value or
//! anything above, so a boot resumes at exactly the stored values.

use alloc::borrow::ToOwned;
use alloc::ffi::CString;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::{CStr, c_char, c_void};
use core::time::Duration;

use ziggurat_driver::zigbee_stack::{
    Nvram, NwkDeviceType, Persisted, PersistedKey, TclkFlavor, TclkSeed,
};
use ziggurat_ieee_802154::types::{Eui64, Key, Nwk, PanId};

use crate::platform;

/// The longest value stored.
const MAX_LEN: usize = 32;

/// A piece of state the router keeps under one fixed NVS name.
trait Entry: Sync {
    fn key(&self) -> PersistedKey;

    /// At most 15 characters
    fn name(&self) -> &'static CStr;

    /// The stored bytes of `persisted`, which is under [`Entry::key`].
    fn encode(&self, persisted: &Persisted) -> Vec<u8>;

    /// The state from its stored bytes. Panics on bytes of the wrong length.
    fn decode(&self, value: &[u8]) -> Persisted;
}

static ENTRIES: [&dyn Entry; 18] = [
    &DeviceTypeEntry,
    &DepthEntry,
    &PanIdEntry,
    &ExtendedPanIdEntry,
    &NwkAddressEntry,
    &IeeeAddressEntry,
    &NetworkKeyEntry,
    &TcLinkKeyEntry,
    &TclkSeedEntry,
    &TrustCenterAddressEntry,
    &ConcentratorEntry,
    &NwkFrameCounterEntry,
    &ApsFrameCounterEntry,
    &ChannelEntry,
    &UpdateIdEntry,
    &TxPowerEntry,
    &NetworkManagerEntry,
    &ChannelMaskEntry,
];

struct DeviceTypeEntry;

impl Entry for DeviceTypeEntry {
    fn key(&self) -> PersistedKey {
        PersistedKey::DeviceType
    }

    fn name(&self) -> &'static CStr {
        c"device_type"
    }

    fn encode(&self, persisted: &Persisted) -> Vec<u8> {
        let Persisted::DeviceType(device_type) = persisted else {
            unreachable!()
        };
        vec![*device_type as u8]
    }

    fn decode(&self, value: &[u8]) -> Persisted {
        let [device_type] = value.try_into().unwrap();
        Persisted::DeviceType(decode_device_type(device_type))
    }
}

struct DepthEntry;

impl Entry for DepthEntry {
    fn key(&self) -> PersistedKey {
        PersistedKey::Depth
    }

    fn name(&self) -> &'static CStr {
        c"depth"
    }

    fn encode(&self, persisted: &Persisted) -> Vec<u8> {
        let Persisted::Depth(depth) = persisted else {
            unreachable!()
        };
        vec![*depth]
    }

    fn decode(&self, value: &[u8]) -> Persisted {
        let [depth] = value.try_into().unwrap();
        Persisted::Depth(depth)
    }
}

struct PanIdEntry;

impl Entry for PanIdEntry {
    fn key(&self) -> PersistedKey {
        PersistedKey::PanId
    }

    fn name(&self) -> &'static CStr {
        c"pan_id"
    }

    fn encode(&self, persisted: &Persisted) -> Vec<u8> {
        let Persisted::PanId(pan_id) = persisted else {
            unreachable!()
        };
        pan_id.0.to_le_bytes().to_vec()
    }

    fn decode(&self, value: &[u8]) -> Persisted {
        Persisted::PanId(PanId(u16::from_le_bytes(value.try_into().unwrap())))
    }
}

struct ExtendedPanIdEntry;

impl Entry for ExtendedPanIdEntry {
    fn key(&self) -> PersistedKey {
        PersistedKey::ExtendedPanId
    }

    fn name(&self) -> &'static CStr {
        c"ext_pan_id"
    }

    fn encode(&self, persisted: &Persisted) -> Vec<u8> {
        let Persisted::ExtendedPanId(extended_pan_id) = persisted else {
            unreachable!()
        };
        extended_pan_id.0.to_vec()
    }

    fn decode(&self, value: &[u8]) -> Persisted {
        Persisted::ExtendedPanId(Eui64(value.try_into().unwrap()))
    }
}

struct NwkAddressEntry;

impl Entry for NwkAddressEntry {
    fn key(&self) -> PersistedKey {
        PersistedKey::NwkAddress
    }

    fn name(&self) -> &'static CStr {
        c"nwk_addr"
    }

    fn encode(&self, persisted: &Persisted) -> Vec<u8> {
        let Persisted::NwkAddress(nwk) = persisted else {
            unreachable!()
        };
        nwk.0.to_le_bytes().to_vec()
    }

    fn decode(&self, value: &[u8]) -> Persisted {
        Persisted::NwkAddress(Nwk(u16::from_le_bytes(value.try_into().unwrap())))
    }
}

struct IeeeAddressEntry;

impl Entry for IeeeAddressEntry {
    fn key(&self) -> PersistedKey {
        PersistedKey::IeeeAddress
    }

    fn name(&self) -> &'static CStr {
        c"ieee_addr"
    }

    fn encode(&self, persisted: &Persisted) -> Vec<u8> {
        let Persisted::IeeeAddress(ieee) = persisted else {
            unreachable!()
        };
        ieee.0.to_vec()
    }

    fn decode(&self, value: &[u8]) -> Persisted {
        Persisted::IeeeAddress(Eui64(value.try_into().unwrap()))
    }
}

struct NetworkKeyEntry;

impl Entry for NetworkKeyEntry {
    fn key(&self) -> PersistedKey {
        PersistedKey::NetworkKey
    }

    fn name(&self) -> &'static CStr {
        c"network_key"
    }

    /// The key, then its sequence number
    fn encode(&self, persisted: &Persisted) -> Vec<u8> {
        let Persisted::NetworkKey { key, seq } = persisted else {
            unreachable!()
        };
        let mut value = key.0.to_vec();
        value.push(*seq);
        value
    }

    fn decode(&self, value: &[u8]) -> Persisted {
        let [key @ .., seq]: [u8; 17] = value.try_into().unwrap();
        Persisted::NetworkKey { key: Key(key), seq }
    }
}

struct TcLinkKeyEntry;

impl Entry for TcLinkKeyEntry {
    fn key(&self) -> PersistedKey {
        PersistedKey::TcLinkKey
    }

    fn name(&self) -> &'static CStr {
        c"tc_link_key"
    }

    fn encode(&self, persisted: &Persisted) -> Vec<u8> {
        let Persisted::TcLinkKey(key) = persisted else {
            unreachable!()
        };
        key.0.to_vec()
    }

    fn decode(&self, value: &[u8]) -> Persisted {
        Persisted::TcLinkKey(Key(value.try_into().unwrap()))
    }
}

struct TclkSeedEntry;

impl Entry for TclkSeedEntry {
    fn key(&self) -> PersistedKey {
        PersistedKey::TclkSeed
    }

    fn name(&self) -> &'static CStr {
        c"tclk_seed"
    }

    /// The flavor (1 Z-Stack, 2 EmberZNet), then the seed
    fn encode(&self, persisted: &Persisted) -> Vec<u8> {
        let Persisted::TclkSeed(TclkSeed { seed, flavor }) = persisted else {
            unreachable!()
        };
        let mut value = vec![match flavor {
            TclkFlavor::ZStack => 1,
            TclkFlavor::Ezsp => 2,
        }];
        value.extend_from_slice(&seed.0);
        value
    }

    fn decode(&self, value: &[u8]) -> Persisted {
        let [flavor, seed @ ..]: [u8; 17] = value.try_into().unwrap();
        Persisted::TclkSeed(TclkSeed {
            seed: Key(seed),
            flavor: match flavor {
                1 => TclkFlavor::ZStack,
                2 => TclkFlavor::Ezsp,
                _ => panic!("unknown TCLK seed flavor {flavor}"),
            },
        })
    }
}

struct TrustCenterAddressEntry;

impl Entry for TrustCenterAddressEntry {
    fn key(&self) -> PersistedKey {
        PersistedKey::TrustCenterAddress
    }

    fn name(&self) -> &'static CStr {
        c"tc_addr"
    }

    fn encode(&self, persisted: &Persisted) -> Vec<u8> {
        let Persisted::TrustCenterAddress(ieee) = persisted else {
            unreachable!()
        };
        ieee.0.to_vec()
    }

    fn decode(&self, value: &[u8]) -> Persisted {
        Persisted::TrustCenterAddress(Eui64(value.try_into().unwrap()))
    }
}

struct ConcentratorEntry;

impl Entry for ConcentratorEntry {
    fn key(&self) -> PersistedKey {
        PersistedKey::Concentrator
    }

    fn name(&self) -> &'static CStr {
        c"concentrator"
    }

    fn encode(&self, persisted: &Persisted) -> Vec<u8> {
        let Persisted::Concentrator(enabled) = persisted else {
            unreachable!()
        };
        vec![u8::from(*enabled)]
    }

    fn decode(&self, value: &[u8]) -> Persisted {
        let [enabled] = value.try_into().unwrap();
        Persisted::Concentrator(enabled != 0)
    }
}

struct NwkFrameCounterEntry;

impl Entry for NwkFrameCounterEntry {
    fn key(&self) -> PersistedKey {
        PersistedKey::NwkFrameCounter
    }

    fn name(&self) -> &'static CStr {
        c"nwk_counter"
    }

    fn encode(&self, persisted: &Persisted) -> Vec<u8> {
        let Persisted::NwkFrameCounter(counter) = persisted else {
            unreachable!()
        };
        counter.to_le_bytes().to_vec()
    }

    fn decode(&self, value: &[u8]) -> Persisted {
        Persisted::NwkFrameCounter(u32::from_le_bytes(value.try_into().unwrap()))
    }
}

struct ApsFrameCounterEntry;

impl Entry for ApsFrameCounterEntry {
    fn key(&self) -> PersistedKey {
        PersistedKey::ApsFrameCounter
    }

    fn name(&self) -> &'static CStr {
        c"aps_counter"
    }

    fn encode(&self, persisted: &Persisted) -> Vec<u8> {
        let Persisted::ApsFrameCounter(counter) = persisted else {
            unreachable!()
        };
        counter.to_le_bytes().to_vec()
    }

    fn decode(&self, value: &[u8]) -> Persisted {
        Persisted::ApsFrameCounter(u32::from_le_bytes(value.try_into().unwrap()))
    }
}

struct ChannelEntry;

impl Entry for ChannelEntry {
    fn key(&self) -> PersistedKey {
        PersistedKey::Channel
    }

    fn name(&self) -> &'static CStr {
        c"logical_chan"
    }

    fn encode(&self, persisted: &Persisted) -> Vec<u8> {
        let Persisted::Channel(channel) = persisted else {
            unreachable!()
        };
        vec![*channel]
    }

    fn decode(&self, value: &[u8]) -> Persisted {
        let [channel] = value.try_into().unwrap();
        Persisted::Channel(channel)
    }
}

struct UpdateIdEntry;

impl Entry for UpdateIdEntry {
    fn key(&self) -> PersistedKey {
        PersistedKey::UpdateId
    }

    fn name(&self) -> &'static CStr {
        c"update_id"
    }

    fn encode(&self, persisted: &Persisted) -> Vec<u8> {
        let Persisted::UpdateId(update_id) = persisted else {
            unreachable!()
        };
        vec![*update_id]
    }

    fn decode(&self, value: &[u8]) -> Persisted {
        let [update_id] = value.try_into().unwrap();
        Persisted::UpdateId(update_id)
    }
}

struct TxPowerEntry;

impl Entry for TxPowerEntry {
    fn key(&self) -> PersistedKey {
        PersistedKey::TxPower
    }

    fn name(&self) -> &'static CStr {
        c"tx_power"
    }

    fn encode(&self, persisted: &Persisted) -> Vec<u8> {
        let Persisted::TxPower(dbm) = persisted else {
            unreachable!()
        };
        dbm.to_le_bytes().to_vec()
    }

    fn decode(&self, value: &[u8]) -> Persisted {
        Persisted::TxPower(i8::from_le_bytes(value.try_into().unwrap()))
    }
}

struct NetworkManagerEntry;

impl Entry for NetworkManagerEntry {
    fn key(&self) -> PersistedKey {
        PersistedKey::NetworkManager
    }

    fn name(&self) -> &'static CStr {
        c"manager_addr"
    }

    fn encode(&self, persisted: &Persisted) -> Vec<u8> {
        let Persisted::NetworkManager(manager) = persisted else {
            unreachable!()
        };
        manager.0.to_le_bytes().to_vec()
    }

    fn decode(&self, value: &[u8]) -> Persisted {
        Persisted::NetworkManager(Nwk(u16::from_le_bytes(value.try_into().unwrap())))
    }
}

struct ChannelMaskEntry;

impl Entry for ChannelMaskEntry {
    fn key(&self) -> PersistedKey {
        PersistedKey::ChannelMask
    }

    fn name(&self) -> &'static CStr {
        c"channel_mask"
    }

    fn encode(&self, persisted: &Persisted) -> Vec<u8> {
        let Persisted::ChannelMask(channel_mask) = persisted else {
            unreachable!()
        };
        channel_mask.to_le_bytes().to_vec()
    }

    fn decode(&self, value: &[u8]) -> Persisted {
        Persisted::ChannelMask(u32::from_le_bytes(value.try_into().unwrap()))
    }
}

/// Each end device child has its own entry, named by this prefix and its IEEE address.
const CHILD_PREFIX: &str = "c:";

/// The prefix, then the IEEE address big endian in unpadded URL-safe base64: 13
/// characters, within NVS's 15.
fn child_name(ieee: Eui64) -> CString {
    const BASE64URL: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    let mut name = String::from(CHILD_PREFIX);
    for chunk in ieee.to_be_bytes().chunks(3) {
        let mut group = [0; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, group[0], group[1], group[2]]);
        for sextet in 0..=chunk.len() {
            let index = (bits >> (18 - 6 * sextet)) & 0x3F;
            name.push(char::from(BASE64URL[index as usize]));
        }
    }

    CString::new(name).expect("base64 has no NUL")
}

/// The IEEE address, NWK address, device type, receiver on when idle, whether it
/// negotiated a timeout, and the timeout in milliseconds (0 if none).
fn encode_child(persisted: &Persisted) -> Vec<u8> {
    let Persisted::Child {
        ieee,
        nwk,
        device_type,
        rx_on_when_idle,
        timeout,
    } = persisted
    else {
        unreachable!()
    };

    let timeout_ms = timeout.map_or(0, |timeout| {
        u32::try_from(timeout.as_millis()).expect("a keepalive timeout fits in u32 ms")
    });

    let mut value = ieee.0.to_vec();
    value.extend_from_slice(&nwk.0.to_le_bytes());
    value.push(*device_type as u8);
    value.push(u8::from(*rx_on_when_idle));
    value.push(u8::from(timeout.is_some()));
    value.extend_from_slice(&timeout_ms.to_le_bytes());
    value
}

fn decode_child(value: &[u8]) -> Persisted {
    let (ieee, rest) = value.split_first_chunk().unwrap();
    let (nwk, rest) = rest.split_first_chunk().unwrap();
    let [device_type, rx_on_when_idle, has_timeout, timeout_ms @ ..] = rest else {
        panic!("a child entry holds {} bytes", value.len())
    };

    Persisted::Child {
        ieee: Eui64(*ieee),
        nwk: Nwk(u16::from_le_bytes(*nwk)),
        device_type: decode_device_type(*device_type),
        rx_on_when_idle: *rx_on_when_idle != 0,
        timeout: (*has_timeout != 0).then(|| {
            Duration::from_millis(u64::from(u32::from_le_bytes(
                timeout_ms.try_into().unwrap(),
            )))
        }),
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

fn entry(key: PersistedKey) -> Option<&'static dyn Entry> {
    ENTRIES.iter().copied().find(|entry| entry.key() == key)
}

/// Where the router stores `key`, `None` for state it does not keep.
fn location(key: PersistedKey) -> Option<CString> {
    match key {
        PersistedKey::Child(ieee) => Some(child_name(ieee)),
        // Only a trust center keeps link keys. A router relearns addresses and routes.
        PersistedKey::LinkKey(_)
        | PersistedKey::Address(_)
        | PersistedKey::Route(_)
        | PersistedKey::SourceRoute(_) => None,
        key => Some(
            entry(key)
                .expect("every single value has an entry")
                .name()
                .to_owned(),
        ),
    }
}

fn read(name: &CStr) -> Vec<u8> {
    let mut value = [0; MAX_LEN];
    let len = unsafe {
        platform::ziggurat_platform_store_read(name.as_ptr(), value.as_mut_ptr(), MAX_LEN)
    };
    assert_ne!(len, 0, "{name:?} holds no value");
    value[..len].to_vec()
}

fn write(name: &CStr, value: &[u8]) {
    unsafe { platform::ziggurat_platform_store_write(name.as_ptr(), value.as_ptr(), value.len()) };
}

/// Every name that holds a value.
fn stored_names() -> Vec<CString> {
    unsafe extern "C" fn found(context: *mut c_void, name: *const c_char) {
        let names = unsafe { &mut *context.cast::<Vec<CString>>() };
        names.push(unsafe { CStr::from_ptr(name) }.to_owned());
    }

    let mut names: Vec<CString> = Vec::new();
    unsafe { platform::ziggurat_platform_store_keys(found, (&raw mut names).cast()) };
    names
}

/// Store `persisted` if the router keeps it.
fn store(persisted: &Persisted) {
    let key = persisted.key();
    let Some(name) = location(key) else {
        return;
    };

    let value = match key {
        PersistedKey::Child(_) => encode_child(persisted),
        key => entry(key).unwrap().encode(persisted),
    };
    write(&name, &value);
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

        for name in stored_names() {
            if name.to_bytes().starts_with(CHILD_PREFIX.as_bytes()) {
                persisted.push(decode_child(&read(&name)));
            } else if let Some(entry) = ENTRIES.iter().find(|entry| entry.name() == name.as_c_str())
            {
                persisted.push(entry.decode(&read(&name)));
            }
        }

        persisted
    }

    async fn erase(&mut self, key: PersistedKey) {
        if let Some(name) = location(key) {
            unsafe { platform::ziggurat_platform_store_erase_key(name.as_ptr()) };
        }
    }

    async fn erase_network(&mut self) {
        // Every name but the NWK frame counter's
        let counter = NwkFrameCounterEntry.name();
        for name in stored_names() {
            if name.as_c_str() != counter {
                unsafe { platform::ziggurat_platform_store_erase_key(name.as_ptr()) };
            }
        }
    }

    async fn erase_all(&mut self) {
        unsafe { platform::ziggurat_platform_store_erase() };
    }
}
