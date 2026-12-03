//! The router's state in NVS, one blob per piece, integers little endian.
//!
//! Stored frame counters are reservations: the stack never uses the stored value or
//! anything above, so a boot resumes at exactly the stored values.

use alloc::vec::Vec;
use core::ffi::CStr;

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
        role: match role {
            0x00 => NwkDeviceType::Coordinator,
            0x01 => NwkDeviceType::Router,
            0x02 => NwkDeviceType::EndDevice,
            _ => panic!("unknown role {role}"),
        },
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
        match persisted {
            Persisted::Network(params) => write(NETWORK, &encode_network(&params)),
            Persisted::NwkFrameCounter(counter) => write(NWK_FRAME_COUNTER, &counter.to_le_bytes()),
            Persisted::ApsFrameCounter(counter) => write(APS_FRAME_COUNTER, &counter.to_le_bytes()),
            Persisted::Channel(channel) => write(CHANNEL, &[channel]),
            Persisted::UpdateId(update_id) => write(UPDATE_ID, &[update_id]),
            Persisted::TxPower(dbm) => write(TX_POWER, &dbm.to_le_bytes()),
            Persisted::NetworkManager(manager) => write(NETWORK_MANAGER, &manager.0.to_le_bytes()),
            Persisted::ChannelMask(channel_mask) => {
                write(CHANNEL_MASK, &channel_mask.to_le_bytes());
            }
            // Only a trust center stores link keys
            Persisted::LinkKey { .. } => {}
            Persisted::Child { .. }
            | Persisted::Address { .. }
            | Persisted::Route { .. }
            | Persisted::SourceRoute { .. } => {}
        }
    }

    // Table rows are not stored yet: only the network's settings and counters
    async fn write(&mut self, _persisted: Persisted) {}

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
        persisted
    }

    async fn erase(&mut self, _key: PersistedKey) {}

    async fn erase_all(&mut self) {
        unsafe { platform::ziggurat_platform_store_erase() };
    }
}
