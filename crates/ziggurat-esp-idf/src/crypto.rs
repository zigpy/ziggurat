//! Zigbee crypto on the AES accelerator, through IDF's `esp_aes_*`. The accelerator has
//! no CCM mode, so CCM* is two passes: CBC-MAC over `B0 || AAD || payload`, then CTR
//! from `A0` for `S0` and the payload.

use subtle::ConstantTimeEq;

use ziggurat_ieee_802154::types::Key;
use ziggurat_zigbee::crypto::{self, CryptoBackend, DecryptionError, MIC_LENGTH};

use crate::platform;

/// Holds `B0`, the AAD and the payload of the longest 802.15.4 frame.
const BUF_SIZE: usize = 256;

struct IdfCrypto;

fn cbc_mac(key: &Key, input: &[u8]) -> [u8; 16] {
    let mut out = [0u8; BUF_SIZE];
    unsafe {
        platform::ziggurat_platform_aes128_cbc(
            key.0.as_ptr(),
            input.as_ptr(),
            out.as_mut_ptr(),
            input.len(),
        );
    }
    out[input.len() - 16..input.len()].try_into().unwrap()
}

/// CTR over `S0`'s zero block followed by `data`: returns `S0`, crypts `data` in place.
fn ctr(key: &Key, nonce: &[u8; 13], data: &mut [u8]) -> [u8; 16] {
    let len = 16 + data.len();
    let mut input = [0u8; BUF_SIZE];
    input[16..len].copy_from_slice(data);
    let mut out = [0u8; BUF_SIZE];
    let counter = ctr_block(nonce, 0);
    unsafe {
        platform::ziggurat_platform_aes128_ctr(
            key.0.as_ptr(),
            counter.as_ptr(),
            input.as_ptr(),
            out.as_mut_ptr(),
            len,
        );
    }
    data.copy_from_slice(&out[16..len]);
    out[..16].try_into().unwrap()
}

impl CryptoBackend for IdfCrypto {
    fn aes128_encrypt_block(&self, key: &[u8; 16], block: &mut [u8; 16]) {
        unsafe { platform::ziggurat_platform_aes128_ecb(key.as_ptr(), block.as_mut_ptr()) };
    }

    fn encrypt_ccm(
        &self,
        key: &Key,
        nonce: &[u8; 13],
        auth_data: &[u8],
        payload: &mut [u8],
    ) -> [u8; MIC_LENGTH] {
        let mut cbc_in = [0u8; BUF_SIZE];
        let cbc_len = format_cbc_mac_input(&mut cbc_in, nonce, auth_data, payload);
        let tag = cbc_mac(key, &cbc_in[..cbc_len]);
        let s0 = ctr(key, nonce, payload);
        core::array::from_fn(|i| tag[i] ^ s0[i])
    }

    fn decrypt_ccm(
        &self,
        key: &Key,
        nonce: &[u8; 13],
        auth_data: &[u8],
        payload: &mut [u8],
        mic: &[u8; MIC_LENGTH],
    ) -> Result<(), DecryptionError> {
        // Recover the plaintext and S0 first, then MAC the recovered plaintext
        let mut plaintext = [0u8; BUF_SIZE];
        let plaintext = &mut plaintext[..payload.len()];
        plaintext.copy_from_slice(payload);
        let s0 = ctr(key, nonce, plaintext);

        let mut cbc_in = [0u8; BUF_SIZE];
        let cbc_len = format_cbc_mac_input(&mut cbc_in, nonce, auth_data, plaintext);
        let tag = cbc_mac(key, &cbc_in[..cbc_len]);

        let expected_mic: [u8; MIC_LENGTH] = core::array::from_fn(|i| tag[i] ^ s0[i]);
        if !bool::from(expected_mic[..].ct_eq(mic)) {
            return Err(DecryptionError::InvalidMacTag);
        }
        payload.copy_from_slice(plaintext);
        Ok(())
    }
}

static BACKEND: IdfCrypto = IdfCrypto;

const fn round_up_16(n: usize) -> usize {
    n.div_ceil(16) * 16
}

/// CCM* counter block `A_i`: flags = L-1 = 1, then the nonce, then the 2-byte counter.
fn ctr_block(nonce: &[u8; 13], counter: u16) -> [u8; 16] {
    let mut block = [0u8; 16];
    block[0] = 1;
    block[1..14].copy_from_slice(nonce);
    block[14..16].copy_from_slice(&counter.to_be_bytes());
    block
}

/// Builds the CBC-MAC input `B0 || AAD-blocks || payload-blocks` into the zeroed `out`, so
/// the padding is implicit, and returns its length (a multiple of 16).
fn format_cbc_mac_input(out: &mut [u8], nonce: &[u8; 13], aad: &[u8], payload: &[u8]) -> usize {
    let adata = u8::from(!aad.is_empty());
    out[0] = (adata << 6) | (1 << 3) | 1; // Adata | (M-2)/2=1 | L-1=1
    out[1..14].copy_from_slice(nonce);
    out[14..16].copy_from_slice(&(payload.len() as u16).to_be_bytes());

    let mut pos = 16;
    if !aad.is_empty() {
        out[pos..pos + 2].copy_from_slice(&(aad.len() as u16).to_be_bytes());
        out[pos + 2..pos + 2 + aad.len()].copy_from_slice(aad);
        pos = round_up_16(pos + 2 + aad.len());
    }
    out[pos..pos + payload.len()].copy_from_slice(payload);
    round_up_16(pos + payload.len())
}

pub fn init() {
    crypto::install(&BACKEND);
}
