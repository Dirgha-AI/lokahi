//! `did:key` encoding for Ed25519 public keys: multibase base58btc (`z`) of
//! the unsigned-varint multicodec `ed25519-pub` (`0xed 0x01`) followed by the
//! raw 32-byte public key, per the W3C did:key method.

const BASE58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const ED25519_PUB_MULTICODEC: [u8; 2] = [0xed, 0x01];

pub fn did_key_from_ed25519_pubkey(pubkey: &[u8; 32]) -> String {
    let mut bytes = Vec::with_capacity(34);
    bytes.extend_from_slice(&ED25519_PUB_MULTICODEC);
    bytes.extend_from_slice(pubkey);
    format!("did:key:z{}", base58btc_encode(&bytes))
}

pub fn is_valid_did_key(value: &str) -> bool {
    let Some(encoded) = value.strip_prefix("did:key:z") else {
        return false;
    };
    match base58btc_decode(encoded) {
        Some(bytes) => bytes.len() == 34 && bytes[..2] == ED25519_PUB_MULTICODEC,
        None => false,
    }
}

fn base58btc_encode(bytes: &[u8]) -> String {
    let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
    let mut digits: Vec<u8> = Vec::new();
    for &byte in bytes {
        let mut carry = byte as u32;
        for digit in digits.iter_mut() {
            carry += (*digit as u32) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    for _ in 0..zeros {
        out.push('1');
    }
    for digit in digits.iter().rev() {
        out.push(BASE58[*digit as usize] as char);
    }
    out
}

fn base58btc_decode(text: &str) -> Option<Vec<u8>> {
    let mut bytes: Vec<u8> = Vec::new();
    let mut zeros = 0usize;
    let mut leading = true;
    for ch in text.chars() {
        let value = BASE58.iter().position(|c| *c == ch as u8)? as u32;
        if leading && value == 0 {
            zeros += 1;
            continue;
        }
        leading = false;
        let mut carry = value;
        for byte in bytes.iter_mut() {
            carry += (*byte as u32) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; zeros];
    out.extend(bytes.iter().rev());
    Some(out)
}
