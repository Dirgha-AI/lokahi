//! Signature envelope, digest signing traits, and the software keystore
//! fallback.
//!
//! Hardware-backed Ed25519 / ECDSA-P256 signing (TPM 2.0 AK, Windows CNG
//! persisted key, macOS Secure Enclave) plugs in through [`DigestSigner`] and
//! [`DigestVerifier`]; the collector that owns those keys ships in Phase 4.
//! [`SoftwareKeystore`] is the explicit fallback: HMAC-SHA256 over the
//! canonical digest, labelled [`SignatureAlgorithm::SoftwareHmacSha256`] and
//! paired with `Identity.hardware_backed = false`.

use crate::canonical::{from_hex, hex};
use crate::schema::{Signature, SignatureAlgorithm};
use sha2::{Digest, Sha256};

pub trait DigestSigner {
    fn key_id(&self) -> &str;
    fn algorithm(&self) -> SignatureAlgorithm;
    fn sign_digest(&self, digest: &[u8; 32]) -> Signature;
}

pub trait DigestVerifier {
    fn verify_digest(&self, digest: &[u8; 32], signature: &Signature) -> bool;
}

#[derive(Clone)]
pub struct SoftwareKeystore {
    key_id: String,
    key: [u8; 32],
}

impl SoftwareKeystore {
    pub fn from_seed(key_id: impl Into<String>, seed: &[u8]) -> Self {
        let key: [u8; 32] = Sha256::digest(seed).into();
        Self {
            key_id: key_id.into(),
            key,
        }
    }

    pub fn from_key_hex(key_id: impl Into<String>, key_hex: &str) -> Result<Self, String> {
        let bytes = from_hex(key_hex)?;
        let key: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "software key must be 32 bytes".to_string())?;
        Ok(Self {
            key_id: key_id.into(),
            key,
        })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    fn mac(&self, digest: &[u8; 32]) -> [u8; 32] {
        hmac_sha256(&self.key, digest)
    }
}

impl DigestSigner for SoftwareKeystore {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::SoftwareHmacSha256
    }

    fn sign_digest(&self, digest: &[u8; 32]) -> Signature {
        Signature {
            algorithm: self.algorithm(),
            key_id: self.key_id.clone(),
            value: hex(&self.mac(digest)),
        }
    }
}

impl DigestVerifier for SoftwareKeystore {
    fn verify_digest(&self, digest: &[u8; 32], signature: &Signature) -> bool {
        if signature.algorithm != SignatureAlgorithm::SoftwareHmacSha256
            || signature.key_id != self.key_id
        {
            return false;
        }
        match from_hex(&signature.value) {
            Ok(bytes) if bytes.len() == 32 => constant_time_eq(&bytes, &self.mac(digest)),
            _ => false,
        }
    }
}

fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    let mut inner_pad = [0x36u8; 64];
    let mut outer_pad = [0x5cu8; 64];
    for (index, byte) in key.iter().enumerate() {
        inner_pad[index] ^= byte;
        outer_pad[index] ^= byte;
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner);
    outer.finalize().into()
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}
