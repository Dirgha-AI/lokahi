//! `dirgha-identity` — local-first Zero Trust identity, device posture
//! appraisal, and 1 Identity -> N Avatar delegation for Lokahi.
//!
//! Schemas: [`Identity`] (root principal), [`DevicePostureEvidence`]
//! (collected locally by `dirgha-attest`, never serialized outbound), and
//! [`PostureAttestationResult`] (output of the local Wasm verifier).
//! [`PolicyManifest`] declares every active posture check; [`evaluate_posture`]
//! maps manifest -> rules -> status + failed_checks deterministically.
//! `AvatarDelegation`, the Wasm ABI, and the identity gate land in the
//! follow-up pull requests of the same work order.

pub mod canonical;
pub mod did;
pub mod policy;
pub mod schema;
pub mod sign;

pub use canonical::{canonical_json, sha256_hex};
pub use did::{did_key_from_ed25519_pubkey, is_valid_did_key};
pub use policy::{
    evaluate_posture, CheckOp, EvidenceField, PolicyManifest, Predicate, Rule, DEFAULT_TTL_SECONDS,
    MAX_TTL_SECONDS, POLICY_SCHEMA,
};
pub use schema::*;
pub use sign::{DigestSigner, DigestVerifier, SoftwareKeystore};
