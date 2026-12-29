//! `dirgha-identity` — local-first Zero Trust identity, device posture
//! appraisal, and 1 Identity -> N Avatar delegation for Lokahi.
//!
//! Four schemas: [`Identity`] (root principal), [`DevicePostureEvidence`]
//! (collected locally by `dirgha-attest`, never serialized outbound),
//! [`PostureAttestationResult`] (output of the local Wasm verifier), and
//! [`AvatarDelegation`] (1 Identity -> N ephemeral Avatars).
//!
//! The posture evaluator is deterministic: policy manifest -> rules ->
//! status + failed_checks. Integers only: no floats, wall clock, RNG, or
//! network. It builds for `wasm32-unknown-unknown` without wasm-bindgen.
//! [`IdentityGate`] fails closed: a non-compliant, degraded, expired, or
//! tampered posture result, or a bumped `revocation_epoch`, denies every
//! Avatar tool call.

pub mod canonical;
pub mod delegation;
pub mod did;
pub mod gate;
pub mod policy;
pub mod schema;
pub mod sign;
pub mod wasm;

pub use canonical::{canonical_json, sha256_hex};
pub use delegation::{
    mint_avatar_delegation, path_within, validate_scoped_capabilities, verify_avatar_delegation,
    AvatarDelegation, AvatarRequest, DelegationError, ScopedCapabilities, MAX_AVATAR_TTL_SECONDS,
};
pub use did::{did_key_from_ed25519_pubkey, is_valid_did_key};
pub use gate::{DenyReason, GateDecision, GateError, IdentityGate, ToolCall};
pub use policy::{
    evaluate_posture, CheckOp, EvidenceField, PolicyManifest, Predicate, Rule, DEFAULT_TTL_SECONDS,
    MAX_TTL_SECONDS, POLICY_SCHEMA,
};
pub use schema::*;
pub use sign::{DigestSigner, DigestVerifier, SoftwareKeystore};
pub use wasm::evaluate_request_json;
