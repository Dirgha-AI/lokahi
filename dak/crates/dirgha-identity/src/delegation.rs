//! 1 Identity -> N Avatar delegation: [`AvatarDelegation`] schema, minting,
//! verification, and strict capability attenuation.

use crate::canonical::canonical_json;
use crate::did::is_valid_did_key;
use crate::schema::*;
use crate::sign::{DigestSigner, DigestVerifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const AVATAR_DELEGATION_DOMAIN: &[u8] = b"dirgha/avatar-delegation/v1\0";

/// Maximum lifetime of an ephemeral Avatar delegation.
pub const MAX_AVATAR_TTL_SECONDS: u64 = 3600;

/// Strict subset of the parent [`CapabilityCeiling`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedCapabilities {
    pub action_classes: Vec<ActionClass>,
    pub path_leases: Vec<PathLease>,
    pub tool_allowlist: Vec<String>,
    pub spend_envelope: SpendEnvelope,
}

/// Short-lived delegation token for one ephemeral Avatar (`did:key`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AvatarDelegation {
    pub avatar_id: String,
    pub parent_identity_id: String,
    pub scoped_capabilities: ScopedCapabilities,
    /// Unix seconds; the delegation is expired at `now >= expires_at`.
    pub expires_at: u64,
    pub parent_revocation_epoch: u64,
    pub signature: Signature,
}

#[derive(Serialize)]
struct AvatarDelegationBody<'a> {
    avatar_id: &'a str,
    parent_identity_id: &'a str,
    scoped_capabilities: &'a ScopedCapabilities,
    expires_at: u64,
    parent_revocation_epoch: u64,
}

impl AvatarDelegation {
    /// `SHA256("dirgha/avatar-delegation/v1\0" || JCS(delegation without signature))`.
    pub fn signing_digest(&self) -> [u8; 32] {
        let body = AvatarDelegationBody {
            avatar_id: &self.avatar_id,
            parent_identity_id: &self.parent_identity_id,
            scoped_capabilities: &self.scoped_capabilities,
            expires_at: self.expires_at,
            parent_revocation_epoch: self.parent_revocation_epoch,
        };
        let json = canonical_json(&body).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(AVATAR_DELEGATION_DOMAIN);
        hasher.update(json.as_bytes());
        hasher.finalize().into()
    }

    pub fn verify_signature(&self, verifier: &dyn DigestVerifier) -> bool {
        verifier.verify_digest(&self.signing_digest(), &self.signature)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvatarRequest {
    pub avatar_id: String,
    pub scoped_capabilities: ScopedCapabilities,
    pub expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelegationError {
    UnknownIdentity(String),
    InvalidAvatarId,
    AvatarIdMatchesParent,
    ExpiryNotInFuture,
    ExpiryTooFar,
    SignerKeyMismatch,
    CapabilityEscalation(String),
}

/// True when `child` is `parent` or sits beneath it on a path boundary.
/// Parent traversal (`..`) is never within any lease.
pub fn path_within(child: &str, parent: &str) -> bool {
    if child.is_empty() || parent.is_empty() {
        return false;
    }
    if child.split('/').any(|part| part == "..") || parent.split('/').any(|part| part == "..") {
        return false;
    }
    if child == parent {
        return true;
    }
    let base = parent.trim_end_matches('/');
    if base.is_empty() {
        return child.starts_with('/');
    }
    child
        .strip_prefix(base)
        .map(|rest| rest.starts_with('/'))
        .unwrap_or(false)
}

fn lease_within(child: &PathLease, parent: &PathLease) -> bool {
    if !path_within(&child.path_prefix, &parent.path_prefix) {
        return false;
    }
    !(child.access == PathAccess::Write && parent.access == PathAccess::Read)
}

/// Reject any capability that exceeds the parent's ceiling.
pub fn validate_scoped_capabilities(
    parent: &CapabilityCeiling,
    scoped: &ScopedCapabilities,
) -> Result<(), DelegationError> {
    for class in &scoped.action_classes {
        if !parent.action_classes.contains(class) {
            return Err(DelegationError::CapabilityEscalation(format!(
                "action class {class:?} exceeds parent ceiling"
            )));
        }
    }
    for tool in &scoped.tool_allowlist {
        if !parent.tool_allowlist.contains(tool) {
            return Err(DelegationError::CapabilityEscalation(format!(
                "tool {tool:?} exceeds parent ceiling"
            )));
        }
    }
    for lease in &scoped.path_leases {
        if !parent.path_leases.iter().any(|p| lease_within(lease, p)) {
            return Err(DelegationError::CapabilityEscalation(format!(
                "path lease {:?} exceeds parent ceiling",
                lease.path_prefix
            )));
        }
    }
    let cap = &parent.spend_cap;
    let env = &scoped.spend_envelope;
    if env.currency != cap.currency
        || env.max_spend_minor > cap.max_spend_minor
        || env.max_tokens > cap.max_tokens
        || env.window_seconds > cap.window_seconds
    {
        return Err(DelegationError::CapabilityEscalation(
            "spend envelope exceeds parent ceiling".to_string(),
        ));
    }
    Ok(())
}

/// Mint a signed, attenuated delegation token for one ephemeral Avatar.
pub fn mint_avatar_delegation(
    parent: &Identity,
    request: AvatarRequest,
    now_unix: u64,
    signer: &dyn DigestSigner,
) -> Result<AvatarDelegation, DelegationError> {
    if !is_valid_did_key(&request.avatar_id) {
        return Err(DelegationError::InvalidAvatarId);
    }
    if request.avatar_id == parent.identity_id {
        return Err(DelegationError::AvatarIdMatchesParent);
    }
    if signer.key_id() != parent.identity_id {
        return Err(DelegationError::SignerKeyMismatch);
    }
    if request.expires_at <= now_unix {
        return Err(DelegationError::ExpiryNotInFuture);
    }
    if request.expires_at - now_unix > MAX_AVATAR_TTL_SECONDS {
        return Err(DelegationError::ExpiryTooFar);
    }
    validate_scoped_capabilities(&parent.capability_ceiling, &request.scoped_capabilities)?;
    let mut delegation = AvatarDelegation {
        avatar_id: request.avatar_id,
        parent_identity_id: parent.identity_id.clone(),
        scoped_capabilities: request.scoped_capabilities,
        expires_at: request.expires_at,
        parent_revocation_epoch: parent.revocation_epoch,
        signature: Signature {
            algorithm: signer.algorithm(),
            key_id: signer.key_id().to_string(),
            value: String::new(),
        },
    };
    delegation.signature = signer.sign_digest(&delegation.signing_digest());
    Ok(delegation)
}

/// Verify the Avatar id shape and the parent Identity's signature.
pub fn verify_avatar_delegation(
    delegation: &AvatarDelegation,
    verifier: &dyn DigestVerifier,
) -> bool {
    is_valid_did_key(&delegation.avatar_id)
        && delegation.signature.key_id == delegation.parent_identity_id
        && delegation.verify_signature(verifier)
}
