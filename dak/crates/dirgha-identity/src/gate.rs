//! Lokahi identity gate: fail-closed authorization for Avatar tool calls.
//!
//! The gate denies every tool call unless the parent Identity's latest
//! [`PostureAttestationResult`] is `compliant`, fresh, policy-pinned (when a
//! policy hash is required), and correctly signed; the Avatar delegation's
//! `parent_revocation_epoch` matches the Identity's current
//! `revocation_epoch`; the delegation is unexpired and correctly signed; and
//! the call fits inside the Avatar's scoped capabilities. Bumping one
//! Identity's `revocation_epoch` denies all N of its Avatars on the next call.

use crate::delegation::{
    mint_avatar_delegation, path_within, verify_avatar_delegation, AvatarDelegation, AvatarRequest,
    DelegationError,
};
use crate::schema::*;
use crate::sign::{DigestSigner, DigestVerifier};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateError {
    UnknownIdentity(String),
    DuplicateIdentity(String),
    InvalidIdentityId,
    AttestationSignatureInvalid,
    UnknownAvatar(String),
    AvatarAlreadyExists(String),
    EpochExhausted,
    Delegation(DelegationError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyReason {
    UnknownAvatar,
    UnknownIdentity,
    RevocationEpochMismatch { expected: u64, presented: u64 },
    AvatarExpired,
    PostureMissing,
    PostureNotCompliant(PostureStatus),
    PostureExpired,
    PostureSignatureInvalid,
    PolicyMismatch,
    DelegationSignatureInvalid,
    ToolNotAllowed,
    ActionClassNotAllowed,
    PathLeaseViolation,
    SpendEnvelopeExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    Allow,
    Deny(DenyReason),
}

impl GateDecision {
    pub fn is_allow(&self) -> bool {
        matches!(self, GateDecision::Allow)
    }
}

#[derive(Debug, Clone)]
pub struct ToolCall<'a> {
    pub avatar_id: &'a str,
    pub tool: &'a str,
    pub action_class: ActionClass,
    pub path: Option<&'a str>,
    pub path_access: PathAccess,
    pub spend_minor: u64,
    pub spend_currency: &'a str,
    pub tokens: u64,
}

impl<'a> ToolCall<'a> {
    pub fn new(avatar_id: &'a str, tool: &'a str, action_class: ActionClass) -> Self {
        Self {
            avatar_id,
            tool,
            action_class,
            path: None,
            path_access: PathAccess::Read,
            spend_minor: 0,
            spend_currency: "USD",
            tokens: 0,
        }
    }

    pub fn with_path(mut self, path: &'a str, access: PathAccess) -> Self {
        self.path = Some(path);
        self.path_access = access;
        self
    }

    pub fn with_spend(mut self, spend_minor: u64, currency: &'a str, tokens: u64) -> Self {
        self.spend_minor = spend_minor;
        self.spend_currency = currency;
        self.tokens = tokens;
        self
    }
}

fn access_covers(lease: PathAccess, requested: PathAccess) -> bool {
    lease == PathAccess::Write || requested == PathAccess::Read
}

#[derive(Default)]
pub struct IdentityGate {
    identities: HashMap<String, Identity>,
    verifiers: HashMap<String, Box<dyn DigestVerifier>>,
    attestations: HashMap<String, PostureAttestationResult>,
    avatars: HashMap<String, AvatarDelegation>,
    required_policy_sha256: Option<String>,
}

impl IdentityGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pin the gate to one posture policy hash; attestations under any other
    /// policy are denied.
    pub fn require_policy_sha256(&mut self, policy_sha256: impl Into<String>) {
        self.required_policy_sha256 = Some(policy_sha256.into());
    }

    pub fn register_identity(
        &mut self,
        identity: Identity,
        verifier: Box<dyn DigestVerifier>,
    ) -> Result<(), GateError> {
        if !crate::did::is_valid_did_key(&identity.identity_id) {
            return Err(GateError::InvalidIdentityId);
        }
        if self.identities.contains_key(&identity.identity_id) {
            return Err(GateError::DuplicateIdentity(identity.identity_id));
        }
        let identity_id = identity.identity_id.clone();
        self.identities.insert(identity_id.clone(), identity);
        self.verifiers.insert(identity_id, verifier);
        Ok(())
    }

    /// Store a signed posture result after verifying its signature.
    pub fn record_attestation(
        &mut self,
        result: PostureAttestationResult,
    ) -> Result<(), GateError> {
        let verifier = self
            .verifiers
            .get(&result.identity_id)
            .ok_or_else(|| GateError::UnknownIdentity(result.identity_id.clone()))?;
        if !result.verify_signature(verifier.as_ref()) {
            return Err(GateError::AttestationSignatureInvalid);
        }
        self.attestations.insert(result.identity_id.clone(), result);
        Ok(())
    }

    pub fn mint_avatar(
        &mut self,
        parent_identity_id: &str,
        request: AvatarRequest,
        now_unix: u64,
        signer: &dyn DigestSigner,
    ) -> Result<AvatarDelegation, GateError> {
        if self.avatars.contains_key(&request.avatar_id) {
            return Err(GateError::AvatarAlreadyExists(request.avatar_id));
        }
        let parent = self
            .identities
            .get(parent_identity_id)
            .ok_or_else(|| GateError::UnknownIdentity(parent_identity_id.to_string()))?;
        let delegation = mint_avatar_delegation(parent, request, now_unix, signer)
            .map_err(GateError::Delegation)?;
        self.avatars
            .insert(delegation.avatar_id.clone(), delegation.clone());
        Ok(delegation)
    }

    /// Cascading kill switch: bump the Identity's revocation epoch. Every
    /// Avatar minted under an older epoch is denied on its next call.
    pub fn revoke_identity(&mut self, identity_id: &str) -> Result<u64, GateError> {
        let Some(identity) = self.identities.get(identity_id) else {
            return Err(GateError::UnknownIdentity(identity_id.to_string()));
        };
        let Some(next) = identity.revocation_epoch.checked_add(1) else {
            self.avatars
                .retain(|_, avatar| avatar.parent_identity_id != identity_id);
            return Err(GateError::EpochExhausted);
        };
        if let Some(identity) = self.identities.get_mut(identity_id) {
            identity.revocation_epoch = next;
        }
        Ok(next)
    }

    pub fn revoke_avatar(&mut self, avatar_id: &str) -> bool {
        self.avatars.remove(avatar_id).is_some()
    }

    pub fn identity(&self, identity_id: &str) -> Option<&Identity> {
        self.identities.get(identity_id)
    }

    pub fn attestation(&self, identity_id: &str) -> Option<&PostureAttestationResult> {
        self.attestations.get(identity_id)
    }

    pub fn avatar(&self, avatar_id: &str) -> Option<&AvatarDelegation> {
        self.avatars.get(avatar_id)
    }

    pub fn active_avatar_count(&self, identity_id: &str) -> usize {
        self.avatars
            .values()
            .filter(|avatar| avatar.parent_identity_id == identity_id)
            .count()
    }

    /// Fail-closed authorization for one Avatar tool call.
    pub fn authorize(&self, call: &ToolCall<'_>, now_unix: u64) -> GateDecision {
        let Some(avatar) = self.avatars.get(call.avatar_id) else {
            return GateDecision::Deny(DenyReason::UnknownAvatar);
        };
        let Some(identity) = self.identities.get(&avatar.parent_identity_id) else {
            return GateDecision::Deny(DenyReason::UnknownIdentity);
        };
        if avatar.parent_revocation_epoch != identity.revocation_epoch {
            return GateDecision::Deny(DenyReason::RevocationEpochMismatch {
                expected: identity.revocation_epoch,
                presented: avatar.parent_revocation_epoch,
            });
        }
        if now_unix >= avatar.expires_at {
            return GateDecision::Deny(DenyReason::AvatarExpired);
        }
        let Some(attestation) = self.attestations.get(&identity.identity_id) else {
            return GateDecision::Deny(DenyReason::PostureMissing);
        };
        if attestation.status != PostureStatus::Compliant {
            return GateDecision::Deny(DenyReason::PostureNotCompliant(attestation.status));
        }
        if !attestation.is_fresh(now_unix) {
            return GateDecision::Deny(DenyReason::PostureExpired);
        }
        if let Some(required) = &self.required_policy_sha256 {
            if &attestation.policy_sha256 != required {
                return GateDecision::Deny(DenyReason::PolicyMismatch);
            }
        }
        let Some(verifier) = self.verifiers.get(&identity.identity_id) else {
            return GateDecision::Deny(DenyReason::PostureSignatureInvalid);
        };
        if attestation.identity_id != identity.identity_id
            || !attestation.verify_signature(verifier.as_ref())
        {
            return GateDecision::Deny(DenyReason::PostureSignatureInvalid);
        }
        if !verify_avatar_delegation(avatar, verifier.as_ref()) {
            return GateDecision::Deny(DenyReason::DelegationSignatureInvalid);
        }
        let scoped = &avatar.scoped_capabilities;
        if !scoped.tool_allowlist.iter().any(|tool| tool == call.tool) {
            return GateDecision::Deny(DenyReason::ToolNotAllowed);
        }
        if !scoped.action_classes.contains(&call.action_class) {
            return GateDecision::Deny(DenyReason::ActionClassNotAllowed);
        }
        let needs_lease = matches!(
            call.action_class,
            ActionClass::WriteReversible | ActionClass::WriteIrreversible
        );
        if needs_lease && call.path.is_none() {
            return GateDecision::Deny(DenyReason::PathLeaseViolation);
        }
        if let Some(path) = call.path {
            let covered = scoped.path_leases.iter().any(|lease| {
                path_within(path, &lease.path_prefix)
                    && access_covers(lease.access, call.path_access)
            });
            if !covered {
                return GateDecision::Deny(DenyReason::PathLeaseViolation);
            }
        }
        let envelope = &scoped.spend_envelope;
        if call.spend_minor > envelope.max_spend_minor
            || call.tokens > envelope.max_tokens
            || (call.spend_minor > 0 && call.spend_currency != envelope.currency)
        {
            return GateDecision::Deny(DenyReason::SpendEnvelopeExceeded);
        }
        GateDecision::Allow
    }
}
