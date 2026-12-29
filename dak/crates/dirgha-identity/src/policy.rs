//! Deterministic posture policy manifest and evaluator.
//!
//! Every active posture check is declared in a human-readable
//! [`PolicyManifest`]: each [`Rule`] names its failed-check code, a
//! description, the integer predicate over evidence fields, and the status
//! effect. The evaluator sorts rules by id, fires every match, and returns
//! `non_compliant` if any fired rule (or missing evidence / invalid policy)
//! says so, else `degraded` if any says so, else `compliant`. No floats, wall
//! clock, RNG, network, or iteration-order dependence.

use crate::canonical::{canonical_json, sha256_hex};
use crate::schema::*;
use crate::sign::DigestSigner;
use serde::{Deserialize, Serialize};

pub const POLICY_SCHEMA: &str = "lokahi.posture/v1";
pub const DEFAULT_TTL_SECONDS: u64 = 300;
pub const MAX_TTL_SECONDS: u64 = 3600;

fn default_ttl_seconds() -> u64 {
    DEFAULT_TTL_SECONDS
}

/// Integer-valued evidence fields a rule predicate may reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceField {
    Tpm2Available,
    TpmAkDigestPresent,
    SecureBootEnabled,
    /// 1 = encrypted, 2 = not encrypted, absent = unknown.
    DiskEncryptionState,
    OsPatchAgeDays,
    FirewallEnabled,
    EdrRunning,
    ProxyActive,
    VpnActive,
    ListeningTcpCount,
    DnsResolverTrusted,
    NtpSkewMs,
    InputEventCount,
    InputWindowSeconds,
    IdentityHardwareBacked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Predicate {
    Cmp {
        field: EvidenceField,
        op: CheckOp,
        rhs: i64,
    },
    All(Vec<Predicate>),
    Any(Vec<Predicate>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: u32,
    pub code: FailedCheck,
    pub description: String,
    pub when: Predicate,
    pub effect: PostureStatus,
}

/// Human-readable enterprise posture policy manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyManifest {
    pub schema: String,
    pub revision: u64,
    pub description: String,
    #[serde(default = "default_ttl_seconds")]
    pub ttl_seconds: u64,
    /// Evidence fields that must be measured; a missing value fails closed.
    pub required: Vec<EvidenceField>,
    pub rules: Vec<Rule>,
}

impl PolicyManifest {
    pub fn sha256_hex(&self) -> String {
        canonical_json(self)
            .map(|json| sha256_hex(json.as_bytes()))
            .unwrap_or_default()
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema != POLICY_SCHEMA {
            return Err("unsupported policy schema");
        }
        if self.description.trim().is_empty() {
            return Err("policy description is required");
        }
        if self.ttl_seconds == 0 || self.ttl_seconds > MAX_TTL_SECONDS {
            return Err("ttl_seconds out of range");
        }
        if self.rules.is_empty() {
            return Err("policy declares no rules");
        }
        let mut ids: Vec<u32> = self.rules.iter().map(|rule| rule.id).collect();
        ids.sort_unstable();
        ids.dedup();
        if ids.len() != self.rules.len() {
            return Err("duplicate rule id");
        }
        for rule in &self.rules {
            if rule.description.trim().is_empty() {
                return Err("rule description is required");
            }
            if rule.effect == PostureStatus::Compliant {
                return Err("a failed check cannot have compliant effect");
            }
            if !predicate_well_formed(&rule.when) {
                return Err("rule predicate must not contain an empty All/Any");
            }
            let mut fields = Vec::new();
            collect_fields(&rule.when, &mut fields);
            if fields.iter().any(|field| !self.required.contains(field)) {
                return Err("rule references evidence not declared required");
            }
        }
        Ok(())
    }

    /// Baseline enterprise manifest: hardware-backed identity, encrypted
    /// disk, secure boot, current OS patch, firewall, EDR, no unexpected
    /// proxy or VPN, bounded listeners, trusted DNS, NTP skew within 500 ms,
    /// and recent human input liveness.
    pub fn enterprise_default() -> Self {
        use CheckOp::*;
        use EvidenceField::*;
        let cmp = |field: EvidenceField, op: CheckOp, rhs: i64| Predicate::Cmp { field, op, rhs };
        let rule = |id: u32,
                    code: FailedCheck,
                    description: &str,
                    when: Predicate,
                    effect: PostureStatus| Rule {
            id,
            code,
            description: description.to_string(),
            when,
            effect,
        };
        Self {
            schema: POLICY_SCHEMA.to_string(),
            revision: 1,
            description: "Dirgha enterprise baseline: hardware-backed identity, encrypted disk, secure boot, current OS patch, firewall, EDR, no unexpected proxy or VPN, bounded listeners, trusted DNS, NTP skew within 500 ms, recent human input liveness.".to_string(),
            ttl_seconds: DEFAULT_TTL_SECONDS,
            required: vec![
                Tpm2Available,
                TpmAkDigestPresent,
                SecureBootEnabled,
                DiskEncryptionState,
                OsPatchAgeDays,
                FirewallEnabled,
                EdrRunning,
                ProxyActive,
                VpnActive,
                ListeningTcpCount,
                DnsResolverTrusted,
                NtpSkewMs,
                InputEventCount,
                InputWindowSeconds,
                IdentityHardwareBacked,
            ],
            rules: vec![
                rule(1, FailedCheck::DiskUnencrypted, "Full-disk encryption (FileVault / BitLocker / LUKS) must be active.", cmp(DiskEncryptionState, Ne, 1), PostureStatus::NonCompliant),
                rule(2, FailedCheck::FirewallDisabled, "Host firewall must be enabled.", cmp(FirewallEnabled, Eq, 0), PostureStatus::NonCompliant),
                rule(3, FailedCheck::EdrNotRunning, "An EDR/AV process must be active.", cmp(EdrRunning, Eq, 0), PostureStatus::NonCompliant),
                rule(4, FailedCheck::OsPatchBelowMinimum, "OS patch level must be no older than 30 days.", cmp(OsPatchAgeDays, Gt, 30), PostureStatus::Degraded),
                rule(5, FailedCheck::ClockSkewHigh, "NTP clock skew must stay within 500 ms.", Predicate::Any(vec![cmp(NtpSkewMs, Gt, 500), cmp(NtpSkewMs, Lt, -500)]), PostureStatus::Degraded),
                rule(6, FailedCheck::ListeningPortsExceeded, "At most 32 local TCP listeners are permitted.", cmp(ListeningTcpCount, Gt, 32), PostureStatus::Degraded),
                rule(7, FailedCheck::DnsResolverDenied, "DNS resolver must be on the enterprise allowlist.", cmp(DnsResolverTrusted, Eq, 0), PostureStatus::NonCompliant),
                rule(8, FailedCheck::UnexpectedProxy, "No unexpected proxy may be active.", cmp(ProxyActive, Eq, 1), PostureStatus::NonCompliant),
                rule(9, FailedCheck::UnexpectedVpn, "No unexpected VPN may be active.", cmp(VpnActive, Eq, 1), PostureStatus::NonCompliant),
                rule(10, FailedCheck::InputLivenessStale, "At least one local input event must be observed in the liveness window.", cmp(InputEventCount, Lt, 1), PostureStatus::Degraded),
                rule(15, FailedCheck::HardwareKeyUnavailable, "Identity key must be hardware-backed with TPM 2.0 available and an AK digest present.", Predicate::Any(vec![cmp(Tpm2Available, Eq, 0), cmp(TpmAkDigestPresent, Eq, 0), cmp(IdentityHardwareBacked, Eq, 0)]), PostureStatus::NonCompliant),
                rule(19, FailedCheck::SecureBootDisabled, "UEFI secure boot must be enabled.", cmp(SecureBootEnabled, Eq, 0), PostureStatus::NonCompliant),
            ],
        }
    }
}

fn predicate_well_formed(predicate: &Predicate) -> bool {
    match predicate {
        Predicate::Cmp { .. } => true,
        Predicate::All(parts) | Predicate::Any(parts) => {
            !parts.is_empty() && parts.iter().all(predicate_well_formed)
        }
    }
}

fn collect_fields(predicate: &Predicate, out: &mut Vec<EvidenceField>) {
    match predicate {
        Predicate::Cmp { field, .. } => out.push(*field),
        Predicate::All(parts) | Predicate::Any(parts) => {
            for part in parts {
                collect_fields(part, out);
            }
        }
    }
}

fn flag(value: Option<bool>) -> Option<i64> {
    value.map(|inner| inner as i64)
}

fn count(value: Option<u32>) -> Option<i64> {
    value.map(|inner| inner as i64)
}

fn evidence_value(
    field: EvidenceField,
    evidence: &DevicePostureEvidence,
    identity: &Identity,
) -> Option<i64> {
    match field {
        EvidenceField::Tpm2Available => flag(evidence.hardware.tpm2_available),
        EvidenceField::TpmAkDigestPresent => Some(
            evidence
                .hardware
                .public_ak_digest
                .as_deref()
                .map(|digest| !digest.is_empty())
                .unwrap_or(false) as i64,
        ),
        EvidenceField::SecureBootEnabled => flag(evidence.hardware.secure_boot_enabled),
        EvidenceField::DiskEncryptionState => match evidence.hardware.disk_encryption {
            DiskEncryptionState::Encrypted => Some(1),
            DiskEncryptionState::NotEncrypted => Some(2),
            DiskEncryptionState::Unknown => None,
        },
        EvidenceField::OsPatchAgeDays => count(evidence.os_security.patch_age_days),
        EvidenceField::FirewallEnabled => flag(evidence.os_security.firewall_enabled),
        EvidenceField::EdrRunning => flag(evidence.os_security.edr_av_active),
        EvidenceField::ProxyActive => flag(evidence.network_hygiene.proxy_active),
        EvidenceField::VpnActive => flag(evidence.network_hygiene.vpn_active),
        EvidenceField::ListeningTcpCount => {
            count(evidence.network_hygiene.listening_local_ports_count)
        }
        EvidenceField::DnsResolverTrusted => flag(evidence.network_hygiene.dns_resolver_trusted),
        EvidenceField::NtpSkewMs => evidence.network_hygiene.ntp_clock_skew_ms,
        EvidenceField::InputEventCount => count(evidence.human_liveness.input_event_count),
        EvidenceField::InputWindowSeconds => Some(evidence.human_liveness.window_seconds as i64),
        EvidenceField::IdentityHardwareBacked => Some(identity.hardware_backed as i64),
    }
}

fn eval_predicate(
    predicate: &Predicate,
    evidence: &DevicePostureEvidence,
    identity: &Identity,
) -> Option<bool> {
    match predicate {
        Predicate::Cmp { field, op, rhs } => {
            let value = evidence_value(*field, evidence, identity)?;
            Some(match op {
                CheckOp::Eq => value == *rhs,
                CheckOp::Ne => value != *rhs,
                CheckOp::Gt => value > *rhs,
                CheckOp::Ge => value >= *rhs,
                CheckOp::Lt => value < *rhs,
                CheckOp::Le => value <= *rhs,
            })
        }
        Predicate::All(parts) => {
            let mut all = true;
            let mut missing = false;
            for part in parts {
                match eval_predicate(part, evidence, identity) {
                    Some(true) => {}
                    Some(false) => all = false,
                    None => missing = true,
                }
            }
            if missing {
                None
            } else {
                Some(all)
            }
        }
        Predicate::Any(parts) => {
            let mut any = false;
            let mut missing = false;
            for part in parts {
                match eval_predicate(part, evidence, identity) {
                    Some(true) => any = true,
                    Some(false) => {}
                    None => missing = true,
                }
            }
            if any {
                Some(true)
            } else if missing {
                None
            } else {
                Some(false)
            }
        }
    }
}

/// Evaluate a posture manifest against local evidence and sign the result.
/// Never returns an error: an invalid manifest or missing evidence produces a
/// signed `non_compliant` result with `POLICY_INVALID` / `EVIDENCE_UNAVAILABLE`.
pub fn evaluate_posture(
    manifest: &PolicyManifest,
    evidence: &DevicePostureEvidence,
    identity: &Identity,
    now_unix: u64,
    signer: &dyn DigestSigner,
) -> PostureAttestationResult {
    let policy_sha256 = manifest.sha256_hex();
    let mut failed: Vec<FailedCheck> = Vec::new();
    let mut status = PostureStatus::Compliant;
    if manifest.validate().is_err() {
        failed.push(FailedCheck::PolicyInvalid);
        status = PostureStatus::NonCompliant;
    } else {
        let mut evidence_missing = manifest
            .required
            .iter()
            .any(|field| evidence_value(*field, evidence, identity).is_none());
        let mut rules: Vec<&Rule> = manifest.rules.iter().collect();
        rules.sort_by_key(|rule| rule.id);
        for rule in rules {
            match eval_predicate(&rule.when, evidence, identity) {
                Some(true) => {
                    failed.push(rule.code);
                    if rule.effect == PostureStatus::NonCompliant {
                        status = PostureStatus::NonCompliant;
                    } else if rule.effect == PostureStatus::Degraded
                        && status == PostureStatus::Compliant
                    {
                        status = PostureStatus::Degraded;
                    }
                }
                Some(false) => {}
                None => evidence_missing = true,
            }
        }
        if evidence_missing {
            failed.push(FailedCheck::EvidenceUnavailable);
            status = PostureStatus::NonCompliant;
        }
    }
    failed.sort_by_key(|code| code.code());
    failed.dedup();
    let mut result = PostureAttestationResult {
        identity_id: identity.identity_id.clone(),
        policy_sha256,
        evaluated_at_unix: now_unix,
        ttl_seconds: manifest.ttl_seconds,
        status,
        failed_checks: failed,
        signature: Signature {
            algorithm: signer.algorithm(),
            key_id: signer.key_id().to_string(),
            value: String::new(),
        },
    };
    result.signature = signer.sign_digest(&result.signing_digest());
    result
}
