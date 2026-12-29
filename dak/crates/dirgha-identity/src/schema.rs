//! Core `dirgha-identity` schemas: [`Identity`] (root principal),
//! [`DevicePostureEvidence`] (local-only evidence, never serialized
//! outbound), and [`PostureAttestationResult`] (signed local verifier
//! output). `AvatarDelegation` lands in a follow-up pull request.

use crate::canonical::{canonical_json, hex};
use crate::sign::DigestVerifier;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const POSTURE_RESULT_DOMAIN: &[u8] = b"dirgha/posture-result/v1\0";

// ---------- 1. Identity (root principal) ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalType {
    HumanOperator,
    CiRunner,
    ServiceNode,
}

/// Lokahi action classes, matching the `dak-facts` tool classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionClass {
    Read,
    WriteReversible,
    WriteIrreversible,
    Money,
    Egress,
    CodeExec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathAccess {
    Read,
    Write,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathLease {
    pub path_prefix: String,
    pub access: PathAccess,
}

/// Abundance spend cap plus LLM token budget over a rolling window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendEnvelope {
    pub currency: String,
    pub max_spend_minor: u64,
    pub max_tokens: u64,
    pub window_seconds: u64,
}

/// Maximum capabilities a principal may ever exercise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityCeiling {
    pub action_classes: Vec<ActionClass>,
    pub path_leases: Vec<PathLease>,
    pub tool_allowlist: Vec<String>,
    pub spend_cap: SpendEnvelope,
}

/// Root principal: one human operator, CI runner, or service node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    /// `did:key` derived from the hardware-backed key (TPM 2.0 AK / Secure
    /// Enclave / CNG persisted key), or from the software fallback key.
    pub identity_id: String,
    pub org_id: String,
    pub tenant_id: String,
    pub principal_type: PrincipalType,
    pub capability_ceiling: CapabilityCeiling,
    /// Monotonic counter; bumping it invalidates every outstanding Avatar.
    pub revocation_epoch: u64,
    /// True only when the identity key is held by hardware; the software
    /// keystore fallback sets this to false.
    pub hardware_backed: bool,
}

// ---------- 2. DevicePostureEvidence (local only) ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskEncryptionState {
    Encrypted,
    NotEncrypted,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsFamily {
    Linux,
    Macos,
    Windows,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwarePosture {
    pub tpm2_available: Option<bool>,
    /// SHA-256 hex digest of the public AK area; never a serial number.
    pub public_ak_digest: Option<String>,
    pub secure_boot_enabled: Option<bool>,
    pub disk_encryption: DiskEncryptionState,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsSecurityPosture {
    pub os_family: OsFamily,
    pub os_version: String,
    pub patch_level: String,
    pub patch_age_days: Option<u32>,
    pub firewall_enabled: Option<bool>,
    pub edr_av_active: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkHygiene {
    pub proxy_active: Option<bool>,
    pub vpn_active: Option<bool>,
    /// Count only — never the open port list.
    pub listening_local_ports_count: Option<u32>,
    pub dns_resolver_trusted: Option<bool>,
    pub ntp_clock_skew_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanLiveness {
    /// Short-window input event count only — zero keystroke content.
    pub input_event_count: Option<u32>,
    pub window_seconds: u32,
}

/// Raw device posture evidence, collected locally by `dirgha-attest` and
/// evaluated inside the local Lokahi Wasm verifier. It intentionally does
/// **not** implement `Serialize`: the only outbound artifact is the signed
/// [`PostureAttestationResult`] (enum codes and hashes only).
///
/// ```compile_fail
/// let evidence: dirgha_identity::DevicePostureEvidence = serde_json::from_str("{}").unwrap();
/// let _ = serde_json::to_string(&evidence);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePostureEvidence {
    pub hardware: HardwarePosture,
    pub os_security: OsSecurityPosture,
    pub network_hygiene: NetworkHygiene,
    pub human_liveness: HumanLiveness,
}

// ---------- 3. PostureAttestationResult ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostureStatus {
    Compliant,
    Degraded,
    NonCompliant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureAlgorithm {
    Ed25519,
    EcdsaP256Sha256,
    SoftwareHmacSha256,
}

/// Signature over a canonical digest. `value` is lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub algorithm: SignatureAlgorithm,
    pub key_id: String,
    pub value: String,
}

/// Stable wire codes: SCREAMING names and fixed numeric discriminants.
/// Append future codes, never renumber.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FailedCheck {
    DiskUnencrypted = 1,
    FirewallDisabled = 2,
    EdrNotRunning = 3,
    OsPatchBelowMinimum = 4,
    ClockSkewHigh = 5,
    ListeningPortsExceeded = 6,
    DnsResolverDenied = 7,
    UnexpectedProxy = 8,
    UnexpectedVpn = 9,
    InputLivenessStale = 10,
    InputLivenessUnavailable = 11,
    TpmQuoteInvalid = 12,
    PcrMismatch = 13,
    PcrUnavailable = 14,
    HardwareKeyUnavailable = 15,
    EvidenceUnavailable = 16,
    NtpUnavailable = 17,
    PolicyInvalid = 18,
    SecureBootDisabled = 19,
}

impl FailedCheck {
    pub const ALL: [FailedCheck; 19] = [
        Self::DiskUnencrypted,
        Self::FirewallDisabled,
        Self::EdrNotRunning,
        Self::OsPatchBelowMinimum,
        Self::ClockSkewHigh,
        Self::ListeningPortsExceeded,
        Self::DnsResolverDenied,
        Self::UnexpectedProxy,
        Self::UnexpectedVpn,
        Self::InputLivenessStale,
        Self::InputLivenessUnavailable,
        Self::TpmQuoteInvalid,
        Self::PcrMismatch,
        Self::PcrUnavailable,
        Self::HardwareKeyUnavailable,
        Self::EvidenceUnavailable,
        Self::NtpUnavailable,
        Self::PolicyInvalid,
        Self::SecureBootDisabled,
    ];

    pub fn code(self) -> u16 {
        self as u16
    }

    pub fn from_code(code: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|check| check.code() == code)
    }
}

/// Output of the local Lokahi Wasm verifier. Carries enum codes and hashes
/// only: zero raw PII, hostnames, IP addresses, port lists, or serials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostureAttestationResult {
    pub identity_id: String,
    pub policy_sha256: String,
    pub evaluated_at_unix: u64,
    pub ttl_seconds: u64,
    pub status: PostureStatus,
    pub failed_checks: Vec<FailedCheck>,
    pub signature: Signature,
}

#[derive(Serialize)]
struct PostureResultBody<'a> {
    identity_id: &'a str,
    policy_sha256: &'a str,
    evaluated_at_unix: u64,
    ttl_seconds: u64,
    status: PostureStatus,
    failed_checks: &'a [FailedCheck],
}

impl PostureAttestationResult {
    /// `SHA256("dirgha/posture-result/v1\0" || JCS(result without signature))`.
    pub fn signing_digest(&self) -> [u8; 32] {
        let body = PostureResultBody {
            identity_id: &self.identity_id,
            policy_sha256: &self.policy_sha256,
            evaluated_at_unix: self.evaluated_at_unix,
            ttl_seconds: self.ttl_seconds,
            status: self.status,
            failed_checks: &self.failed_checks,
        };
        let json = canonical_json(&body).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(POSTURE_RESULT_DOMAIN);
        hasher.update(json.as_bytes());
        hasher.finalize().into()
    }

    pub fn signing_digest_hex(&self) -> String {
        hex(&self.signing_digest())
    }

    /// Fresh while `evaluated_at_unix <= now <= evaluated_at_unix + ttl_seconds`
    /// and the TTL is non-zero. A clock that moved backwards fails closed.
    pub fn is_fresh(&self, now_unix: u64) -> bool {
        self.ttl_seconds > 0
            && now_unix >= self.evaluated_at_unix
            && now_unix <= self.evaluated_at_unix.saturating_add(self.ttl_seconds)
    }

    pub fn verify_signature(&self, verifier: &dyn DigestVerifier) -> bool {
        verifier.verify_digest(&self.signing_digest(), &self.signature)
    }
}
