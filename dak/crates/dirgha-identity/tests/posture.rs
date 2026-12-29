use dirgha_identity::*;
use serde_json::{json, Value};

const NOW: u64 = 1_800_000_000;

fn parent_did() -> String {
    did_key_from_ed25519_pubkey(&[7u8; 32])
}

fn identity() -> Identity {
    Identity {
        identity_id: parent_did(),
        org_id: "org-dirgha".to_string(),
        tenant_id: "tenant-1".to_string(),
        principal_type: PrincipalType::HumanOperator,
        capability_ceiling: CapabilityCeiling {
            action_classes: vec![ActionClass::Read],
            path_leases: vec![],
            tool_allowlist: vec![],
            spend_cap: SpendEnvelope {
                currency: "USD".to_string(),
                max_spend_minor: 0,
                max_tokens: 0,
                window_seconds: 0,
            },
        },
        revocation_epoch: 0,
        hardware_backed: true,
    }
}

fn signer() -> SoftwareKeystore {
    SoftwareKeystore::from_seed(parent_did(), b"posture-test-seed")
}

fn good_evidence_json() -> Value {
    json!({
        "hardware": {"tpm2_available": true, "public_ak_digest": "ab".repeat(32), "secure_boot_enabled": true, "disk_encryption": "encrypted"},
        "os_security": {"os_family": "linux", "os_version": "6.8.0", "patch_level": "2026-12", "patch_age_days": 4, "firewall_enabled": true, "edr_av_active": true},
        "network_hygiene": {"proxy_active": false, "vpn_active": false, "listening_local_ports_count": 3, "dns_resolver_trusted": true, "ntp_clock_skew_ms": 12},
        "human_liveness": {"input_event_count": 42, "window_seconds": 60}
    })
}

fn good_evidence() -> DevicePostureEvidence {
    serde_json::from_value(good_evidence_json()).unwrap()
}

fn evaluate(
    manifest: &PolicyManifest,
    evidence: &DevicePostureEvidence,
) -> PostureAttestationResult {
    evaluate_posture(manifest, evidence, &identity(), NOW, &signer())
}

fn assert_invalid(manifest: &PolicyManifest) {
    assert!(manifest.validate().is_err());
    let result = evaluate(manifest, &good_evidence());
    assert_eq!(result.status, PostureStatus::NonCompliant);
    assert_eq!(result.failed_checks, vec![FailedCheck::PolicyInvalid]);
}

#[test]
fn evidence_deserializes_locally() {
    let evidence = good_evidence();
    assert_eq!(
        evidence.hardware.disk_encryption,
        DiskEncryptionState::Encrypted
    );
    assert_eq!(evidence.os_security.os_family, OsFamily::Linux);
    assert_eq!(
        evidence.network_hygiene.listening_local_ports_count,
        Some(3)
    );
    assert_eq!(evidence.human_liveness.input_event_count, Some(42));
}

#[test]
fn compliant_path() {
    let manifest = PolicyManifest::enterprise_default();
    let result = evaluate(&manifest, &good_evidence());
    assert_eq!(result.status, PostureStatus::Compliant);
    assert!(result.failed_checks.is_empty());
    assert_eq!(result.identity_id, parent_did());
    assert_eq!(result.policy_sha256, manifest.sha256_hex());
    assert_eq!(result.evaluated_at_unix, NOW);
    assert_eq!(result.ttl_seconds, 300);
    assert!(result.verify_signature(&signer()));
    assert!(result.is_fresh(NOW));
    assert!(result.is_fresh(NOW + 300));
    assert!(!result.is_fresh(NOW + 301));
}

#[test]
fn degraded_paths() {
    let manifest = PolicyManifest::enterprise_default();
    for skew in [900, -900] {
        let mut evidence = good_evidence();
        evidence.network_hygiene.ntp_clock_skew_ms = Some(skew);
        let result = evaluate(&manifest, &evidence);
        assert_eq!(result.status, PostureStatus::Degraded);
        assert_eq!(result.failed_checks, vec![FailedCheck::ClockSkewHigh]);
    }
    let mut evidence = good_evidence();
    evidence.os_security.patch_age_days = Some(45);
    evidence.network_hygiene.listening_local_ports_count = Some(64);
    evidence.human_liveness.input_event_count = Some(0);
    let result = evaluate(&manifest, &evidence);
    assert_eq!(result.status, PostureStatus::Degraded);
    assert_eq!(
        result.failed_checks,
        vec![
            FailedCheck::OsPatchBelowMinimum,
            FailedCheck::ListeningPortsExceeded,
            FailedCheck::InputLivenessStale
        ]
    );
    assert!(result.verify_signature(&signer()));
}

#[test]
fn non_compliant_paths() {
    let manifest = PolicyManifest::enterprise_default();

    let mut evidence = good_evidence();
    evidence.hardware.disk_encryption = DiskEncryptionState::NotEncrypted;
    let result = evaluate(&manifest, &evidence);
    assert_eq!(result.status, PostureStatus::NonCompliant);
    assert_eq!(result.failed_checks, vec![FailedCheck::DiskUnencrypted]);

    let mut evidence = good_evidence();
    evidence.os_security.firewall_enabled = Some(false);
    evidence.os_security.edr_av_active = Some(false);
    evidence.network_hygiene.proxy_active = Some(true);
    evidence.network_hygiene.vpn_active = Some(true);
    evidence.network_hygiene.dns_resolver_trusted = Some(false);
    let result = evaluate(&manifest, &evidence);
    assert_eq!(result.status, PostureStatus::NonCompliant);
    assert_eq!(
        result.failed_checks,
        vec![
            FailedCheck::FirewallDisabled,
            FailedCheck::EdrNotRunning,
            FailedCheck::DnsResolverDenied,
            FailedCheck::UnexpectedProxy,
            FailedCheck::UnexpectedVpn
        ]
    );

    let mut evidence = good_evidence();
    evidence.hardware.tpm2_available = Some(false);
    evidence.hardware.public_ak_digest = None;
    evidence.hardware.secure_boot_enabled = Some(false);
    let result = evaluate(&manifest, &evidence);
    assert_eq!(result.status, PostureStatus::NonCompliant);
    assert_eq!(
        result.failed_checks,
        vec![
            FailedCheck::HardwareKeyUnavailable,
            FailedCheck::SecureBootDisabled
        ]
    );

    let mut weak_identity = identity();
    weak_identity.hardware_backed = false;
    let result = evaluate_posture(&manifest, &good_evidence(), &weak_identity, NOW, &signer());
    assert_eq!(result.status, PostureStatus::NonCompliant);
    assert_eq!(
        result.failed_checks,
        vec![FailedCheck::HardwareKeyUnavailable]
    );
}

#[test]
fn missing_evidence_fails_closed() {
    let manifest = PolicyManifest::enterprise_default();
    let mut disk = good_evidence();
    disk.hardware.disk_encryption = DiskEncryptionState::Unknown;
    let mut network = good_evidence();
    network.network_hygiene.ntp_clock_skew_ms = None;
    network.os_security.firewall_enabled = None;
    network.human_liveness.input_event_count = None;
    for evidence in [disk, network] {
        let result = evaluate(&manifest, &evidence);
        assert_eq!(result.status, PostureStatus::NonCompliant);
        assert_eq!(result.failed_checks, vec![FailedCheck::EvidenceUnavailable]);
    }
}

#[test]
fn invalid_manifest_fails_closed() {
    let base = PolicyManifest::enterprise_default();
    assert!(base.validate().is_ok());
    let check = |mutate: fn(&mut PolicyManifest)| {
        let mut manifest = base.clone();
        mutate(&mut manifest);
        assert_invalid(&manifest);
    };
    check(|m| m.rules.clear());
    check(|m| m.rules[1].id = m.rules[0].id);
    check(|m| m.schema = "other/v1".to_string());
    check(|m| m.ttl_seconds = 0);
    check(|m| m.ttl_seconds = MAX_TTL_SECONDS + 1);
    check(|m| m.rules[0].description = "  ".to_string());
    check(|m| m.rules[0].effect = PostureStatus::Compliant);
    check(|m| m.rules[0].when = Predicate::All(vec![]));
    check(|m| {
        m.required
            .retain(|field| *field != EvidenceField::FirewallEnabled)
    });
}

#[test]
fn rule_order_does_not_change_result_and_evaluation_is_deterministic() {
    let manifest = PolicyManifest::enterprise_default();
    let mut evidence = good_evidence();
    evidence.network_hygiene.ntp_clock_skew_ms = Some(900);
    evidence.os_security.firewall_enabled = Some(false);
    let first = evaluate(&manifest, &evidence);

    let mut reversed = manifest.clone();
    reversed.rules.reverse();
    let second = evaluate(&reversed, &evidence);
    assert_eq!(first.status, second.status);
    assert_eq!(first.failed_checks, second.failed_checks);
    assert_eq!(
        first.failed_checks,
        vec![FailedCheck::FirewallDisabled, FailedCheck::ClockSkewHigh]
    );
    let a = serde_json::to_string(&evaluate(&manifest, &evidence)).unwrap();
    let b = serde_json::to_string(&evaluate(&manifest, &evidence)).unwrap();
    assert_eq!(a, b);
}

#[test]
fn raw_evidence_never_leaves_the_evaluator() {
    let manifest = PolicyManifest::enterprise_default();
    let mut evidence = good_evidence();
    evidence.os_security.os_version = "SENTINEL-OS-9f3a".to_string();
    evidence.os_security.patch_level = "SENTINEL-PATCH-7c2b".to_string();
    evidence.hardware.public_ak_digest = Some("SENTINEL-AK-4d1e".to_string());
    evidence.os_security.firewall_enabled = Some(false);
    let result = evaluate(&manifest, &evidence);
    let json = serde_json::to_string(&result).unwrap();
    for sentinel in [
        "SENTINEL-OS-9f3a",
        "SENTINEL-PATCH-7c2b",
        "SENTINEL-AK-4d1e",
    ] {
        assert!(!json.contains(sentinel), "result leaked {sentinel}");
    }
    let value: Value = serde_json::from_str(&json).unwrap();
    let object = value.as_object().unwrap();
    let mut keys: Vec<&str> = object.keys().map(|k| k.as_str()).collect();
    keys.sort_unstable();
    assert_eq!(
        keys.join(","),
        "evaluated_at_unix,failed_checks,identity_id,policy_sha256,signature,status,ttl_seconds"
    );
    assert_eq!(value["failed_checks"], json!(["FIREWALL_DISABLED"]));
    for code in value["failed_checks"].as_array().unwrap() {
        let text = code.as_str().unwrap();
        assert!(text.chars().all(|c| c.is_ascii_uppercase() || c == '_'));
    }
}

#[test]
fn default_manifest_declares_every_active_check() {
    let manifest = PolicyManifest::enterprise_default();
    assert!(manifest.validate().is_ok());
    assert_eq!(manifest.schema, POLICY_SCHEMA);
    assert_eq!(manifest.ttl_seconds, DEFAULT_TTL_SECONDS);
    assert_eq!(manifest.required.len(), 15);
    assert!(!manifest.rules.is_empty());
    for rule in &manifest.rules {
        assert!(!rule.description.trim().is_empty());
        assert_ne!(rule.effect, PostureStatus::Compliant);
    }
}
