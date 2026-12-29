use dirgha_identity::*;
use std::time::{Duration, Instant};

const NOW: u64 = 1_800_000_000;
const AVATAR_COUNT: usize = 100;

fn parent_did() -> String {
    did_key_from_ed25519_pubkey(&[7u8; 32])
}

fn avatar_did(index: usize) -> String {
    let mut pubkey = [0u8; 32];
    pubkey[0] = (index / 256) as u8;
    pubkey[1] = (index % 256) as u8;
    pubkey[2] = 0x5a;
    did_key_from_ed25519_pubkey(&pubkey)
}

fn parent_identity() -> Identity {
    Identity {
        identity_id: parent_did(),
        org_id: "org-dirgha".to_string(),
        tenant_id: "tenant-1".to_string(),
        principal_type: PrincipalType::HumanOperator,
        capability_ceiling: CapabilityCeiling {
            action_classes: vec![
                ActionClass::Read,
                ActionClass::WriteReversible,
                ActionClass::CodeExec,
            ],
            path_leases: vec![PathLease {
                path_prefix: "/workspace".to_string(),
                access: PathAccess::Write,
            }],
            tool_allowlist: vec![
                "read_file".to_string(),
                "write_file".to_string(),
                "run_tests".to_string(),
            ],
            spend_cap: SpendEnvelope {
                currency: "USD".to_string(),
                max_spend_minor: 5000,
                max_tokens: 200_000,
                window_seconds: 3600,
            },
        },
        revocation_epoch: 3,
        hardware_backed: true,
    }
}

fn parent_signer() -> SoftwareKeystore {
    SoftwareKeystore::from_seed(parent_did(), b"parent-identity-seed")
}

fn good_evidence() -> DevicePostureEvidence {
    serde_json::from_value(serde_json::json!({
        "hardware": {
            "tpm2_available": true,
            "public_ak_digest": "ab".repeat(32),
            "secure_boot_enabled": true,
            "disk_encryption": "encrypted"
        },
        "os_security": {
            "os_family": "linux",
            "os_version": "6.8.0",
            "patch_level": "2026-12",
            "patch_age_days": 4,
            "firewall_enabled": true,
            "edr_av_active": true
        },
        "network_hygiene": {
            "proxy_active": false,
            "vpn_active": false,
            "listening_local_ports_count": 3,
            "dns_resolver_trusted": true,
            "ntp_clock_skew_ms": 12
        },
        "human_liveness": { "input_event_count": 42, "window_seconds": 60 }
    }))
    .unwrap()
}

fn scoped() -> ScopedCapabilities {
    ScopedCapabilities {
        action_classes: vec![ActionClass::Read, ActionClass::WriteReversible],
        path_leases: vec![PathLease {
            path_prefix: "/workspace/src".to_string(),
            access: PathAccess::Write,
        }],
        tool_allowlist: vec!["read_file".to_string(), "write_file".to_string()],
        spend_envelope: SpendEnvelope {
            currency: "USD".to_string(),
            max_spend_minor: 500,
            max_tokens: 10_000,
            window_seconds: 600,
        },
    }
}

fn request(index: usize) -> AvatarRequest {
    AvatarRequest {
        avatar_id: avatar_did(index),
        scoped_capabilities: scoped(),
        expires_at: NOW + 600,
    }
}

fn compliant_attestation(manifest: &PolicyManifest) -> PostureAttestationResult {
    evaluate_posture(
        manifest,
        &good_evidence(),
        &parent_identity(),
        NOW,
        &parent_signer(),
    )
}

fn gate_with_avatars(count: usize) -> (IdentityGate, PolicyManifest, Vec<String>) {
    let manifest = PolicyManifest::enterprise_default();
    let mut gate = IdentityGate::new();
    gate.register_identity(parent_identity(), Box::new(parent_signer()))
        .unwrap();
    gate.record_attestation(compliant_attestation(&manifest))
        .unwrap();
    let mut avatars = Vec::new();
    for index in 0..count {
        let delegation = gate
            .mint_avatar(&parent_did(), request(index), NOW, &parent_signer())
            .unwrap();
        avatars.push(delegation.avatar_id);
    }
    (gate, manifest, avatars)
}

fn call<'a>(avatar_id: &'a str) -> ToolCall<'a> {
    ToolCall::new(avatar_id, "read_file", ActionClass::Read)
        .with_path("/workspace/src/lib.rs", PathAccess::Read)
        .with_spend(100, "USD", 1000)
}

#[test]
fn one_identity_mints_n_scoped_avatars() {
    let (gate, _manifest, avatars) = gate_with_avatars(AVATAR_COUNT);
    assert_eq!(avatars.len(), AVATAR_COUNT);
    assert_eq!(gate.active_avatar_count(&parent_did()), AVATAR_COUNT);
    for avatar_id in &avatars {
        let delegation = gate.avatar(avatar_id).unwrap();
        assert_eq!(delegation.parent_identity_id, parent_did());
        assert_eq!(delegation.parent_revocation_epoch, 3);
        assert_eq!(delegation.expires_at, NOW + 600);
        assert!(is_valid_did_key(avatar_id));
        assert_eq!(gate.authorize(&call(avatar_id), NOW), GateDecision::Allow);
    }
    let write = ToolCall::new(&avatars[0], "write_file", ActionClass::WriteReversible)
        .with_path("/workspace/src/main.rs", PathAccess::Write)
        .with_spend(500, "USD", 10_000);
    assert_eq!(gate.authorize(&write, NOW), GateDecision::Allow);
}

#[test]
fn gate_denies_without_compliant_fresh_posture() {
    let manifest = PolicyManifest::enterprise_default();
    let mut gate = IdentityGate::new();
    gate.register_identity(parent_identity(), Box::new(parent_signer()))
        .unwrap();
    let avatar = gate
        .mint_avatar(&parent_did(), request(1), NOW, &parent_signer())
        .unwrap()
        .avatar_id;
    assert_eq!(
        gate.authorize(&call(&avatar), NOW),
        GateDecision::Deny(DenyReason::PostureMissing)
    );

    let mut degraded_evidence = good_evidence();
    degraded_evidence.network_hygiene.ntp_clock_skew_ms = Some(900);
    let degraded = evaluate_posture(
        &manifest,
        &degraded_evidence,
        &parent_identity(),
        NOW,
        &parent_signer(),
    );
    gate.record_attestation(degraded).unwrap();
    assert_eq!(
        gate.authorize(&call(&avatar), NOW),
        GateDecision::Deny(DenyReason::PostureNotCompliant(PostureStatus::Degraded))
    );

    let mut bad_evidence = good_evidence();
    bad_evidence.hardware.disk_encryption = DiskEncryptionState::NotEncrypted;
    let non_compliant = evaluate_posture(
        &manifest,
        &bad_evidence,
        &parent_identity(),
        NOW,
        &parent_signer(),
    );
    gate.record_attestation(non_compliant).unwrap();
    assert_eq!(
        gate.authorize(&call(&avatar), NOW),
        GateDecision::Deny(DenyReason::PostureNotCompliant(PostureStatus::NonCompliant))
    );

    gate.record_attestation(compliant_attestation(&manifest))
        .unwrap();
    assert_eq!(
        gate.authorize(&call(&avatar), NOW + 301),
        GateDecision::Deny(DenyReason::PostureExpired)
    );

    let mut tampered = compliant_attestation(&manifest);
    tampered.failed_checks.push(FailedCheck::ClockSkewHigh);
    assert_eq!(
        gate.record_attestation(tampered),
        Err(GateError::AttestationSignatureInvalid)
    );

    let mut pinned = gate;
    pinned.require_policy_sha256("0".repeat(64));
    assert_eq!(
        pinned.authorize(&call(&avatar), NOW),
        GateDecision::Deny(DenyReason::PolicyMismatch)
    );
}

#[test]
fn gate_denies_out_of_scope_calls() {
    let (gate, _manifest, avatars) = gate_with_avatars(1);
    let avatar = &avatars[0];

    let tool = ToolCall::new(avatar, "run_tests", ActionClass::CodeExec);
    assert_eq!(
        gate.authorize(&tool, NOW),
        GateDecision::Deny(DenyReason::ToolNotAllowed)
    );

    let class = ToolCall::new(avatar, "read_file", ActionClass::CodeExec);
    assert_eq!(
        gate.authorize(&class, NOW),
        GateDecision::Deny(DenyReason::ActionClassNotAllowed)
    );

    for path in [
        "/etc/passwd",
        "/workspace/src2/lib.rs",
        "/workspace/src/../etc",
    ] {
        let outside =
            ToolCall::new(avatar, "read_file", ActionClass::Read).with_path(path, PathAccess::Read);
        assert_eq!(
            gate.authorize(&outside, NOW),
            GateDecision::Deny(DenyReason::PathLeaseViolation)
        );
    }

    let over_spend = ToolCall::new(avatar, "write_file", ActionClass::WriteReversible)
        .with_path("/workspace/src/a.rs", PathAccess::Write)
        .with_spend(501, "USD", 0);
    assert_eq!(
        gate.authorize(&over_spend, NOW),
        GateDecision::Deny(DenyReason::SpendEnvelopeExceeded)
    );

    let wrong_currency = ToolCall::new(avatar, "write_file", ActionClass::WriteReversible)
        .with_path("/workspace/src/a.rs", PathAccess::Write)
        .with_spend(1, "EUR", 0);
    assert_eq!(
        gate.authorize(&wrong_currency, NOW),
        GateDecision::Deny(DenyReason::SpendEnvelopeExceeded)
    );

    let over_tokens =
        ToolCall::new(avatar, "read_file", ActionClass::Read).with_spend(0, "USD", 10_001);
    assert_eq!(
        gate.authorize(&over_tokens, NOW),
        GateDecision::Deny(DenyReason::SpendEnvelopeExceeded)
    );

    let no_path = ToolCall::new(avatar, "write_file", ActionClass::WriteReversible);
    assert_eq!(
        gate.authorize(&no_path, NOW),
        GateDecision::Deny(DenyReason::PathLeaseViolation)
    );

    let unknown = ToolCall::new("did:key:unknown", "read_file", ActionClass::Read);
    assert_eq!(
        gate.authorize(&unknown, NOW),
        GateDecision::Deny(DenyReason::UnknownAvatar)
    );
}

#[test]
fn gate_denies_tampered_delegation_and_expired_avatar() {
    let (mut gate, _manifest, avatars) = gate_with_avatars(1);
    let avatar = &avatars[0];

    assert_eq!(
        gate.authorize(&call(avatar), NOW + 600),
        GateDecision::Deny(DenyReason::AvatarExpired)
    );

    let mut tampered = gate.avatar(avatar).unwrap().clone();
    tampered
        .scoped_capabilities
        .tool_allowlist
        .push("run_tests".to_string());
    let raw = serde_json::to_string(&tampered).unwrap();
    let tampered: AvatarDelegation = serde_json::from_str(&raw).unwrap();
    assert!(!tampered.verify_signature(&parent_signer()));

    let mut gate2 = IdentityGate::new();
    gate2
        .register_identity(parent_identity(), Box::new(parent_signer()))
        .unwrap();
    gate2
        .record_attestation(compliant_attestation(&PolicyManifest::enterprise_default()))
        .unwrap();
    let mut narrow = request(9);
    narrow.scoped_capabilities.tool_allowlist = vec!["read_file".to_string()];
    let delegation = gate2
        .mint_avatar(&parent_did(), narrow, NOW, &parent_signer())
        .unwrap();
    let mut forged = delegation.clone();
    forged
        .scoped_capabilities
        .tool_allowlist
        .push("write_file".to_string());
    let raw = serde_json::to_string(&forged).unwrap();
    let forged: AvatarDelegation = serde_json::from_str(&raw).unwrap();
    assert!(!forged.verify_signature(&parent_signer()));

    assert!(gate.revoke_avatar(avatar));
    assert_eq!(
        gate.authorize(&call(avatar), NOW),
        GateDecision::Deny(DenyReason::UnknownAvatar)
    );
}

#[test]
fn cascading_kill_switch_blocks_all_avatars_under_one_millisecond() {
    let (mut gate, _manifest, avatars) = gate_with_avatars(AVATAR_COUNT);
    for avatar_id in &avatars {
        assert_eq!(gate.authorize(&call(avatar_id), NOW), GateDecision::Allow);
    }

    let new_epoch = gate.revoke_identity(&parent_did()).unwrap();
    assert_eq!(new_epoch, 4);

    let start = Instant::now();
    for avatar_id in &avatars {
        let decision = gate.authorize(&call(avatar_id), NOW);
        assert_eq!(
            decision,
            GateDecision::Deny(DenyReason::RevocationEpochMismatch {
                expected: 4,
                presented: 3
            })
        );
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(1),
        "revoking 1 identity did not block {} avatars under 1 ms: {:?}",
        AVATAR_COUNT,
        elapsed
    );

    let fresh = gate
        .mint_avatar(&parent_did(), request(500), NOW, &parent_signer())
        .unwrap();
    assert_eq!(fresh.parent_revocation_epoch, 4);
    assert_eq!(
        gate.authorize(&call(&fresh.avatar_id), NOW),
        GateDecision::Allow
    );
    assert_eq!(
        gate.authorize(&call(&avatars[0]), NOW),
        GateDecision::Deny(DenyReason::RevocationEpochMismatch {
            expected: 4,
            presented: 3
        })
    );
}

#[test]
fn gate_rejects_duplicate_avatar_id_and_bad_identity() {
    let (mut gate, _manifest, _avatars) = gate_with_avatars(1);
    assert_eq!(
        gate.mint_avatar(&parent_did(), request(0), NOW, &parent_signer()),
        Err(GateError::AvatarAlreadyExists(avatar_did(0)))
    );

    let mut bad = parent_identity();
    bad.identity_id = "did:key:not-a-key".to_string();
    assert_eq!(
        gate.register_identity(bad, Box::new(parent_signer())),
        Err(GateError::InvalidIdentityId)
    );

    let mut exhausted = parent_identity();
    exhausted.revocation_epoch = u64::MAX;
    let mut gate = IdentityGate::new();
    gate.register_identity(exhausted, Box::new(parent_signer()))
        .unwrap();
    gate.record_attestation(compliant_attestation(&PolicyManifest::enterprise_default()))
        .unwrap();
    let avatar = gate
        .mint_avatar(&parent_did(), request(1), NOW, &parent_signer())
        .unwrap()
        .avatar_id;
    assert_eq!(
        gate.revoke_identity(&parent_did()),
        Err(GateError::EpochExhausted)
    );
    assert_eq!(
        gate.authorize(&call(&avatar), NOW),
        GateDecision::Deny(DenyReason::UnknownAvatar)
    );
}

#[test]
fn gate_denies_write_on_read_only_lease() {
    let (mut gate, _manifest, _avatars) = gate_with_avatars(0);
    let mut read_only = request(1);
    read_only.scoped_capabilities.path_leases = vec![PathLease {
        path_prefix: "/workspace/src".to_string(),
        access: PathAccess::Read,
    }];
    let avatar = gate
        .mint_avatar(&parent_did(), read_only, NOW, &parent_signer())
        .unwrap()
        .avatar_id;
    let write = ToolCall::new(&avatar, "write_file", ActionClass::WriteReversible)
        .with_path("/workspace/src/a.rs", PathAccess::Write);
    assert_eq!(
        gate.authorize(&write, NOW),
        GateDecision::Deny(DenyReason::PathLeaseViolation)
    );
    let read = ToolCall::new(&avatar, "read_file", ActionClass::Read)
        .with_path("/workspace/src/a.rs", PathAccess::Read);
    assert_eq!(gate.authorize(&read, NOW), GateDecision::Allow);
}

#[test]
fn posture_failure_and_ttl_expiry_block_all_avatars() {
    let (mut gate, manifest, avatars) = gate_with_avatars(AVATAR_COUNT);

    let mut bad_evidence = good_evidence();
    bad_evidence.os_security.firewall_enabled = Some(false);
    let non_compliant = evaluate_posture(
        &manifest,
        &bad_evidence,
        &parent_identity(),
        NOW,
        &parent_signer(),
    );
    gate.record_attestation(non_compliant).unwrap();
    for avatar_id in &avatars {
        assert_eq!(
            gate.authorize(&call(avatar_id), NOW),
            GateDecision::Deny(DenyReason::PostureNotCompliant(PostureStatus::NonCompliant))
        );
    }

    gate.record_attestation(compliant_attestation(&manifest))
        .unwrap();
    for avatar_id in &avatars {
        assert_eq!(
            gate.authorize(&call(avatar_id), NOW + 301),
            GateDecision::Deny(DenyReason::PostureExpired)
        );
    }
}
