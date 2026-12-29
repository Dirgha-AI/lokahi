use dirgha_identity::*;

const NOW: u64 = 1_800_000_000;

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

#[test]
fn one_identity_mints_n_scoped_avatars() {
    let parent = parent_identity();
    let signer = parent_signer();
    let mut avatars = Vec::new();
    for index in 0..100 {
        let delegation = mint_avatar_delegation(&parent, request(index), NOW, &signer).unwrap();
        assert_eq!(delegation.parent_identity_id, parent_did());
        assert_eq!(delegation.parent_revocation_epoch, 3);
        assert_eq!(delegation.expires_at, NOW + 600);
        assert!(is_valid_did_key(&delegation.avatar_id));
        assert!(verify_avatar_delegation(&delegation, &signer));
        avatars.push(delegation);
    }
    assert_eq!(avatars.len(), 100);
    let unique: std::collections::BTreeSet<&str> =
        avatars.iter().map(|a| a.avatar_id.as_str()).collect();
    assert_eq!(unique.len(), 100);
}

#[test]
fn capability_escalation_is_rejected_at_mint() {
    let parent = parent_identity();
    let signer = parent_signer();

    let mut bad = request(1);
    bad.scoped_capabilities
        .action_classes
        .push(ActionClass::Money);
    assert!(matches!(
        mint_avatar_delegation(&parent, bad, NOW, &signer),
        Err(DelegationError::CapabilityEscalation(_))
    ));

    let mut bad = request(2);
    bad.scoped_capabilities
        .tool_allowlist
        .push("delete_repo".to_string());
    assert!(matches!(
        mint_avatar_delegation(&parent, bad, NOW, &signer),
        Err(DelegationError::CapabilityEscalation(_))
    ));

    let mut bad = request(3);
    bad.scoped_capabilities.path_leases = vec![PathLease {
        path_prefix: "/etc".to_string(),
        access: PathAccess::Read,
    }];
    assert!(matches!(
        mint_avatar_delegation(&parent, bad, NOW, &signer),
        Err(DelegationError::CapabilityEscalation(_))
    ));

    let mut read_only = request(4);
    read_only.scoped_capabilities.path_leases = vec![PathLease {
        path_prefix: "/workspace/src".to_string(),
        access: PathAccess::Read,
    }];
    assert!(mint_avatar_delegation(&parent, read_only, NOW, &signer).is_ok());

    let mut write_under_read = request(5);
    write_under_read.scoped_capabilities.path_leases = vec![PathLease {
        path_prefix: "/workspace/src".to_string(),
        access: PathAccess::Write,
    }];
    let mut narrow_parent = parent.clone();
    narrow_parent.capability_ceiling.path_leases = vec![PathLease {
        path_prefix: "/workspace".to_string(),
        access: PathAccess::Read,
    }];
    assert!(matches!(
        mint_avatar_delegation(&narrow_parent, write_under_read, NOW, &signer),
        Err(DelegationError::CapabilityEscalation(_))
    ));

    for mutate in [
        |caps: &mut ScopedCapabilities| caps.spend_envelope.max_spend_minor = 5001,
        |caps: &mut ScopedCapabilities| caps.spend_envelope.currency = "EUR".to_string(),
        |caps: &mut ScopedCapabilities| caps.spend_envelope.max_tokens = 200_001,
        |caps: &mut ScopedCapabilities| caps.spend_envelope.window_seconds = 3601,
    ] {
        let mut bad = request(6);
        mutate(&mut bad.scoped_capabilities);
        assert!(matches!(
            mint_avatar_delegation(&parent, bad, NOW, &signer),
            Err(DelegationError::CapabilityEscalation(_))
        ));
    }
}

#[test]
fn mint_validation_rejects_bad_requests() {
    let parent = parent_identity();
    let signer = parent_signer();

    let mut bad = request(1);
    bad.avatar_id = "did:key:not-a-key".to_string();
    assert!(matches!(
        mint_avatar_delegation(&parent, bad, NOW, &signer),
        Err(DelegationError::InvalidAvatarId)
    ));

    let mut bad = request(2);
    bad.avatar_id = parent_did();
    assert!(matches!(
        mint_avatar_delegation(&parent, bad, NOW, &signer),
        Err(DelegationError::AvatarIdMatchesParent)
    ));

    let mut bad = request(3);
    bad.expires_at = NOW;
    assert!(matches!(
        mint_avatar_delegation(&parent, bad, NOW, &signer),
        Err(DelegationError::ExpiryNotInFuture)
    ));

    let mut bad = request(4);
    bad.expires_at = NOW + MAX_AVATAR_TTL_SECONDS + 1;
    assert!(matches!(
        mint_avatar_delegation(&parent, bad, NOW, &signer),
        Err(DelegationError::ExpiryTooFar)
    ));

    let other_signer = SoftwareKeystore::from_seed(avatar_did(99), b"other-seed");
    assert!(matches!(
        mint_avatar_delegation(&parent, request(5), NOW, &other_signer),
        Err(DelegationError::SignerKeyMismatch)
    ));
}

#[test]
fn delegation_signature_detects_tamper() {
    let parent = parent_identity();
    let signer = parent_signer();
    let delegation = mint_avatar_delegation(&parent, request(1), NOW, &signer).unwrap();
    assert!(verify_avatar_delegation(&delegation, &signer));

    let mut tampered = delegation.clone();
    tampered.parent_revocation_epoch += 1;
    assert!(!tampered.verify_signature(&signer));

    let mut tampered = delegation.clone();
    tampered
        .scoped_capabilities
        .action_classes
        .push(ActionClass::Money);
    assert!(!tampered.verify_signature(&signer));

    let mut tampered = delegation.clone();
    tampered.expires_at += 1;
    assert!(!tampered.verify_signature(&signer));

    let mut tampered = delegation.clone();
    tampered.signature.key_id = avatar_did(2);
    assert!(!verify_avatar_delegation(&tampered, &signer));

    let other = SoftwareKeystore::from_seed(parent_did(), b"other-seed");
    assert!(!verify_avatar_delegation(&delegation, &other));
}

#[test]
fn path_boundaries_are_enforced() {
    assert!(path_within("/workspace", "/workspace"));
    assert!(path_within("/workspace/src/lib.rs", "/workspace"));
    assert!(path_within("/workspace/src", "/workspace/"));
    assert!(path_within("/anything", "/"));
    assert!(!path_within("/workspace2", "/workspace"));
    assert!(!path_within("/etc/passwd", "/workspace"));
    assert!(!path_within("/workspace/../etc", "/workspace/src"));
    assert!(!path_within("/workspace/src/../etc", "/workspace/src"));
}
