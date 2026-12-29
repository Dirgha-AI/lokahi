use dirgha_identity::*;
use serde_json::json;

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
            action_classes: vec![ActionClass::Read, ActionClass::WriteReversible],
            path_leases: vec![PathLease {
                path_prefix: "/workspace".to_string(),
                access: PathAccess::Write,
            }],
            tool_allowlist: vec!["read_file".to_string(), "write_file".to_string()],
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

fn result() -> PostureAttestationResult {
    PostureAttestationResult {
        identity_id: parent_did(),
        policy_sha256: "a".repeat(64),
        evaluated_at_unix: 1_800_000_000,
        ttl_seconds: 300,
        status: PostureStatus::Compliant,
        failed_checks: vec![],
        signature: Signature {
            algorithm: SignatureAlgorithm::SoftwareHmacSha256,
            key_id: parent_did(),
            value: String::new(),
        },
    }
}

fn hex_to_array(text: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap();
    }
    out
}

#[test]
fn did_key_matches_known_vector() {
    let pubkey: [u8; 32] =
        hex_to_array("2e6fcce36701dc791488e0d0b1745cc1e33a4c1c9fcc41c63bd343dbbe0970e6");
    assert_eq!(
        did_key_from_ed25519_pubkey(&pubkey),
        "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
    );
    assert!(is_valid_did_key(&did_key_from_ed25519_pubkey(&[7u8; 32])));
    assert!(!is_valid_did_key(
        "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2do"
    ));
    assert!(!is_valid_did_key("did:web:example.com"));
    assert!(!is_valid_did_key("did:key:z0OIl"));
}

#[test]
fn identity_serializes_exact_fields() {
    let value = serde_json::to_value(identity()).unwrap();
    let keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(|k| k.as_str())
        .collect();
    assert_eq!(
        keys,
        vec![
            "capability_ceiling",
            "hardware_backed",
            "identity_id",
            "org_id",
            "principal_type",
            "revocation_epoch",
            "tenant_id"
        ]
    );
    assert_eq!(value["principal_type"], json!("human_operator"));
    assert_eq!(
        value["capability_ceiling"]["action_classes"][1],
        json!("write_reversible")
    );
    assert_eq!(
        serde_json::from_value::<Identity>(value).unwrap(),
        identity()
    );
}

#[test]
fn failed_check_wire_codes_are_stable() {
    assert_eq!(FailedCheck::DiskUnencrypted.code(), 1);
    assert_eq!(FailedCheck::ClockSkewHigh.code(), 5);
    assert_eq!(FailedCheck::HardwareKeyUnavailable.code(), 15);
    assert_eq!(FailedCheck::EvidenceUnavailable.code(), 16);
    assert_eq!(FailedCheck::PolicyInvalid.code(), 18);
    assert_eq!(FailedCheck::SecureBootDisabled.code(), 19);
    for check in FailedCheck::ALL {
        assert_eq!(FailedCheck::from_code(check.code()), Some(check));
        let name = serde_json::to_value(check).unwrap();
        let text = name.as_str().unwrap();
        assert!(text.chars().all(|c| c.is_ascii_uppercase() || c == '_'));
        assert_eq!(serde_json::from_value::<FailedCheck>(name).unwrap(), check);
    }
    assert_eq!(FailedCheck::from_code(0), None);
    assert_eq!(FailedCheck::from_code(20), None);
    assert_eq!(
        serde_json::to_value(FailedCheck::DiskUnencrypted).unwrap(),
        json!("DISK_UNENCRYPTED")
    );
    assert_eq!(
        serde_json::to_value(FailedCheck::ClockSkewHigh).unwrap(),
        json!("CLOCK_SKEW_HIGH")
    );
}

#[test]
fn posture_result_signs_canonical_digest_and_detects_tamper() {
    let signer = SoftwareKeystore::from_seed(parent_did(), b"schema-test-seed");
    let mut signed = result();
    signed.signature = signer.sign_digest(&signed.signing_digest());
    assert!(signed.verify_signature(&signer));
    assert_eq!(signed.signing_digest_hex().len(), 64);
    let mut tampered = signed.clone();
    tampered.status = PostureStatus::Degraded;
    assert!(!tampered.verify_signature(&signer));
    let mut tampered = signed.clone();
    tampered.failed_checks.push(FailedCheck::ClockSkewHigh);
    assert!(!tampered.verify_signature(&signer));
    let other = SoftwareKeystore::from_seed(parent_did(), b"other-seed");
    assert!(!signed.verify_signature(&other));
    let mut wrong_alg = signed.clone();
    wrong_alg.signature.algorithm = SignatureAlgorithm::Ed25519;
    assert!(!wrong_alg.verify_signature(&signer));
}

#[test]
fn posture_result_freshness_boundaries() {
    let mut signed = result();
    assert!(signed.is_fresh(1_800_000_000));
    assert!(signed.is_fresh(1_800_000_300));
    assert!(!signed.is_fresh(1_800_000_301));
    assert!(!signed.is_fresh(1_799_999_999));
    signed.ttl_seconds = 0;
    assert!(!signed.is_fresh(1_800_000_000));
}

#[test]
fn software_keystore_roundtrip_and_rejection() {
    let key_hex = "11".repeat(32);
    let signer = SoftwareKeystore::from_key_hex(parent_did(), &key_hex).unwrap();
    let digest = [42u8; 32];
    let signature = signer.sign_digest(&digest);
    assert_eq!(signature.algorithm, SignatureAlgorithm::SoftwareHmacSha256);
    assert_eq!(signature.key_id, parent_did());
    assert_eq!(signature.value.len(), 64);
    assert!(signer.verify_digest(&digest, &signature));
    assert!(!signer.verify_digest(&[43u8; 32], &signature));
    assert!(SoftwareKeystore::from_key_hex(parent_did(), "zz").is_err());
    assert!(SoftwareKeystore::from_key_hex(parent_did(), "abcd").is_err());
}
