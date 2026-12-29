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

fn evidence() -> Value {
    json!({
        "hardware": {"tpm2_available": true, "public_ak_digest": "ab".repeat(32), "secure_boot_enabled": true, "disk_encryption": "encrypted"},
        "os_security": {"os_family": "linux", "os_version": "6.8.0", "patch_level": "2026-12", "patch_age_days": 4, "firewall_enabled": true, "edr_av_active": true},
        "network_hygiene": {"proxy_active": false, "vpn_active": false, "listening_local_ports_count": 3, "dns_resolver_trusted": true, "ntp_clock_skew_ms": 12},
        "human_liveness": {"input_event_count": 42, "window_seconds": 60}
    })
}

fn request() -> Value {
    json!({
        "manifest": PolicyManifest::enterprise_default(),
        "evidence": evidence(),
        "identity": identity(),
        "now_unix": NOW,
        "signing_key_hex": "22".repeat(32)
    })
}

fn call(request: &Value) -> Value {
    serde_json::from_str(&evaluate_request_json(&request.to_string())).unwrap()
}

#[test]
fn wasm_request_contract_fails_closed() {
    let request = request();
    let response = call(&request);
    assert_eq!(response["ok"], json!(true));
    assert_eq!(response["result"]["status"], json!("compliant"));
    assert_eq!(response["result"]["ttl_seconds"], json!(300));
    let result: PostureAttestationResult =
        serde_json::from_value(response["result"].clone()).unwrap();
    let signer = SoftwareKeystore::from_key_hex(parent_did(), &"22".repeat(32)).unwrap();
    assert!(result.verify_signature(&signer));

    let bad_json: Value = serde_json::from_str(&evaluate_request_json("{not json")).unwrap();
    assert_eq!(bad_json, json!({"ok": false, "error": "invalid_request"}));

    let mut bad_key = request.clone();
    bad_key["signing_key_hex"] = json!("abcd");
    assert_eq!(
        call(&bad_key),
        json!({"ok": false, "error": "invalid_signing_key"})
    );

    let mut bad_key_id = request.clone();
    bad_key_id["key_id"] = json!(did_key_from_ed25519_pubkey(&[8u8; 32]));
    assert_eq!(
        call(&bad_key_id),
        json!({"ok": false, "error": "key_id_mismatch"})
    );

    let mut unknown_field = request.clone();
    unknown_field["evidence"]["hardware"]["hostname"] = json!("SENTINEL-HOST");
    assert_eq!(
        call(&unknown_field),
        json!({"ok": false, "error": "invalid_request"})
    );

    let mut sentinel = request.clone();
    sentinel["evidence"]["os_security"]["os_version"] = json!("SENTINEL-OS-9f3a");
    assert!(!evaluate_request_json(&sentinel.to_string()).contains("SENTINEL-OS-9f3a"));
}

#[test]
fn wasm_request_with_invalid_manifest_returns_signed_non_compliant() {
    let mut request = request();
    request["manifest"]["rules"] = json!([]);
    let response = call(&request);
    assert_eq!(response["ok"], json!(true));
    assert_eq!(response["result"]["status"], json!("non_compliant"));
    assert_eq!(
        response["result"]["failed_checks"],
        json!(["POLICY_INVALID"])
    );
    let result: PostureAttestationResult =
        serde_json::from_value(response["result"].clone()).unwrap();
    let signer = SoftwareKeystore::from_key_hex(parent_did(), &"22".repeat(32)).unwrap();
    assert!(result.verify_signature(&signer));
}
