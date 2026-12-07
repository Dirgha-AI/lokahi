//! Emit a Rust-issued receipt chain (fixed test key/nonce/clock) as JSON:
//! {"receipts":[...],"checkpoints":[...]} — the cross-implementation check
//! feeds this to Python `verify_receipt_chain`. Test key only; never deploy.
use dak_evidence::{IssueArgs, ReceiptIssuer};
use dak_facts::Facts;
use dak_monitor::MonitorVerdict;
use dak_policy::{decide_pdp, PolicyPack};
use serde_json::json;

fn main() {
    let root = format!("{}/../..", env!("CARGO_MANIFEST_DIR"));
    let pack = PolicyPack::load(&format!("{root}/tests/vectors/pack.json")).unwrap();
    let mut issuer = ReceiptIssuer::new(
        "default",
        b"dak-test-hmac-key-0123456789".to_vec(),
        "dak-test-1",
    )
    .unwrap();
    issuer.checkpoint_every = 2;
    let cases = [
        (
            "read_file",
            "read",
            "verified",
            "nonce-1",
            json!({"path": "src/main.rs"}),
        ),
        (
            "charge_card",
            "money",
            "missing",
            "nonce-2",
            json!({"amount_minor": 500, "card": "4111"}),
        ),
        (
            "fetch_url",
            "egress",
            "verified",
            "nonce-3",
            json!({"url": "https://example.invalid/x"}),
        ),
    ];
    for (tool, class, approval, nonce, args) in cases {
        let facts = Facts {
            tool_name: Some(tool.into()),
            tool_class: class.into(),
            principal_kind: "agent".into(),
            approval: approval.into(),
            residency: "allowed".into(),
            provenance: "capability_token".into(),
            args_schema_valid: "yes".into(),
            ..Facts::default()
        };
        let decision = decide_pdp(&facts, &pack);
        issuer
            .issue_with_pack(
                IssueArgs {
                    facts,
                    decision,
                    monitor: MonitorVerdict {
                        floor: None,
                        triggers: vec![],
                        alarm: false,
                    },
                    args,
                    now: 1_700_000_000,
                    nonce: nonce.into(),
                    enforcement_result: "enforced".into(),
                    receipt_id: None,
                },
                &pack,
            )
            .unwrap();
    }
    issuer.checkpoint(1_700_000_010, true);
    println!(
        "{}",
        json!({"receipts": issuer.receipts(), "checkpoints": issuer.checkpoints()})
    );
}
