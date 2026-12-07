//! DAK checkpointed receipts + offline verifier (FINAL-EXECUTION-PLAN S5.3).
//!
//! Rust bodies are a subset of the Python `lokahi_dak` receipt body (same
//! field names, same canonical-JCS signing), so Python-issued chains verify
//! here and Rust-issued chains verify under Python's
//! `verify_receipt_chain` — exercised by the cross-implementation vectors
//! in dak/tests/vectors/python_receipts.json and the example in
//! examples/make_receipts.rs.
//!
//! Signing is HMAC-SHA256 hex (the Python `Signer`), byte-identical to the
//! oracle. Ed25519 signing (RUST-PARITY S2.4) is a recorded residual gap —
//! see docs/DAK-RUST.md; nothing here claims Ed25519 coverage.
//!
//! Args are committed as a redacted extract (keys/shapes + per-field keyed
//! HMACs, raw values never stored) plus a keyed-HMAC `request_digest` —
//! never a bare SHA-256 of low-entropy arguments.

use dak_facts::Facts;
use dak_policy::canonical::{body_without, canonical_jcs, sha256_hex_of_canonical};
use dak_policy::{Decision, PolicyPack, ADVISOR_STATUS};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

// ---------------------------------------------------------------------------
// HMAC-SHA256 (RFC 2104) over sha2 — avoids an extra crate dependency.
// ---------------------------------------------------------------------------

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    const BLOCK: usize = 64;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let mut h = Sha256::new();
        h.update(key);
        let digest = h.finalize();
        key_block[..digest.len()].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(message);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(inner_hash);
    outer.finalize().to_vec()
}

pub fn hmac_hex(key: &[u8], message: &[u8]) -> String {
    dak_facts::hex(&hmac_sha256(key, message))
}

pub fn sign_body(body: &Value, key: &[u8]) -> Result<String, String> {
    let bytes = canonical_jcs(body)?;
    Ok(hmac_hex(key, &bytes))
}

pub fn verify_body(body: &Value, signature: &str, key: &[u8]) -> bool {
    if signature.len() != 64 {
        return false;
    }
    match sign_body(body, key) {
        Ok(expected) => expected == signature,
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// Redacted args commitment (Python `redacted_extract` port)
// ---------------------------------------------------------------------------

fn leaf_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                "int"
            } else {
                "float"
            }
        }
        Value::String(_) => "str",
        _ => "other",
    }
}

fn redact_value(value: &Value, path: &str, key: &[u8]) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map.iter() {
                out.insert(k.clone(), redact_value(v, &format!("{path}.{k}"), key));
            }
            Value::Object(out)
        }
        Value::Array(items) => {
            let mut m = Map::new();
            m.insert("_list_len".to_string(), json!(items.len()));
            m.insert(
                "_items".to_string(),
                Value::Array(
                    items
                        .iter()
                        .enumerate()
                        .map(|(i, v)| redact_value(v, &format!("{path}[{i}]"), key))
                        .collect(),
                ),
            );
            Value::Object(m)
        }
        _ => {
            let payload = json!({"path": path, "value": value});
            let digest = canonical_jcs(&payload)
                .map(|b| hmac_hex(key, &b))
                .unwrap_or_default();
            json!({"_type": leaf_type_name(value), "_hmac": digest})
        }
    }
}

pub fn redacted_extract(args: &Value, key: &[u8]) -> Value {
    match args {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map.iter() {
                out.insert(k.clone(), redact_value(v, &format!("$.{k}"), key));
            }
            Value::Object(out)
        }
        other => {
            let mut m = Map::new();
            m.insert("_value".to_string(), redact_value(other, "$", key));
            Value::Object(m)
        }
    }
}

pub fn digest_of_extract(extract: &Value, key: &[u8]) -> Result<String, String> {
    let bytes = canonical_jcs(extract)?;
    Ok(hmac_hex(key, &bytes))
}

pub fn body_hash(body: &Value) -> Result<String, String> {
    sha256_hex_of_canonical(body)
}

// ---------------------------------------------------------------------------
// Receipt issuer
// ---------------------------------------------------------------------------

pub struct IssueArgs {
    pub facts: Facts,
    pub decision: Decision,
    pub monitor: dak_monitor::MonitorVerdict,
    pub args: Value,
    pub now: i64,
    pub nonce: String,
    pub enforcement_result: String,
    pub receipt_id: Option<String>,
}

pub struct ReceiptIssuer {
    pub tenant_id: String,
    pub hmac_key: Vec<u8>,
    pub key_id: String,
    pub checkpoint_every: i64,
    pub checkpoint_interval_seconds: i64,
    pub ttl_seconds: i64,
    next_seq: i64,
    prev_hash: String,
    seen_nonces: BTreeSet<String>,
    since_checkpoint: i64,
    last_checkpoint_ts: Option<i64>,
    receipts: Vec<Value>,
    checkpoints: Vec<Value>,
}

impl ReceiptIssuer {
    pub fn new(tenant_id: &str, hmac_key: Vec<u8>, key_id: &str) -> Result<Self, String> {
        if hmac_key.len() < 16 {
            return Err("hmac_key too short (need at least 16 bytes)".to_string());
        }
        Ok(Self {
            tenant_id: tenant_id.to_string(),
            hmac_key,
            key_id: key_id.to_string(),
            checkpoint_every: 1000,
            checkpoint_interval_seconds: 3600,
            ttl_seconds: 300,
            next_seq: 0,
            prev_hash: GENESIS_HASH.to_string(),
            seen_nonces: BTreeSet::new(),
            since_checkpoint: 0,
            last_checkpoint_ts: None,
            receipts: Vec::new(),
            checkpoints: Vec::new(),
        })
    }

    pub fn receipts(&self) -> Vec<Value> {
        self.receipts.clone()
    }

    pub fn checkpoints(&self) -> Vec<Value> {
        self.checkpoints.clone()
    }

    pub fn head_hash(&self) -> &str {
        &self.prev_hash
    }

    pub fn issue_with_pack(&mut self, a: IssueArgs, pack: &PolicyPack) -> Result<Value, String> {
        if a.nonce.is_empty() {
            return Err("nonce must be a non-empty string".to_string());
        }
        if self.seen_nonces.contains(&a.nonce) {
            return Err(format!("nonce already issued: {:?}", a.nonce));
        }
        let seq = self.next_seq;
        let extract = redacted_extract(&a.args, &self.hmac_key);
        let request_digest = digest_of_extract(&extract, &self.hmac_key)?;
        let tenant = if a.facts.tenant_id.is_empty() {
            self.tenant_id.clone()
        } else {
            a.facts.tenant_id.clone()
        };
        let monitor_digest = sha256_hex_of_canonical(&a.monitor.to_dict())?;
        let mut body = Map::new();
        body.insert(
            "receipt_id".into(),
            json!(a
                .receipt_id
                .clone()
                .unwrap_or_else(|| format!("dak-{seq:020}"))),
        );
        body.insert("tenant_id".into(), json!(tenant));
        body.insert("seq".into(), json!(seq));
        body.insert("prev_hash".into(), json!(self.prev_hash.clone()));
        body.insert("checkpoint_id".into(), Value::Null);
        body.insert("request_digest".into(), json!(request_digest));
        body.insert("args_extract".into(), extract);
        body.insert("nonce".into(), json!(a.nonce.clone()));
        body.insert("issued_at".into(), json!(a.now));
        body.insert("expires_at".into(), json!(a.now + self.ttl_seconds));
        body.insert("policy_digest".into(), json!(pack.digest()?));
        body.insert("policy_version".into(), json!(pack.version));
        body.insert("monitor_digest".into(), json!(monitor_digest));
        body.insert("advisor_status".into(), json!(ADVISOR_STATUS));
        body.insert("decision".into(), json!(a.decision.decision));
        body.insert("outcome".into(), json!(a.decision.outcome()));
        body.insert("decision_detail".into(), a.decision.to_dict());
        body.insert("obligations".into(), json!(a.decision.obligations));
        body.insert("enforcement_result".into(), json!(a.enforcement_result));
        let mut cov = Map::new();
        cov.insert(
            "resolved".into(),
            json!(a.decision.extraction_coverage.resolved),
        );
        cov.insert(
            "unknown".into(),
            json!(a.decision.extraction_coverage.unknown),
        );
        body.insert("extraction_coverage".into(), Value::Object(cov));
        body.insert(
            "tool_name".into(),
            a.facts
                .tool_name
                .clone()
                .map(Value::from)
                .unwrap_or(Value::Null),
        );
        body.insert("tool_class".into(), json!(a.facts.tool_class));
        body.insert("facts".into(), a.facts.to_dict());
        body.insert("key_id".into(), json!(self.key_id));
        let body_value = Value::Object(body);
        let hash = body_hash(&body_value)?;
        let sig = sign_body(&body_value, &self.hmac_key)?;
        let mut record = match body_value {
            Value::Object(m) => m,
            _ => unreachable!(),
        };
        record.insert("hash".into(), json!(hash));
        record.insert("sig".into(), json!(sig));
        let record_value = Value::Object(record);
        self.seen_nonces.insert(a.nonce);
        self.prev_hash = hash;
        self.next_seq += 1;
        self.since_checkpoint += 1;
        self.receipts.push(record_value.clone());
        self.maybe_checkpoint(a.now);
        Ok(record_value)
    }

    fn checkpoint_due(&self, ts: i64) -> bool {
        if self.since_checkpoint >= self.checkpoint_every {
            return true;
        }
        match self.last_checkpoint_ts {
            Some(last) => ts - last >= self.checkpoint_interval_seconds,
            None => false,
        }
    }

    fn maybe_checkpoint(&mut self, ts: i64) {
        if self.last_checkpoint_ts.is_none() {
            self.last_checkpoint_ts = Some(ts);
        }
        let _ = self.checkpoint(ts, false);
    }

    pub fn checkpoint(&mut self, now: i64, force: bool) -> Option<Value> {
        if self.receipts.is_empty() {
            return None;
        }
        if !force && !self.checkpoint_due(now) {
            return None;
        }
        let seq = self.next_seq - 1;
        let head_hash = self.prev_hash.clone();
        let mut body = Map::new();
        body.insert(
            "checkpoint_id".into(),
            json!(format!(
                "ckpt-{seq:020}-{}",
                &head_hash[..16.min(head_hash.len())]
            )),
        );
        body.insert("tenant_id".into(), json!(self.tenant_id));
        body.insert("seq".into(), json!(seq));
        body.insert("head_hash".into(), json!(head_hash));
        body.insert("ts".into(), json!(now));
        body.insert("key_id".into(), json!(self.key_id));
        let body_value = Value::Object(body);
        let hash = body_hash(&body_value).ok()?;
        let sig = sign_body(&body_value, &self.hmac_key).ok()?;
        let mut record = match body_value {
            Value::Object(m) => m,
            _ => unreachable!(),
        };
        record.insert("hash".into(), json!(hash));
        record.insert("sig".into(), json!(sig));
        let record_value = Value::Object(record);
        self.checkpoints.push(record_value.clone());
        self.since_checkpoint = 0;
        self.last_checkpoint_ts = Some(now);
        Some(record_value)
    }
}

// ---------------------------------------------------------------------------
// Offline verifier
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct VerificationReport {
    pub ok: bool,
    pub checks: Vec<(String, bool, String)>,
}

impl VerificationReport {
    fn new() -> Self {
        Self {
            ok: true,
            checks: Vec::new(),
        }
    }
    fn add(&mut self, name: &str, passed: bool, detail: &str) {
        if !passed {
            self.ok = false;
        }
        self.checks
            .push((name.to_string(), passed, detail.to_string()));
    }
    pub fn render(&self) -> String {
        let mut lines: Vec<String> = self
            .checks
            .iter()
            .map(|(name, passed, detail)| {
                let mark = if *passed { "PASS" } else { "FAIL" };
                if detail.is_empty() {
                    format!("[{mark}] {name}")
                } else {
                    format!("[{mark}] {name} — {detail}")
                }
            })
            .collect();
        lines.push(String::new());
        lines.push(
            if self.ok {
                "VERIFIED"
            } else {
                "VERIFICATION FAILED"
            }
            .to_string(),
        );
        lines.join("\n")
    }
}

fn obj(value: &Value) -> Option<&Map<String, Value>> {
    value.as_object()
}

fn bound_problems(value: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    let status = value.get("status").and_then(Value::as_str);
    let bound = value.get("bound");
    if status == Some("partial") && bound.is_none() {
        problems.push("partial receipt without bound{limit, unit, consumed, remainder}".into());
    }
    if let Some(b) = bound {
        let num = |k: &str| b.get(k).and_then(Value::as_f64).filter(|n| n.is_finite());
        match (num("limit"), num("consumed"), num("remainder")) {
            (Some(limit), Some(consumed), Some(remainder)) => {
                let unit_ok = b
                    .get("unit")
                    .and_then(Value::as_str)
                    .map(|u| !u.trim().is_empty())
                    .unwrap_or(false);
                if !unit_ok {
                    problems.push("bound unit must be non-empty".into());
                }
                if consumed > limit {
                    problems.push("bound consumed exceeds limit".into());
                }
                if remainder != limit - consumed {
                    problems.push("bound remainder != limit - consumed".into());
                }
            }
            _ => problems.push("bound numbers missing/non-finite".into()),
        }
    }
    problems
}

/// Verify a receipt chain offline (Python `verify_receipt_chain` port):
/// sequence, linkage, hashes, signatures (unknown `key_id` fails closed),
/// nonce replay, expiry, policy digest, advisor status, receipt profile,
/// redacted-args digests (when args supplied), checkpoint anchors incl.
/// head anchoring (truncation detection).
pub fn verify_receipt_chain(
    receipts: &[Value],
    checkpoints: &[Value],
    keys: &BTreeMap<String, Vec<u8>>,
    now: f64,
    expected_policy_digest: Option<&str>,
    args_by_receipt_id: Option<&BTreeMap<String, Value>>,
) -> VerificationReport {
    let mut report = VerificationReport::new();
    if receipts.is_empty() {
        report.add("chain present", false, "no receipts supplied");
        return report;
    }

    let seq_ok = receipts
        .iter()
        .enumerate()
        .all(|(i, r)| r.get("seq").and_then(Value::as_i64) == Some(i as i64));
    report.add(
        "chain sequence",
        seq_ok,
        if seq_ok {
            "seqs are 0..n-1 contiguous"
        } else {
            "seq gap, duplicate, or reordering"
        },
    );

    let mut prev_ok = true;
    let mut expected_prev: Option<String> = Some(GENESIS_HASH.to_string());
    let mut prev_hashes: Vec<Option<String>> = Vec::new();
    for r in receipts {
        let this_prev = r
            .get("prev_hash")
            .and_then(Value::as_str)
            .map(str::to_string);
        if this_prev != expected_prev {
            prev_ok = false;
        }
        expected_prev = r.get("hash").and_then(Value::as_str).map(str::to_string);
        prev_hashes.push(expected_prev.clone());
    }
    report.add("prev-hash linkage", prev_ok, "");

    let mut hash_bad: Vec<String> = Vec::new();
    for (i, r) in receipts.iter().enumerate() {
        let ok = obj(r)
            .and_then(|m| {
                let body = body_without(m, &["sig", "hash"]);
                body_hash(&body)
                    .ok()
                    .filter(|h| Some(h.as_str()) == r.get("hash").and_then(Value::as_str))
            })
            .is_some();
        if !ok {
            hash_bad.push(
                r.get("receipt_id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| i.to_string()),
            );
        }
    }
    let hash_detail = if hash_bad.is_empty() {
        "every hash recomputes".to_string()
    } else {
        format!("mismatch: {hash_bad:?}")
    };
    report.add("receipt hashes", hash_bad.is_empty(), &hash_detail);

    let key_for =
        |key_id: Option<&str>| -> Option<Vec<u8>> { key_id.and_then(|k| keys.get(k).cloned()) };

    let mut sig_bad: Vec<String> = Vec::new();
    for r in receipts {
        let rid = r
            .get("receipt_id")
            .and_then(Value::as_str)
            .unwrap_or("<missing>");
        match (obj(r), key_for(r.get("key_id").and_then(Value::as_str))) {
            (Some(m), Some(key)) => {
                let body = body_without(m, &["sig", "hash"]);
                let sig = r.get("sig").and_then(Value::as_str).unwrap_or("");
                if !verify_body(&body, sig, &key) {
                    sig_bad.push(format!("{rid}: bad signature"));
                }
            }
            _ => sig_bad.push(format!(
                "{rid}: unknown/unverifiable key {:?}",
                r.get("key_id").and_then(Value::as_str)
            )),
        }
    }
    report.add(
        "receipt signatures",
        sig_bad.is_empty(),
        &sig_bad.join("; "),
    );

    let nonces: Vec<Option<String>> = receipts
        .iter()
        .map(|r| r.get("nonce").and_then(Value::as_str).map(str::to_string))
        .collect();
    let unique: BTreeSet<&Option<String>> = nonces.iter().collect();
    let nonce_ok = unique.len() == nonces.len()
        && nonces
            .iter()
            .all(|n| n.as_ref().map(|s| !s.is_empty()).unwrap_or(false));
    report.add(
        "nonce uniqueness (replay)",
        nonce_ok,
        if nonce_ok {
            ""
        } else {
            "duplicate or empty nonce"
        },
    );

    let expired: Vec<String> = receipts
        .iter()
        .filter(|r| match r.get("expires_at").and_then(Value::as_f64) {
            Some(e) => now > e,
            None => true,
        })
        .map(|r| {
            r.get("receipt_id")
                .and_then(Value::as_str)
                .unwrap_or("<missing>")
                .to_string()
        })
        .collect();
    let expiry_detail = if expired.is_empty() {
        String::new()
    } else {
        format!("expired/malformed: {expired:?}")
    };
    report.add("receipt expiry", expired.is_empty(), &expiry_detail);

    let mut policy_problems: Vec<String> = Vec::new();
    if let Some(expected) = expected_policy_digest {
        for r in receipts {
            if r.get("policy_digest").and_then(Value::as_str) != Some(expected) {
                policy_problems.push(
                    r.get("receipt_id")
                        .and_then(Value::as_str)
                        .unwrap_or("<missing>")
                        .to_string(),
                );
            }
        }
        let policy_detail = if policy_problems.is_empty() {
            String::new()
        } else {
            format!("mismatch: {policy_problems:?}")
        };
        report.add("policy digest", policy_problems.is_empty(), &policy_detail);
    }
    let digests: BTreeSet<Option<String>> = receipts
        .iter()
        .map(|r| {
            r.get("policy_digest")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .collect();
    report.add(
        "policy digest consistency",
        digests.len() == 1 && !digests.contains(&None),
        "",
    );

    report.add(
        "advisor not used",
        receipts
            .iter()
            .all(|r| r.get("advisor_status").and_then(Value::as_str) == Some(ADVISOR_STATUS)),
        "",
    );

    let mut profile_bad: Vec<String> = Vec::new();
    for r in receipts {
        let rid = r
            .get("receipt_id")
            .and_then(Value::as_str)
            .unwrap_or("<missing>");
        for p in bound_problems(r) {
            profile_bad.push(format!("{rid}: {p}"));
        }
    }
    report.add(
        "receipt profile",
        profile_bad.is_empty(),
        &profile_bad.join("; "),
    );

    if let Some(args_map) = args_by_receipt_id {
        let mut args_bad: Vec<String> = Vec::new();
        for r in receipts {
            let rid = r
                .get("receipt_id")
                .and_then(Value::as_str)
                .unwrap_or("<missing>");
            let Some(args) = args_map.get(rid) else {
                args_bad.push(format!("{rid}: no arguments supplied"));
                continue;
            };
            let Some(key) = key_for(r.get("key_id").and_then(Value::as_str)) else {
                args_bad.push(format!(
                    "{rid}: no HMAC key available to recompute args digest"
                ));
                continue;
            };
            let extract = redacted_extract(args, &key);
            let digest_ok = digest_of_extract(&extract, &key).ok().as_deref()
                == r.get("request_digest").and_then(Value::as_str);
            if extract != *r.get("args_extract").unwrap_or(&Value::Null) || !digest_ok {
                args_bad.push(format!("{rid}: args digest mismatch"));
            }
        }
        report.add(
            "redacted args digest",
            args_bad.is_empty(),
            &args_bad.join("; "),
        );
    }

    // Checkpoint anchors + head anchoring (truncation).
    let mut anchor_problems: Vec<String> = Vec::new();
    if checkpoints.is_empty() {
        anchor_problems.push("missing checkpoint anchor".to_string());
    }
    let mut prev_ckpt_seq: i64 = -1;
    for ckpt in checkpoints {
        let cid = ckpt
            .get("checkpoint_id")
            .and_then(Value::as_str)
            .unwrap_or("<missing>")
            .to_string();
        let Some(cseq) = ckpt.get("seq").and_then(Value::as_i64) else {
            anchor_problems.push(format!("checkpoint {cid}: seq not an integer"));
            continue;
        };
        if cseq <= prev_ckpt_seq {
            anchor_problems.push(format!("checkpoint seq not strictly increasing: {cseq}"));
            continue;
        }
        prev_ckpt_seq = cseq;
        if cseq < 0 || cseq as usize >= receipts.len() {
            anchor_problems.push(format!("checkpoint {cid}: seq {cseq} not in chain"));
            continue;
        }
        if receipts[cseq as usize].get("hash").and_then(Value::as_str)
            != ckpt.get("head_hash").and_then(Value::as_str)
        {
            anchor_problems.push(format!("checkpoint {cid}: head_hash mismatch"));
        }
        let hash_ok = obj(ckpt).and_then(|m| {
            let body = body_without(m, &["sig", "hash"]);
            body_hash(&body)
                .ok()
                .filter(|h| Some(h.as_str()) == ckpt.get("hash").and_then(Value::as_str))
        });
        if hash_ok.is_none() {
            anchor_problems.push(format!("checkpoint {cid}: hash mismatch"));
        }
        match (
            obj(ckpt),
            key_for(ckpt.get("key_id").and_then(Value::as_str)),
        ) {
            (Some(m), Some(key)) => {
                let body = body_without(m, &["sig", "hash"]);
                let sig = ckpt.get("sig").and_then(Value::as_str).unwrap_or("");
                if !verify_body(&body, sig, &key) {
                    anchor_problems.push(format!("checkpoint {cid}: bad signature"));
                }
            }
            _ => anchor_problems.push(format!("checkpoint {cid}: unknown/unverifiable key")),
        }
    }
    let last_seq = receipts
        .last()
        .and_then(|r| r.get("seq"))
        .and_then(Value::as_i64);
    if !checkpoints.is_empty() && last_seq != Some(prev_ckpt_seq) {
        anchor_problems.push("chain head not anchored (truncated chain or unanchored tail)".into());
    }
    report.add(
        "checkpoint anchors",
        anchor_problems.is_empty(),
        &anchor_problems.join("; "),
    );
    let _ = prev_hashes.pop();
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use dak_policy::PolicyPack;

    const KEY: &[u8] = b"dak-test-hmac-key-0123456789";

    fn vectors() -> Value {
        let root = format!("{}/../..", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(
            &std::fs::read_to_string(format!("{root}/tests/vectors/python_receipts.json")).unwrap(),
        )
        .unwrap()
    }

    fn test_pack() -> PolicyPack {
        let root = format!("{}/../..", env!("CARGO_MANIFEST_DIR"));
        PolicyPack::load(&format!("{root}/tests/vectors/pack.json")).unwrap()
    }

    fn keyring() -> BTreeMap<String, Vec<u8>> {
        let mut m = BTreeMap::new();
        m.insert("dak-test-1".to_string(), KEY.to_vec());
        m
    }

    #[test]
    fn python_issued_chain_verifies_in_rust() {
        let v = vectors();
        let receipts = v["receipts"].as_array().unwrap().clone();
        let checkpoints = v["checkpoints"].as_array().unwrap().clone();
        let report = verify_receipt_chain(
            &receipts,
            &checkpoints,
            &keyring(),
            v["now"].as_f64().unwrap(),
            None,
            None,
        );
        assert!(report.ok, "{}", report.render());
    }

    #[test]
    fn tamper_truncation_replay_expiry_wrong_policy_unknown_key_all_reject() {
        let v = vectors();
        let receipts = v["receipts"].as_array().unwrap().clone();
        let checkpoints = v["checkpoints"].as_array().unwrap().clone();
        let now = v["now"].as_f64().unwrap();

        // Tamper: flip a decision without re-signing.
        let mut tampered = receipts.clone();
        tampered[0]["decision"] = json!("REFUSE");
        let r = verify_receipt_chain(&tampered, &checkpoints, &keyring(), now, None, None);
        assert!(
            !r.ok && r.render().contains("[FAIL] receipt hashes"),
            "{}",
            r.render()
        );

        // Truncation: drop the tail receipt, keep checkpoints.
        let truncated = receipts[..2].to_vec();
        let r = verify_receipt_chain(&truncated, &checkpoints, &keyring(), now, None, None);
        assert!(!r.ok, "truncated chain must reject:\n{}", r.render());

        // Missing checkpoint anchor entirely.
        let r = verify_receipt_chain(&receipts, &[], &keyring(), now, None, None);
        assert!(
            !r.ok && r.render().contains("checkpoint anchors"),
            "{}",
            r.render()
        );

        // Replay: duplicate nonce (first receipt repeated as second).
        let mut replayed = receipts.clone();
        replayed[1] = receipts[0].clone();
        let r = verify_receipt_chain(&replayed, &checkpoints, &keyring(), now, None, None);
        assert!(
            !r.ok && r.render().contains("nonce uniqueness (replay)"),
            "{}",
            r.render()
        );

        // Expiry.
        let r = verify_receipt_chain(
            &receipts,
            &checkpoints,
            &keyring(),
            now + 10_000.0,
            None,
            None,
        );
        assert!(
            !r.ok && r.render().contains("[FAIL] receipt expiry"),
            "{}",
            r.render()
        );

        // Wrong policy digest expectation.
        let r = verify_receipt_chain(&receipts, &checkpoints, &keyring(), now, Some("00"), None);
        assert!(
            !r.ok && r.render().contains("[FAIL] policy digest\n")
                || r.render().contains("[FAIL] policy digest"),
            "{}",
            r.render()
        );

        // Unknown key_id.
        let r = verify_receipt_chain(&receipts, &checkpoints, &BTreeMap::new(), now, None, None);
        assert!(
            !r.ok && r.render().contains("unknown/unverifiable key"),
            "{}",
            r.render()
        );

        // Args commitment: correct args pass, altered args fail.
        let args_map: BTreeMap<String, Value> = v["args"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, val)| (k.clone(), val.clone()))
            .collect();
        let r = verify_receipt_chain(
            &receipts,
            &checkpoints,
            &keyring(),
            now,
            None,
            Some(&args_map),
        );
        assert!(r.ok, "correct args must pass:\n{}", r.render());
        let mut bad_args = args_map.clone();
        bad_args.insert(
            "dak-00000000000000000001".to_string(),
            json!({"amount_minor": 999, "card": "4111"}),
        );
        let r = verify_receipt_chain(
            &receipts,
            &checkpoints,
            &keyring(),
            now,
            None,
            Some(&bad_args),
        );
        assert!(
            !r.ok && r.render().contains("redacted args digest"),
            "{}",
            r.render()
        );
    }

    #[test]
    fn issuer_rejects_nonce_replay_and_short_key() {
        assert!(ReceiptIssuer::new("t", b"short".to_vec(), "k").is_err());
        let pack = test_pack();
        let mut issuer = ReceiptIssuer::new("default", KEY.to_vec(), "dak-test-1").unwrap();
        let facts = Facts {
            tool_name: Some("read_file".into()),
            tool_class: "read".into(),
            principal_kind: "agent".into(),
            approval: "verified".into(),
            residency: "allowed".into(),
            provenance: "capability_token".into(),
            args_schema_valid: "yes".into(),
            ..Facts::default()
        };
        let decision = dak_policy::decide_pdp(&facts, &pack);
        let mk = |nonce: &str| IssueArgs {
            facts: facts.clone(),
            decision: decision.clone(),
            monitor: dak_monitor::MonitorVerdict {
                floor: None,
                triggers: vec![],
                alarm: false,
            },
            args: json!({"path": "x"}),
            now: 1_700_000_000,
            nonce: nonce.to_string(),
            enforcement_result: "shadow_not_enforced".into(),
            receipt_id: None,
        };
        assert!(issuer.issue_with_pack(mk("dup"), &pack).is_ok());
        assert!(issuer.issue_with_pack(mk("dup"), &pack).is_err());
        assert_eq!(
            issuer.receipts().len(),
            1,
            "rejected replay must not burn a seq"
        );
    }

    #[test]
    fn rust_issued_chain_verifies_and_checkpoints_every_2() {
        let pack = test_pack();
        let mut issuer = ReceiptIssuer::new("default", KEY.to_vec(), "dak-test-1").unwrap();
        issuer.checkpoint_every = 2;
        for i in 0..3 {
            let facts = Facts {
                tool_name: Some("read_file".into()),
                tool_class: "read".into(),
                principal_kind: "agent".into(),
                approval: "verified".into(),
                residency: "allowed".into(),
                provenance: "capability_token".into(),
                args_schema_valid: "yes".into(),
                ..Facts::default()
            };
            let decision = dak_policy::decide_pdp(&facts, &pack);
            issuer
                .issue_with_pack(
                    IssueArgs {
                        facts,
                        decision,
                        monitor: dak_monitor::MonitorVerdict {
                            floor: None,
                            triggers: vec![],
                            alarm: false,
                        },
                        args: json!({"path": "x"}),
                        now: 1_700_000_000,
                        nonce: format!("n{i}"),
                        enforcement_result: "shadow_not_enforced".into(),
                        receipt_id: None,
                    },
                    &pack,
                )
                .unwrap();
        }
        issuer.checkpoint(1_700_000_010, true);
        let report = verify_receipt_chain(
            &issuer.receipts(),
            &issuer.checkpoints(),
            &keyring(),
            1_700_000_100.0,
            None,
            None,
        );
        assert!(report.ok, "{}", report.render());
        // No raw arg value leaks into the extract.
        let rendered = serde_json::to_string(&issuer.receipts()).unwrap();
        assert!(!rendered.contains("\"x\""), "raw arg leaked: {rendered}");
        let _ = dak_facts::sha256_hex(b"");
    }
}
