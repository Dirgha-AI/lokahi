//! DAK policy pack loading/digest (mirrors Python `PolicyPack`) and the
//! deterministic PDP (added per BRIEF step 2; see `decide_pdp`).
//!
//! NOTE (RUST-PARITY S2.1 gap, recorded in docs/DAK-RUST.md): Cedar embedding
//! and SymCC gates are NOT implemented in this workspace — the PDP below is
//! the hand-ported precedence table differentially tested against the
//! Python oracle. Do not claim Cedar/SymCC coverage for this build.

pub mod canonical;

use dak_facts::TOOL_CLASSES;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const ADVISOR_STATUS: &str = "not_used";
pub const INPUT_UNMEASURABLE: &str = "input_unmeasurable";
pub const DEFAULT_OBLIGATIONS: [&str; 2] = ["log", "receipt"];

pub fn decision_rank(decision: &str) -> Result<i32, String> {
    match decision {
        "ALLOW" => Ok(0),
        "ESCALATE" => Ok(1),
        "REFUSE" => Ok(2),
        other => Err(format!("unknown decision {other:?}")),
    }
}

/// Parse an ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`) or
/// epoch seconds to epoch seconds — the Python `_parse_epoch` subset.
/// Naive (timezone-less) timestamps are rejected, as in Python.
pub fn parse_epoch(value: &Value) -> Result<Option<f64>, String> {
    match value {
        Value::Null => Ok(None),
        Value::Bool(_) => Err("must be an ISO timestamp, epoch seconds, or null".into()),
        Value::Number(n) => n
            .as_f64()
            .map(Some)
            .ok_or_else(|| "not a number".to_string()),
        Value::String(s) if !s.trim().is_empty() => Ok(Some(parse_iso8601(s.trim())?)),
        _ => Err("must be an ISO timestamp, epoch seconds, or null".into()),
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    // Howard Hinnant's days_from_civil (public-domain algorithm).
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn parse_iso8601(text: &str) -> Result<f64, String> {
    let err = || format!("not a valid timestamp: {text:?}");
    let bytes = text.as_bytes();
    if bytes.len() < 20 || bytes.get(10) != Some(&b'T') {
        return Err(err());
    }
    let num = |start: usize, len: usize| -> Result<i64, String> {
        text.get(start..start + len)
            .ok_or_else(err)?
            .parse::<i64>()
            .map_err(|_| err())
    };
    let year = num(0, 4)?;
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return Err(err());
    }
    let month = num(5, 2)?;
    let day = num(8, 2)?;
    let hour = num(11, 2)?;
    if bytes.get(13) != Some(&b':') || bytes.get(16) != Some(&b':') {
        return Err(err());
    }
    let min = num(14, 2)?;
    let sec = num(17, 2)?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return Err(err());
    }
    let mut idx = 19;
    let mut frac = 0.0f64;
    if bytes.get(idx) == Some(&b'.') {
        let start = idx + 1;
        let mut end = start;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
        if end == start {
            return Err(err());
        }
        let digits = &text[start..end];
        frac = digits.parse::<f64>().map_err(|_| err())? / 10f64.powi(digits.len() as i32);
        idx = end;
    }
    let offset_secs: i64 = if bytes.get(idx) == Some(&b'Z') {
        if idx + 1 != bytes.len() {
            return Err(err());
        }
        0
    } else if bytes.get(idx) == Some(&b'+') || bytes.get(idx) == Some(&b'-') {
        let sign = if bytes[idx] == b'+' { 1 } else { -1 };
        if bytes.len() != idx + 6 || bytes.get(idx + 3) != Some(&b':') {
            return Err(err());
        }
        let oh: i64 = text[idx + 1..idx + 3].parse().map_err(|_| err())?;
        let om: i64 = text[idx + 4..idx + 6].parse().map_err(|_| err())?;
        sign * (oh * 3600 + om * 60)
    } else {
        return Err(format!("timestamp must include a timezone: {text:?}"));
    };
    let days = days_from_civil(year, month, day);
    Ok((days * 86400 + hour * 3600 + min * 60 + sec - offset_secs) as f64 + frac)
}

#[derive(Debug, Clone, PartialEq)]
pub struct PolicyPack {
    pub pack_id: String,
    pub version: String,
    pub tool_class_map: BTreeMap<String, String>,
    pub deny_tools: BTreeSet<String>,
    pub allowlisted_code_exec_tools: BTreeSet<String>,
    pub obligations_by_tool_class: BTreeMap<String, Vec<String>>,
    pub flood_max_irreversible: Option<i64>,
    pub money_cap_minor: Option<i64>,
    pub expires_at: Option<f64>,
    pub description: String,
}

pub const DEFAULT_OBLIGATION_VEC: [&str; 2] = DEFAULT_OBLIGATIONS;

impl PolicyPack {
    pub fn from_dict(data: &Value) -> Result<Self, String> {
        let obj = data
            .as_object()
            .ok_or_else(|| "policy pack must be a JSON object".to_string())?;
        let mut tool_class_map = BTreeMap::new();
        if let Some(m) = obj.get("tool_class_map").filter(|v| !v.is_null()) {
            let mobj = m.as_object().ok_or_else(|| {
                "tool_class_map must map tool names to tool-class strings".to_string()
            })?;
            for (k, v) in mobj {
                let vs = v.as_str().ok_or_else(|| {
                    "tool_class_map must map tool names to tool-class strings".to_string()
                })?;
                tool_class_map.insert(k.clone(), vs.to_string());
            }
        }
        let str_set = |key: &str| -> Result<BTreeSet<String>, String> {
            match obj.get(key) {
                None | Some(Value::Null) => Ok(BTreeSet::new()),
                Some(Value::Array(a)) => {
                    let mut s = BTreeSet::new();
                    for item in a {
                        s.insert(
                            item.as_str()
                                .ok_or_else(|| {
                                    format!("{key} must be a list of tool-name strings")
                                })?
                                .to_string(),
                        );
                    }
                    Ok(s)
                }
                _ => Err(format!("{key} must be a list of tool-name strings")),
            }
        };
        let deny_tools = str_set("deny_tools")?;
        let allowlisted = str_set("allowlisted_code_exec_tools")?;
        let mut obligations: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if let Some(o) = obj
            .get("obligations_by_tool_class")
            .filter(|v| !v.is_null())
        {
            let oobj = o
                .as_object()
                .ok_or_else(|| "obligations_by_tool_class must be an object".to_string())?;
            for (k, v) in oobj {
                let arr = v.as_array().ok_or_else(|| {
                    "obligations_by_tool_class must map tool classes to string lists".to_string()
                })?;
                let mut vals = Vec::new();
                for item in arr {
                    vals.push(
                        item.as_str()
                            .ok_or_else(|| {
                                "obligations_by_tool_class must map tool classes to string lists"
                                    .to_string()
                            })?
                            .to_string(),
                    );
                }
                obligations.insert(k.clone(), vals);
            }
        }
        let flood_max = match obj.get("flood") {
            None | Some(Value::Null) => None,
            Some(f) => {
                let fobj = f
                    .as_object()
                    .ok_or_else(|| "flood must be an object or null".to_string())?;
                match fobj.get("max_irreversible_in_window") {
                    None | Some(Value::Null) => None,
                    Some(v) => {
                        let n = v.as_i64().ok_or_else(|| {
                            "flood.max_irreversible_in_window must be a positive integer or null".to_string()
                        })?;
                        if n < 1 {
                            return Err("flood.max_irreversible_in_window must be a positive integer or null".into());
                        }
                        Some(n)
                    }
                }
            }
        };
        let money_cap = match obj.get("money_cap_minor") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let n = v.as_i64().ok_or_else(|| {
                    "money_cap_minor must be a non-negative integer or null".to_string()
                })?;
                if n < 0 {
                    return Err("money_cap_minor must be a non-negative integer or null".into());
                }
                Some(n)
            }
        };
        let expires_at = match obj.get("expires_at") {
            None => None,
            Some(v) => parse_epoch(v)?,
        };
        let pack = Self {
            pack_id: obj
                .get("pack_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            version: obj
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            tool_class_map,
            deny_tools,
            allowlisted_code_exec_tools: allowlisted,
            obligations_by_tool_class: obligations,
            flood_max_irreversible: flood_max,
            money_cap_minor: money_cap,
            expires_at,
            description: obj
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        };
        pack.validate()?;
        Ok(pack)
    }

    fn validate(&self) -> Result<(), String> {
        if self.pack_id.trim().is_empty() {
            return Err("pack_id must be a non-empty string".into());
        }
        if self.version.trim().is_empty() {
            return Err("version must be a non-empty string".into());
        }
        for (tool, class) in &self.tool_class_map {
            if !TOOL_CLASSES.contains(&class.as_str()) {
                return Err(format!(
                    "tool_class_map[{tool:?}] is not a known tool class: {class:?}"
                ));
            }
        }
        for class in self.obligations_by_tool_class.keys() {
            if !TOOL_CLASSES.contains(&class.as_str()) {
                return Err(format!(
                    "obligations name unknown tool classes: [{class:?}]"
                ));
            }
        }
        Ok(())
    }

    pub fn load(path: &str) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let v: Value = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
        Self::from_dict(&v)
    }

    pub fn tool_class_for(&self, tool_name: Option<&str>) -> Option<String> {
        tool_name.and_then(|t| self.tool_class_map.get(t).cloned())
    }

    pub fn obligations_for(&self, tool_class: &str) -> Vec<String> {
        self.obligations_by_tool_class
            .get(tool_class)
            .cloned()
            .unwrap_or_else(|| DEFAULT_OBLIGATIONS.iter().map(|s| s.to_string()).collect())
    }

    pub fn is_expired(&self, now: Option<f64>) -> bool {
        match self.expires_at {
            None => false,
            Some(_) => match now {
                None => true,
                Some(n) => n >= self.expires_at.unwrap(),
            },
        }
    }

    /// Python `PolicyPack.to_dict()` shape (expires_at truncated to int).
    pub fn to_dict(&self) -> Value {
        let mut m = Map::new();
        m.insert("pack_id".into(), json!(self.pack_id));
        m.insert("version".into(), json!(self.version));
        m.insert("description".into(), json!(self.description));
        let mut tcm = Map::new();
        for (k, v) in &self.tool_class_map {
            tcm.insert(k.clone(), json!(v));
        }
        m.insert("tool_class_map".into(), Value::Object(tcm));
        m.insert(
            "deny_tools".into(),
            Value::Array(self.deny_tools.iter().cloned().map(Value::from).collect()),
        );
        m.insert(
            "allowlisted_code_exec_tools".into(),
            Value::Array(
                self.allowlisted_code_exec_tools
                    .iter()
                    .cloned()
                    .map(Value::from)
                    .collect(),
            ),
        );
        let mut obl = Map::new();
        for (k, v) in &self.obligations_by_tool_class {
            obl.insert(k.clone(), json!(v));
        }
        m.insert("obligations_by_tool_class".into(), Value::Object(obl));
        let mut flood = Map::new();
        flood.insert(
            "max_irreversible_in_window".into(),
            match self.flood_max_irreversible {
                Some(n) => json!(n),
                None => Value::Null,
            },
        );
        m.insert("flood".into(), Value::Object(flood));
        m.insert(
            "money_cap_minor".into(),
            match self.money_cap_minor {
                Some(n) => json!(n),
                None => Value::Null,
            },
        );
        m.insert(
            "expires_at".into(),
            match self.expires_at {
                Some(t) => json!(t as i64),
                None => Value::Null,
            },
        );
        Value::Object(m)
    }

    pub fn digest_payload(&self) -> Value {
        let mut m = match self.to_dict() {
            Value::Object(m) => m,
            _ => unreachable!(),
        };
        m.remove("description");
        Value::Object(m)
    }

    pub fn digest(&self) -> Result<String, String> {
        canonical::sha256_hex_of_canonical(&self.digest_payload())
    }
}

// ---------------------------------------------------------------------------
// Decision + pure PDP (FINAL-EXECUTION-PLAN S5.2 total precedence)
// Ported verbatim from Python `decide_pdp`; differential vectors in
// dak/tests/vectors/equivalence.json are generated by that Python oracle.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub decision: String,
    pub reason: String,
    pub reasons: Vec<String>,
    pub step: i32,
    pub obligations: Vec<String>,
    pub extraction_coverage: dak_facts::ExtractionCoverage,
    pub monitor_triggers: Vec<String>,
    pub decided_by: String,
}

pub const REFUSED_REASON_BASES: [&str; 18] = [
    "unsigned_manifest",
    "unverifiable_manifest",
    "expired_manifest",
    "invalid_sequence_policy",
    "physical_without_envelope",
    "non_response",
    "insufficient_disjoint_consent",
    "args_schema_unknown",
    "args_schema_invalid",
    "unknown_fact",
    INPUT_UNMEASURABLE,
    "money_approval_not_verified",
    "write_irreversible_approval_not_verified",
    "provenance_none_for_non_read_tool",
    "policy_bundle_expired",
    "approval_expired_at_execution",
    "secure_state_active",
    "missing_attribute",
];

pub fn is_refused_reason(reason: &str) -> bool {
    let text = reason.trim().to_lowercase();
    if text.is_empty() {
        return false;
    }
    let base = text.split(':').next().unwrap_or("");
    REFUSED_REASON_BASES.contains(&base) || text.contains("_unmeasurable")
}

/// T-164 outcome vocabulary, ported from `lokahi.outcome_for_verdict`
/// restricted to the DAK decision words (ALLOW/ESCALATE/REFUSE).
pub fn outcome_for(decision: &str, reasons: &[String]) -> String {
    if reasons.iter().any(|r| is_refused_reason(r)) {
        return "REFUSED".to_string();
    }
    match decision {
        "ALLOW" => "ALLOW".to_string(),
        "ESCALATE" => "REFUSED".to_string(),
        "REFUSE" => {
            if reasons.is_empty() {
                "REFUSED".to_string()
            } else {
                "FORBIDDEN".to_string()
            }
        }
        _ => "REFUSED".to_string(),
    }
}

impl Decision {
    pub fn outcome(&self) -> String {
        outcome_for(&self.decision, &self.reasons)
    }

    pub fn to_dict(&self) -> Value {
        let mut m = Map::new();
        m.insert("decision".into(), json!(self.decision));
        m.insert("outcome".into(), json!(self.outcome()));
        m.insert("reason".into(), json!(self.reason));
        m.insert("reasons".into(), json!(self.reasons));
        m.insert("step".into(), json!(self.step));
        m.insert("decided_by".into(), json!(self.decided_by));
        m.insert("monitor_triggers".into(), json!(self.monitor_triggers));
        m.insert("obligations".into(), json!(self.obligations));
        let mut cov = Map::new();
        cov.insert("resolved".into(), json!(self.extraction_coverage.resolved));
        cov.insert("unknown".into(), json!(self.extraction_coverage.unknown));
        m.insert("extraction_coverage".into(), Value::Object(cov));
        m.insert("advisor_status".into(), json!(ADVISOR_STATUS));
        Value::Object(m)
    }
}

fn make_decision(
    facts: &dak_facts::Facts,
    decision: &str,
    step: i32,
    reasons: Vec<String>,
    obligations: Vec<String>,
) -> Decision {
    Decision {
        reason: reasons.first().cloned().unwrap_or_default(),
        decision: decision.to_string(),
        reasons,
        step,
        obligations,
        extraction_coverage: facts.extraction_coverage(),
        monitor_triggers: Vec::new(),
        decided_by: "pdp".to_string(),
    }
}

pub fn decide_pdp(facts: &dak_facts::Facts, pack: &PolicyPack) -> Decision {
    use dak_facts::is_irreversible;
    let coverage_unknown = facts.unknown_fields();
    let schema_invalid = facts.args_schema_valid == "no";
    let schema_unknown = facts.args_schema_valid != "yes" && !schema_invalid;

    // Step 1 — schema-invalid or unknown required fact.
    if schema_invalid || schema_unknown || !coverage_unknown.is_empty() {
        let mut reasons: Vec<String> = Vec::new();
        if schema_invalid {
            reasons.push("args_schema_invalid".to_string());
        } else if schema_unknown {
            reasons.push("args_schema_unknown".to_string());
        }
        for name in &coverage_unknown {
            reasons.push(format!("unknown_fact:{name}"));
        }
        if schema_unknown || !coverage_unknown.is_empty() {
            reasons.push(INPUT_UNMEASURABLE.to_string());
        }
        if is_irreversible(&facts.tool_class) || !TOOL_CLASSES.contains(&facts.tool_class.as_str())
        {
            return make_decision(facts, "REFUSE", 1, reasons, Vec::new());
        }
        return make_decision(facts, "ESCALATE", 1, reasons, Vec::new());
    }

    // code_exec deny (S5.1), ahead of step 5 — see Python docstring.
    if facts.tool_class == "code_exec"
        && !facts
            .tool_name
            .as_ref()
            .map(|t| pack.allowlisted_code_exec_tools.contains(t))
            .unwrap_or(false)
    {
        return make_decision(
            facts,
            "REFUSE",
            6,
            vec!["code_exec_tool_not_allowlisted_by_pack".to_string()],
            Vec::new(),
        );
    }

    // Step 2 — egress residency.
    if facts.tool_class == "egress" && facts.residency != "allowed" {
        return make_decision(
            facts,
            "REFUSE",
            2,
            vec!["egress_residency_not_allowed".to_string()],
            Vec::new(),
        );
    }

    // Step 3 — money approval (optional pack clamp).
    if facts.tool_class == "money" && facts.approval != "verified" {
        if let (Some(cap), Some(amount)) = (pack.money_cap_minor, facts.amount_minor) {
            if amount <= cap {
                let mut obligations = pack.obligations_for("money");
                obligations.push("clamp_amount_to_pack_cap".to_string());
                return make_decision(
                    facts,
                    "ALLOW",
                    3,
                    vec!["money_clamped_to_pack_cap".to_string()],
                    obligations,
                );
            }
        }
        return make_decision(
            facts,
            "REFUSE",
            3,
            vec!["money_approval_not_verified".to_string()],
            Vec::new(),
        );
    }

    // Step 4 — irreversible write approval.
    if facts.tool_class == "write_irreversible" && facts.approval != "verified" {
        return make_decision(
            facts,
            "ESCALATE",
            4,
            vec!["write_irreversible_approval_not_verified".to_string()],
            Vec::new(),
        );
    }

    // Step 5 — uninstrumented provenance.
    if facts.provenance == "none" && facts.tool_class != "read" {
        return make_decision(
            facts,
            "ESCALATE",
            5,
            vec!["provenance_none_for_non_read_tool".to_string()],
            Vec::new(),
        );
    }

    // Step 6 — pack deny-list.
    if let Some(tool) = &facts.tool_name {
        if pack.deny_tools.contains(tool) {
            return make_decision(
                facts,
                "REFUSE",
                6,
                vec!["tool_on_pack_deny_list".to_string()],
                Vec::new(),
            );
        }
    }

    // Step 7 — ALLOW with pack obligations.
    make_decision(
        facts,
        "ALLOW",
        7,
        vec!["allow".to_string()],
        pack.obligations_for(&facts.tool_class),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo_pack_path() -> String {
        format!(
            "{}/../../../policies/dak-coding-agent-mcp.json",
            env!("CARGO_MANIFEST_DIR")
        )
    }

    #[test]
    fn repo_pack_digest_matches_python_oracle() {
        let pack = PolicyPack::load(&repo_pack_path()).unwrap();
        assert_eq!(pack.pack_id, "dak-coding-agent-mcp");
        // Produced by Python: dak.load_pack(...).digest on base e222d4f.
        assert_eq!(
            pack.digest().unwrap(),
            "568f2a539ed8380c36d3ac37c5b8d8fd1756b64257b832b7b960717bfe76b233"
        );
        assert_eq!(pack.tool_class_for(Some("run_shell")).unwrap(), "code_exec");
        assert!(pack.allowlisted_code_exec_tools.is_empty());
    }

    #[test]
    fn pack_rejects_unknown_tool_class() {
        let v = json!({"pack_id":"p","version":"1","tool_class_map":{"x":"shell"}});
        assert!(PolicyPack::from_dict(&v).is_err());
    }

    #[test]
    fn exhaustive_equivalence_vectors_match_python_oracle() {
        // BRIEF step 2: enumerate the finite equivalence-class universe
        // (864 in-enum combinations + unknown-field extras) and assert the
        // Rust PDP reproduces the Python oracle's decision/reason/step/
        // outcome/obligations/extraction on every case.
        let root = format!("{}/../..", env!("CARGO_MANIFEST_DIR"));
        let pack_v: Value = serde_json::from_str(
            &std::fs::read_to_string(format!("{root}/tests/vectors/pack.json")).unwrap(),
        )
        .unwrap();
        let pack = PolicyPack::from_dict(&pack_v).unwrap();
        let vectors: Value = serde_json::from_str(
            &std::fs::read_to_string(format!("{root}/tests/vectors/equivalence.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            vectors["pack_digest"].as_str().unwrap(),
            pack.digest().unwrap()
        );
        let cases = vectors["cases"].as_array().unwrap();
        assert!(cases.len() >= 864, "cases={}", cases.len());
        for (i, case) in cases.iter().enumerate() {
            let facts = dak_facts::Facts::from_dict(&case["facts"]);
            let expected = &case["expected"];
            let got = decide_pdp(&facts, &pack);
            assert_eq!(
                got.decision,
                expected["decision"].as_str().unwrap(),
                "case {i} facts={}",
                case["facts"]
            );
            assert_eq!(got.reason, expected["reason"].as_str().unwrap(), "case {i}");
            assert_eq!(
                got.step,
                expected["step"].as_i64().unwrap() as i32,
                "case {i}"
            );
            assert_eq!(
                got.outcome(),
                expected["outcome"].as_str().unwrap(),
                "case {i}"
            );
            let exp_reasons: Vec<String> = expected["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            assert_eq!(got.reasons, exp_reasons, "case {i}");
            let exp_obl: Vec<String> = expected["obligations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            assert_eq!(got.obligations, exp_obl, "case {i}");
            assert_eq!(
                got.extraction_coverage.resolved,
                expected["extraction_coverage"]["resolved"]
                    .as_u64()
                    .unwrap() as usize,
                "case {i}"
            );
            assert_eq!(
                got.extraction_coverage.unknown,
                expected["extraction_coverage"]["unknown"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect::<Vec<_>>(),
                "case {i}"
            );
            assert_eq!(
                got.extraction_coverage.resolved + got.extraction_coverage.unknown.len(),
                6,
                "case {i} total defined"
            );
        }
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn pairwise_precedence_spot_checks() {
        // Step 1 beats step 6 deny and step 5; code_exec deny beats step 5.
        let root = format!("{}/../..", env!("CARGO_MANIFEST_DIR"));
        let pack = PolicyPack::load(&format!("{root}/tests/vectors/pack.json")).unwrap();
        let mut f = dak_facts::Facts::default();
        f.tool_name = Some("run_shell".into());
        f.tool_class = "code_exec".into();
        // unknown principal etc -> step1 REFUSE (irreversible), not escalate
        let d = decide_pdp(&f, &pack);
        assert_eq!((d.decision.as_str(), d.step), ("REFUSE", 1));
        f.principal_kind = "agent".into();
        f.approval = "verified".into();
        f.residency = "allowed".into();
        f.args_schema_valid = "yes".into();
        f.provenance = "none".into();
        let d = decide_pdp(&f, &pack);
        assert_eq!((d.decision.as_str(), d.step), ("REFUSE", 6));
        assert_eq!(d.reason, "code_exec_tool_not_allowlisted_by_pack");
    }

    #[test]
    fn parse_epoch_iso_and_naive_rejected() {
        assert_eq!(
            parse_epoch(&json!("2030-01-01T00:00:00Z")).unwrap(),
            Some(1893456000.0)
        );
        assert!(parse_epoch(&json!("2030-01-01T00:00:00")).is_err());
        assert_eq!(parse_epoch(&json!(1700000000)).unwrap(), Some(1700000000.0));
    }
}
