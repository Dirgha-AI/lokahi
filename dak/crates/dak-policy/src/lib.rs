//! DAK policy pack loading/digest (mirrors Python `PolicyPack`) and the
//! deterministic PDP (added per BRIEF step 2; see `decide_pdp`).
//!
//! NOTE (RUST-PARITY S2.1 gap, recorded in docs/DAK-RUST.md): Cedar embedding
//! and SymCC gates are NOT implemented in this workspace — the PDP below is
//! the hand-ported precedence table differentially tested against the
//! Python oracle. Do not claim Cedar/SymCC coverage for this build.

pub mod canonical;

use dak_facts::{TOOL_CLASSES};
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
        frac = digits.parse::<f64>().map_err(|_| err())?
            / 10f64.powi(digits.len() as i32);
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
            let mobj = m
                .as_object()
                .ok_or_else(|| "tool_class_map must map tool names to tool-class strings".to_string())?;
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
                                .ok_or_else(|| format!("{key} must be a list of tool-name strings"))?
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
        if let Some(o) = obj.get("obligations_by_tool_class").filter(|v| !v.is_null()) {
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
                            .ok_or_else(|| "obligations_by_tool_class must map tool classes to string lists".to_string())?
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
                return Err(format!("obligations name unknown tool classes: [{class:?}]"));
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
            .unwrap_or_else(|| {
                DEFAULT_OBLIGATIONS
                    .iter()
                    .map(|s| s.to_string())
                    .collect()
            })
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
    fn parse_epoch_iso_and_naive_rejected() {
        assert_eq!(
            parse_epoch(&json!("2030-01-01T00:00:00Z")).unwrap(),
            Some(1893456000.0)
        );
        assert!(parse_epoch(&json!("2030-01-01T00:00:00")).is_err());
        assert_eq!(parse_epoch(&json!(1700000000)).unwrap(), Some(1700000000.0));
    }
}
