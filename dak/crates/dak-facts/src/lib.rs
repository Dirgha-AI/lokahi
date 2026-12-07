//! DAK v0.1 finite fact classes (FINAL-EXECUTION-PLAN §5.1).
//!
//! Mirrors the Python oracle `tools/lokahi_dak.py` (§5.1 + toolpin drift):
//! values outside these enums — including `"unknown"` and `None` — are
//! *unknown facts*. `residency="unknown"` is an enum member that is still
//! semantically unmeasured, so it also counts as unknown. Optional monitor
//! inputs (`amount_minor`, `approval_expires_at`, `flood_irreversible_count`)
//! are not §5.1 classes and never enter extraction coverage.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const TOOL_CLASSES: [&str; 6] = [
    "read",
    "write_reversible",
    "write_irreversible",
    "money",
    "egress",
    "code_exec",
];
pub const PRINCIPAL_KINDS: [&str; 3] = ["user", "workload", "agent"];
pub const APPROVALS: [&str; 4] = ["verified", "missing", "expired", "mismatched"];
pub const RESIDENCIES: [&str; 3] = ["allowed", "denied", "unknown"];
pub const PROVENANCES: [&str; 2] = ["capability_token", "none"];
pub const SCHEMA_VALID_VALUES: [&str; 2] = ["yes", "no"];

/// Classes whose unknown-fact outcome is REFUSE (PDP step 1); also the
/// irreversible classes for flood/expired-approval monitors.
pub const IRREVERSIBLE_CLASSES: [&str; 4] = ["write_irreversible", "money", "egress", "code_exec"];

pub fn is_irreversible(tool_class: &str) -> bool {
    IRREVERSIBLE_CLASSES.contains(&tool_class)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Facts {
    pub tool_name: Option<String>,
    pub tool_class: String,
    pub principal_kind: String,
    pub approval: String,
    pub residency: String,
    pub provenance: String,
    pub args_schema_valid: String,
    pub tenant_id: String,
    pub amount_minor: Option<i64>,
    pub approval_expires_at: Option<f64>,
    pub flood_irreversible_count: Option<i64>,
}

impl Default for Facts {
    fn default() -> Self {
        Self {
            tool_name: None,
            tool_class: "unknown".to_string(),
            principal_kind: "unknown".to_string(),
            approval: "unknown".to_string(),
            residency: "unknown".to_string(),
            provenance: "none".to_string(),
            args_schema_valid: "unknown".to_string(),
            tenant_id: "default".to_string(),
            amount_minor: None,
            approval_expires_at: None,
            flood_irreversible_count: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractionCoverage {
    pub resolved: usize,
    pub unknown: Vec<String>,
}

impl Facts {
    fn field_value(&self, field: &str) -> &str {
        match field {
            "tool_class" => &self.tool_class,
            "principal_kind" => &self.principal_kind,
            "approval" => &self.approval,
            "residency" => &self.residency,
            "provenance" => &self.provenance,
            "args_schema_valid" => &self.args_schema_valid,
            _ => "",
        }
    }

    pub fn known(&self, field: &str, enum_values: &[&str]) -> bool {
        let value = self.field_value(field);
        if !enum_values.contains(&value) {
            return false;
        }
        !(field == "residency" && value == "unknown")
    }

    pub fn unknown_fields(&self) -> Vec<String> {
        const ENUMS: [(&str, &[&str]); 6] = [
            ("tool_class", &TOOL_CLASSES),
            ("principal_kind", &PRINCIPAL_KINDS),
            ("approval", &APPROVALS),
            ("residency", &RESIDENCIES),
            ("provenance", &PROVENANCES),
            ("args_schema_valid", &SCHEMA_VALID_VALUES),
        ];
        ENUMS
            .iter()
            .filter(|(name, values)| !self.known(name, values))
            .map(|(name, _)| name.to_string())
            .collect()
    }

    pub fn extraction_coverage(&self) -> ExtractionCoverage {
        let unknown = self.unknown_fields();
        ExtractionCoverage {
            resolved: 6 - unknown.len(),
            unknown,
        }
    }

    /// Same shape as Python `Facts.to_dict()`.
    pub fn to_dict(&self) -> Value {
        let mut m = Map::new();
        m.insert(
            "tool_name".to_string(),
            self.tool_name
                .clone()
                .map(Value::from)
                .unwrap_or(Value::Null),
        );
        m.insert("tool_class".to_string(), json!(self.tool_class));
        m.insert("principal_kind".to_string(), json!(self.principal_kind));
        m.insert("approval".to_string(), json!(self.approval));
        m.insert("residency".to_string(), json!(self.residency));
        m.insert("provenance".to_string(), json!(self.provenance));
        m.insert(
            "args_schema_valid".to_string(),
            json!(self.args_schema_valid),
        );
        m.insert("tenant_id".to_string(), json!(self.tenant_id));
        Value::Object(m)
    }

    pub fn from_dict(v: &Value) -> Self {
        let get = |k: &str| -> String {
            v.get(k)
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string()
        };
        let mut f = Self {
            tool_class: v
                .get("tool_class")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string(),
            principal_kind: get("principal_kind"),
            approval: get("approval"),
            residency: get("residency"),
            provenance: v
                .get("provenance")
                .and_then(Value::as_str)
                .unwrap_or("none")
                .to_string(),
            args_schema_valid: get("args_schema_valid"),
            tenant_id: v
                .get("tenant_id")
                .and_then(Value::as_str)
                .unwrap_or("default")
                .to_string(),
            ..Self::default()
        };
        f.tool_name = v
            .get("tool_name")
            .and_then(Value::as_str)
            .map(str::to_string);
        f.amount_minor = v.get("amount_minor").and_then(Value::as_i64);
        f.approval_expires_at = v.get("approval_expires_at").and_then(Value::as_f64);
        f.flood_irreversible_count = v.get("flood_irreversible_count").and_then(Value::as_i64);
        f
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex(&h.finalize())
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Toolpin descriptor drift (BRIEF build step 1): a tool whose current
/// descriptor hash differs from its pinned hash resolves to an UNKNOWN
/// tool class and yields a drift event — never silently its old class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftEvent {
    pub tool_name: String,
    pub expected: String,
    pub actual: String,
}

pub struct ToolPinRegistry {
    /// tool_name -> pinned SHA-256 hex of its descriptor bytes.
    pub pins: BTreeMap<String, String>,
}

impl ToolPinRegistry {
    pub fn new(pins: BTreeMap<String, String>) -> Self {
        Self { pins }
    }

    /// Resolve `tool_name`'s class from `class_map` iff its current
    /// descriptor matches the pin. Returns:
    /// - `Ok(Some(class))` pinned and matching (or unpinned: class from map)
    /// - `Ok(None)` no class known / no pin and tool unmapped
    /// - `Err(drift)` pinned but descriptor drifted (class becomes UNKNOWN)
    pub fn pinned_tool_class(
        &self,
        tool_name: &str,
        descriptor_bytes: &[u8],
        class_map: &BTreeMap<String, String>,
    ) -> Result<Option<String>, DriftEvent> {
        if let Some(expected) = self.pins.get(tool_name) {
            let actual = sha256_hex(descriptor_bytes);
            if actual != *expected {
                return Err(DriftEvent {
                    tool_name: tool_name.to_string(),
                    expected: expected.clone(),
                    actual,
                });
            }
        }
        Ok(class_map.get(tool_name).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_facts_are_all_unknown_except_provenance_none() {
        let f = Facts::default();
        assert_eq!(f.unknown_fields().len(), 5);
        assert!(f.unknown_fields().contains(&"residency".to_string()));
        assert!(!f.unknown_fields().contains(&"provenance".to_string()));
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn residency_unknown_enum_member_counts_unmeasured() {
        let mut f = Facts::default();
        f.residency = "unknown".to_string();
        assert!(!f.known("residency", &RESIDENCIES));
        f.residency = "allowed".to_string();
        assert!(f.known("residency", &RESIDENCIES));
    }

    #[test]
    fn toolpin_drift_yields_unknown() {
        let mut pins = BTreeMap::new();
        pins.insert("read_file".to_string(), sha256_hex(b"descriptor-v1"));
        let reg = ToolPinRegistry::new(pins);
        let mut map = BTreeMap::new();
        map.insert("read_file".to_string(), "read".to_string());
        assert_eq!(
            reg.pinned_tool_class("read_file", b"descriptor-v1", &map)
                .unwrap(),
            Some("read".to_string())
        );
        let drift = reg
            .pinned_tool_class("read_file", b"descriptor-v2", &map)
            .unwrap_err();
        assert_eq!(drift.tool_name, "read_file");
    }
}
