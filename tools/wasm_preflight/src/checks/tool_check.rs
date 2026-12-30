//! Tool identity check (gap G-32).
//!
//! The pre-flight kernel previously evaluated arguments against the manifest
//! without ever checking that the tool being called is one the signed manifest
//! declares, so an unknown tool or an empty tool name passed the manifest
//! layer. This check fails closed:
//!
//! * an empty or whitespace-only tool name is refused (`missing_tool`);
//! * a name padded with whitespace is refused (`malformed_tool`);
//! * a manifest without a non-empty `tools` object is refused
//!   (`missing_tool_manifest`);
//! * a tool not declared in `manifest.tools` is refused (`unknown_tool`).
//!
//! The raw tool name is never echoed in the reason.

use super::CheckResult;
use serde_json::Value;

/// Require the called tool to be declared in the signed manifest.
pub fn tool_check(tool: &str, manifest: &Value) -> CheckResult {
    if tool.trim().is_empty() {
        return CheckResult::Refuse("missing_tool".to_string());
    }
    if tool.trim() != tool {
        return CheckResult::Refuse("malformed_tool".to_string());
    }
    let tools = match manifest.get("tools") {
        Some(Value::Object(map)) if !map.is_empty() => map,
        _ => return CheckResult::Refuse("missing_tool_manifest".to_string()),
    };
    if !tools.contains_key(tool) {
        return CheckResult::Refuse("unknown_tool".to_string());
    }
    CheckResult::Allow
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn declared_tool_is_allowed() {
        let manifest = json!({"tools": {"read_meter": {"class": "read"}}});
        assert_eq!(tool_check("read_meter", &manifest), CheckResult::Allow);
    }

    #[test]
    fn unknown_tool_is_refused() {
        let manifest = json!({"tools": {"read_meter": {"class": "read"}}});
        assert_eq!(
            tool_check("delete_everything", &manifest),
            CheckResult::Refuse("unknown_tool".to_string())
        );
    }

    #[test]
    fn empty_and_whitespace_tools_are_refused() {
        let manifest = json!({"tools": {"read_meter": {}}});
        assert_eq!(
            tool_check("", &manifest),
            CheckResult::Refuse("missing_tool".to_string())
        );
        assert_eq!(
            tool_check("   ", &manifest),
            CheckResult::Refuse("missing_tool".to_string())
        );
        assert_eq!(
            tool_check(" read_meter", &manifest),
            CheckResult::Refuse("malformed_tool".to_string())
        );
    }

    #[test]
    fn manifest_without_tools_is_refused() {
        for manifest in [
            json!({}),
            json!({"tools": {}}),
            json!({"tools": []}),
            json!({"tools": null}),
        ] {
            assert_eq!(
                tool_check("read_meter", &manifest),
                CheckResult::Refuse("missing_tool_manifest".to_string())
            );
        }
    }

    #[test]
    fn reason_never_echoes_the_tool_name() {
        let manifest = json!({"tools": {"read_meter": {}}});
        match tool_check("secret_tool_name", &manifest) {
            CheckResult::Refuse(reason) => assert!(!reason.contains("secret_tool_name")),
            other => panic!("unexpected verdict: {other:?}"),
        }
    }
}
