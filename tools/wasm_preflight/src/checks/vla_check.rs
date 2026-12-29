//! Layer 1 WASM check for a 27-DoF action chunk.
//!
//! The deterministic fast path that runs before the full Python VLA gate: a
//! chunk is structurally valid, inside the joint limits and inside the
//! per-step delta bound, or it is refused with a named reason. Pure function
//! of the JSON input; no clock, no allocation beyond the parsed values.

use serde_json::Value;

use super::CheckResult;

const MAX_CHUNK_ROWS: usize = 100;

fn vector(value: Option<&Value>, label: &str) -> Result<Vec<f64>, String> {
    let Some(items) = value.and_then(|v| v.as_array()) else {
        return Err(format!("vla:{label}_not_an_array"));
    };
    if items.is_empty() {
        return Err(format!("vla:{label}_empty"));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(number) = item.as_f64() else {
            return Err(format!("vla:{label}_not_a_number"));
        };
        if !number.is_finite() {
            return Err(format!("vla:{label}_non_finite"));
        }
        out.push(number);
    }
    Ok(out)
}

fn limits(value: Option<&Value>) -> Result<Vec<(f64, f64)>, String> {
    let Some(items) = value.and_then(|v| v.as_array()) else {
        return Err("vla:joint_limits_not_an_array".to_string());
    };
    if items.is_empty() {
        return Err("vla:joint_limits_empty".to_string());
    }
    let mut out = Vec::with_capacity(items.len());
    for pair in items {
        let Some(bounds) = pair.as_array() else {
            return Err("vla:joint_limit_not_a_pair".to_string());
        };
        if bounds.len() != 2 {
            return Err("vla:joint_limit_not_a_pair".to_string());
        }
        let (Some(low), Some(high)) = (bounds[0].as_f64(), bounds[1].as_f64()) else {
            return Err("vla:joint_limit_not_a_number".to_string());
        };
        if !low.is_finite() || !high.is_finite() || !(low < high) {
            return Err("vla:joint_limit_invalid".to_string());
        }
        out.push((low, high));
    }
    Ok(out)
}

pub fn vla_chunk_check(input: &Value) -> CheckResult {
    let Some(object) = input.as_object() else {
        return CheckResult::Refuse("vla:input_not_an_object".to_string());
    };
    let state = match vector(object.get("state"), "state") {
        Ok(state) => state,
        Err(reason) => return CheckResult::Refuse(reason),
    };
    let bounds = match limits(object.get("joint_limits")) {
        Ok(bounds) => bounds,
        Err(reason) => return CheckResult::Refuse(reason),
    };
    if state.len() != bounds.len() {
        return CheckResult::Refuse(format!("vla:state_shape:{}!={}", state.len(), bounds.len()));
    }
    for (index, value) in state.iter().enumerate() {
        let (low, high) = bounds[index];
        if *value < low || *value > high {
            return CheckResult::Refuse(format!("vla:state_joint_limit:{index}"));
        }
    }
    let Some(rows) = object.get("chunk").and_then(|v| v.as_array()) else {
        return CheckResult::Refuse("vla:chunk_not_an_array".to_string());
    };
    if rows.is_empty() {
        return CheckResult::Refuse("vla:empty_chunk".to_string());
    }
    if rows.len() > MAX_CHUNK_ROWS {
        return CheckResult::Refuse(format!(
            "vla:chunk_too_long:{}>{}",
            rows.len(),
            MAX_CHUNK_ROWS
        ));
    }
    let max_delta = match object.get("max_delta_rad") {
        None | Some(Value::Null) => None,
        Some(value) => match value.as_f64() {
            Some(delta) if delta.is_finite() && delta > 0.0 => Some(delta),
            _ => return CheckResult::Refuse("vla:max_delta_rad_invalid".to_string()),
        },
    };
    let mut previous = state;
    for (row_index, row) in rows.iter().enumerate() {
        let Some(values) = row.as_array() else {
            return CheckResult::Refuse(format!("vla:row_not_an_array:{row_index}"));
        };
        if values.len() != bounds.len() {
            return CheckResult::Refuse(format!("vla:row_shape:{row_index}"));
        }
        for (joint, item) in values.iter().enumerate() {
            let Some(value) = item.as_f64() else {
                return CheckResult::Refuse(format!("vla:non_numeric:{row_index}:{joint}"));
            };
            if !value.is_finite() {
                return CheckResult::Refuse(format!("vla:non_finite:{row_index}:{joint}"));
            }
            let (low, high) = bounds[joint];
            if value < low || value > high {
                return CheckResult::Refuse(format!("vla:joint_limit:{row_index}:{joint}"));
            }
            if let Some(delta) = max_delta {
                if (value - previous[joint]).abs() > delta {
                    return CheckResult::Refuse(format!("vla:delta:{row_index}:{joint}"));
                }
            }
        }
        previous = values
            .iter()
            .map(|item| item.as_f64().unwrap_or(f64::NAN))
            .collect();
    }
    CheckResult::Allow
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn input() -> Value {
        json!({
            "state": [0.0, 0.0, 0.0],
            "joint_limits": [[-1.0, 1.0], [-1.0, 1.0], [-1.0, 1.0]],
            "max_delta_rad": 0.5,
            "chunk": [[0.1, 0.0, 0.0], [0.2, 0.0, 0.0]]
        })
    }

    #[test]
    fn valid_chunk_allows() {
        assert_eq!(vla_chunk_check(&input()), CheckResult::Allow);
    }

    #[test]
    fn joint_limit_is_refused() {
        let mut doc = input();
        doc["chunk"][1][0] = json!(1.5);
        assert_eq!(
            vla_chunk_check(&doc),
            CheckResult::Refuse("vla:joint_limit:1:0".to_string())
        );
    }

    #[test]
    fn delta_bound_is_refused() {
        let mut doc = input();
        doc["chunk"][1][0] = json!(0.9);
        assert_eq!(
            vla_chunk_check(&doc),
            CheckResult::Refuse("vla:delta:1:0".to_string())
        );
    }

    #[test]
    fn non_finite_and_shape_are_refused() {
        let mut doc = input();
        doc["chunk"][0][1] = Value::Null;
        assert_eq!(
            vla_chunk_check(&doc),
            CheckResult::Refuse("vla:non_numeric:0:1".to_string())
        );
        let mut doc = input();
        doc["chunk"] = json!([]);
        assert_eq!(
            vla_chunk_check(&doc),
            CheckResult::Refuse("vla:empty_chunk".to_string())
        );
        let mut doc = input();
        doc["state"] = json!([0.0, 0.0]);
        assert_eq!(
            vla_chunk_check(&doc),
            CheckResult::Refuse("vla:state_shape:2!=3".to_string())
        );
    }
}
