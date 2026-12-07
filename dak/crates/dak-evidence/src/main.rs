//! dak-verify: offline DAK receipt-chain verifier (one binary, no Python).
//!
//! Usage:
//!   dak-verify --receipts R.json --checkpoints C.json
//!              --key KEY_ID=KEYFILE [--key KEY_ID=KEYFILE ...]
//!              [--now EPOCH] [--policy-digest HEX] [--args A.json]
//!
//! R/C files are JSON arrays (JSONL also accepted). A.json maps
//! receipt_id -> original arguments (enables the redacted-args check).
//! Exit 0 = VERIFIED, 1 = verification failed, 2 = usage/input error.

use dak_evidence::verify_receipt_chain;
use serde_json::Value;
use std::collections::BTreeMap;

fn load_records(path: &str) -> Result<Vec<Value>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let trimmed = text.trim();
    if trimmed.starts_with('[') {
        let v: Value = serde_json::from_str(trimmed).map_err(|e| format!("{path}: {e}"))?;
        v.as_array()
            .cloned()
            .ok_or_else(|| format!("{path}: not an array"))
    } else {
        let mut out = Vec::new();
        for (i, line) in trimmed.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let v: Value =
                serde_json::from_str(line).map_err(|e| format!("{path}:{}: {e}", i + 1))?;
            out.push(v);
        }
        Ok(out)
    }
}

fn load_key(path: &str) -> Result<Vec<u8>, String> {
    let raw = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let mut start = 0;
    let mut end = raw.len();
    while start < end && raw[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && raw[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let key = raw[start..end].to_vec();
    if key.len() < 16 {
        return Err(format!("{path}: key too short (need at least 16 bytes)"));
    }
    Ok(key)
}

fn main() {
    std::process::exit(real_main());
}

fn real_main() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut receipts_path: Option<String> = None;
    let mut checkpoints_path: Option<String> = None;
    let mut keys: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut now: Option<f64> = None;
    let mut policy_digest: Option<String> = None;
    let mut args_path: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].clone();
        let next = |i: &mut usize| -> Option<String> {
            *i += 1;
            args.get(*i).cloned()
        };
        match flag.as_str() {
            "--receipts" => receipts_path = next(&mut i),
            "--checkpoints" => checkpoints_path = next(&mut i),
            "--now" => {
                now = next(&mut i).and_then(|s| s.parse::<f64>().ok());
            }
            "--policy-digest" => policy_digest = next(&mut i),
            "--args" => args_path = next(&mut i),
            "--key" => {
                let spec = next(&mut i).unwrap_or_default();
                match spec.split_once('=') {
                    Some((key_id, path)) => match load_key(path) {
                        Ok(k) => {
                            keys.insert(key_id.to_string(), k);
                        }
                        Err(e) => {
                            eprintln!("dak-verify: {e}");
                            return 2;
                        }
                    },
                    None => {
                        eprintln!("dak-verify: --key wants KEY_ID=KEYFILE, got {spec:?}");
                        return 2;
                    }
                }
            }
            other => {
                eprintln!("dak-verify: unknown arg {other:?}");
                return 2;
            }
        }
        i += 1;
    }
    let (receipts_path, checkpoints_path) = match (receipts_path, checkpoints_path) {
        (Some(r), Some(c)) => (r, c),
        _ => {
            eprintln!("dak-verify: --receipts and --checkpoints are required");
            return 2;
        }
    };
    let receipts = match load_records(&receipts_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("dak-verify: {e}");
            return 2;
        }
    };
    let checkpoints = match load_records(&checkpoints_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("dak-verify: {e}");
            return 2;
        }
    };
    let args_map: Option<BTreeMap<String, Value>> = match &args_path {
        None => None,
        Some(p) => {
            let text = match std::fs::read_to_string(p) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("dak-verify: {p}: {e}");
                    return 2;
                }
            };
            match serde_json::from_str::<Value>(&text) {
                Ok(Value::Object(m)) => Some(m.into_iter().collect()),
                _ => {
                    eprintln!("dak-verify: {p}: args file must be a JSON object");
                    return 2;
                }
            }
        }
    };
    let now_value = now.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0)
    });
    let report = verify_receipt_chain(
        &receipts,
        &checkpoints,
        &keys,
        now_value,
        policy_digest.as_deref(),
        args_map.as_ref(),
    );
    println!("{}", report.render());
    if report.ok {
        0
    } else {
        1
    }
}
