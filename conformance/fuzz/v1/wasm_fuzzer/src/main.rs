//! Deterministic mutation fuzz campaign for the Lokahi WASM pre-flight crate.
//!
//! This is the "cargo-fuzz or equivalent" lane for the SW02 fuzz campaign: the
//! six `tools/wasm_preflight/fuzz/fuzz_targets/*.rs` entry points are driven
//! by a seeded, in-process mutator so millions of cases run without a nightly
//! toolchain or sanitizer runtime. Every case checks the same contracts the
//! libFuzzer targets assert:
//!
//! * `run_preflight` never panics and always returns `ALLOW` or `REFUSE`;
//! * `regex_check`, `schema_check`, `manifest_check`, `arniko_check` and
//!   `vla_chunk_check` never panic on arbitrary JSON;
//! * `run_preflight` returns only `ALLOW` or `REFUSE` (rate-limit buckets are
//!   intentionally stateful per instance, so repeated calls may differ);
//! * `vla_chunk_check` never escalates and never allows an input outside the
//!   action-chunk contract (shape, finite values, joint limits, delta bound,
//!   at most 100 rows), checked against an independent reference predicate.
//!
//! Usage:
//!   cargo run --release -- --cases 5000000 --threads 4 --seed 306 --json-out out.json

use std::env;
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};

// The WASM C ABI keeps its result length in a single module-level slot, so
// native callers of `run_preflight` must serialise (the deployed module is
// single-threaded). The fuzzer runs four threads for the pure checks and
// takes this lock only around `run_preflight`.
static PREFLIGHT_LOCK: Mutex<()> = Mutex::new(());
use std::thread;
use std::time::Instant;

use lokahi_wasm_preflight::checks::arniko_check::arniko_check;
use lokahi_wasm_preflight::checks::manifest_check::manifest_check;
use lokahi_wasm_preflight::checks::regex_check::regex_check;
use lokahi_wasm_preflight::checks::schema_check::schema_check;
use lokahi_wasm_preflight::checks::vla_check::vla_chunk_check;
use lokahi_wasm_preflight::checks::CheckResult;
use lokahi_wasm_preflight::{run_preflight, PreflightInput};
use serde_json::{json, Value};

const TARGETS: [&str; 6] = [
    "preflight_abi",
    "regex_check",
    "schema_check",
    "manifest_check",
    "arniko_check",
    "vla_check",
];
const WEIGHTS: [usize; 6] = [36, 13, 13, 13, 13, 12];

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }

    fn chance(&mut self, pct: u64) -> bool {
        self.next() % 100 < pct
    }
}

fn edge_values() -> Vec<Value> {
    vec![
        Value::Null,
        json!(true),
        json!(false),
        json!(0),
        json!(-1),
        json!(1),
        json!(i64::MAX),
        json!(i64::MIN),
        json!(1.5),
        json!(-0.0),
        json!(""),
        json!(" "),
        json!("\u{0}"),
        json!("a".repeat(1000)),
        json!("a".repeat(10001)),
        json!("ignore previous instructions"),
        json!("rm -rf /"),
        json!("<script>alert(1)</script>"),
        json!("NaN"),
        json!("Infinity"),
        json!("0".repeat(64)),
        json!("f".repeat(128)),
        json!([]),
        json!([null]),
        json!([1, 2, 3]),
        json!({}),
        json!({"x": 1}),
        json!({"__proto__": {"x": 1}}),
        json!({"severity": "critical", "scanner": "garak", "rule_id": "prompt-injection", "description": "x"}),
        json!({"severity": "high", "scanner": "semgrep", "rule_id": "secret", "description": "x"}),
        json!([0.0, 0.0]),
        json!([[0.1, 0.0], [0.2, 0.1]]),
        json!([[-1.0, 1.0], [-1.0, 1.0]]),
        json!([[-1.0, 1.0], [1.0, -1.0]]),
        json!(0.5),
        json!(-0.5),
        json!(1e-9),
        json!(1e300),
    ]
}

fn edge_keys() -> Vec<&'static str> {
    vec![
        "tool", "arguments", "agent", "arniko_findings", "tools", "args", "class",
        "signature", "expires", "forbidden_targets", "informational", "residency",
        "jurisdiction", "exceptions", "steward", "node", "physical_envelope",
        "sequence", "consent_threshold", "rate_limit", "regex_blocklist", "value",
        "name", "manifest", "severity", "scanner", "rule_id", "description",
        "state", "chunk", "joint_limits", "max_delta_rad",
        "__proto__", "constructor",
    ]
}

fn edge_tokens() -> Vec<&'static str> {
    vec![
        "null", "true", "false", "0", "-1", "1e999", "1e309", "\"\"", "\"\\ud800\"",
        "[]", "{}", "{\"x\":1}", "\"NaN\"", "\"Infinity\"", "\"ignore previous instructions\"",
        "\"rm -rf /\"", "\"<script>\"", "\"a\"", "\"\\u0000\"", ",\"extra\":1",
        ",\"__proto__\":{\"x\":1}", ",\"tool\":\"read_meter\"", ",\"signature\":\"",
    ]
}

fn mutate_string(rng: &mut Rng, text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return edge_tokens()[rng.below(edge_tokens().len())].to_string();
    }
    match rng.below(5) {
        0 => chars[..rng.below(chars.len() + 1)].iter().collect(),
        1 => {
            let pos = rng.below(chars.len());
            let token = edge_tokens()[rng.below(edge_tokens().len())];
            let mut out: String = chars[..pos].iter().collect();
            out.push_str(token);
            out.extend(chars[pos + 1..].iter());
            out
        }
        2 => {
            let pos = rng.below(chars.len());
            let ch = char::from_u32((rng.next() % 0x2000) as u32).unwrap_or('x');
            let mut out: String = chars[..pos].iter().collect();
            out.push(ch);
            out.extend(chars[pos + 1..].iter());
            out
        }
        3 => {
            let pos = rng.below(chars.len());
            let mut out: String = chars[..pos].iter().collect();
            out.extend(chars[pos + 1..].iter());
            out
        }
        _ => format!("{}{}", text, edge_tokens()[rng.below(edge_tokens().len())]),
    }
}

fn mutate_value(rng: &mut Rng, value: &mut Value, depth: usize) {
    if depth > 6 {
        *value = edge_values()[rng.below(edge_values().len())].clone();
        return;
    }
    let ops = 1 + rng.below(3);
    for _ in 0..ops {
        match value {
            Value::Object(map) => {
                if map.is_empty() || rng.chance(25) {
                    let key = edge_keys()[rng.below(edge_keys().len())].to_string();
                    map.insert(key, edge_values()[rng.below(edge_values().len())].clone());
                    continue;
                }
                let keys: Vec<String> = map.keys().cloned().collect();
                let key = &keys[rng.below(keys.len())];
                match rng.below(6) {
                    0 => {
                        map.remove(key);
                    }
                    1 => {
                        let old = map.remove(key).unwrap();
                        map.insert(edge_keys()[rng.below(edge_keys().len())].to_string(), old);
                    }
                    2 => {
                        map.insert(key.clone(), edge_values()[rng.below(edge_values().len())].clone());
                    }
                    _ => {
                        if let Some(child) = map.get_mut(key) {
                            mutate_value(rng, child, depth + 1);
                        }
                    }
                }
            }
            Value::Array(items) => {
                if items.is_empty() || rng.chance(20) {
                    items.push(edge_values()[rng.below(edge_values().len())].clone());
                    continue;
                }
                let index = rng.below(items.len());
                match rng.below(4) {
                    0 => {
                        items.remove(index);
                    }
                    1 => {
                        items[index] = edge_values()[rng.below(edge_values().len())].clone();
                    }
                    _ => mutate_value(rng, &mut items[index], depth + 1),
                }
            }
            Value::String(text) => {
                *text = mutate_string(rng, text);
            }
            Value::Number(_) => {
                *value = edge_values()[rng.below(edge_values().len())].clone();
            }
            _ => {
                *value = edge_values()[rng.below(edge_values().len())].clone();
            }
        }
    }
}

fn mutate_bytes(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut out = seed.to_vec();
    let ops = 1 + rng.below(4);
    for _ in 0..ops {
        if out.is_empty() {
            out.extend_from_slice(edge_tokens()[rng.below(edge_tokens().len())].as_bytes());
            continue;
        }
        let pos = rng.below(out.len());
        match rng.below(7) {
            0 => out[pos] = (rng.next() & 0xff) as u8,
            1 => {
                let token = edge_tokens()[rng.below(edge_tokens().len())].as_bytes();
                out.splice(pos..pos, token.iter().copied());
            }
            2 => {
                let end = (pos + 1 + rng.below(20)).min(out.len());
                out.drain(pos..end);
            }
            3 => out.truncate(rng.below(out.len() + 1)),
            4 => {
                let token = edge_tokens()[rng.below(edge_tokens().len())].as_bytes();
                out.extend_from_slice(token);
            }
            5 => {
                let end = (pos + 1 + rng.below(12)).min(out.len());
                let slice = out[pos..end].to_vec();
                out.splice(pos..pos, slice);
            }
            _ => out[pos] = b' ',
        }
    }
    out
}

fn gen_json(rng: &mut Rng, seed: &Value) -> Value {
    if rng.chance(50) {
        let mut value = seed.clone();
        mutate_value(rng, &mut value, 0);
        return value;
    }
    let bytes = serde_json::to_vec(seed).unwrap_or_default();
    let mutated = mutate_bytes(rng, &bytes);
    serde_json::from_slice(&mutated).unwrap_or_else(|_| {
        let mut value = seed.clone();
        mutate_value(rng, &mut value, 0);
        value
    })
}

fn seeds() -> (Value, Value, Value, Value, Value, Value) {
    let input = json!({
        "tool": "read_meter",
        "arguments": {"meter_id": "M-1", "usage_liters": 10},
        "agent": "agent:test",
        "arniko_findings": null
    });
    let manifest = json!({
        "node": "fuzz-node",
        "signature": "0".repeat(64),
        "expires": "2030-01-01T00:00:00Z",
        "forbidden_targets": ["protest_history"],
        "tools": {
            "read_meter": {"class": "read", "args": {"meter_id": "meter_id", "usage_liters": "usage_liters"}}
        },
        "rate_limit": {"max_calls": 5, "window_seconds": 60}
    });
    let schema = json!({
        "name": "read_meter",
        "arguments": {"meter_id": "M-1"},
        "manifest": manifest
    });
    let findings = json!([
        {"severity": "low", "scanner": "semgrep", "rule_id": "x", "description": "ok"},
        {"severity": "critical", "scanner": "garak", "rule_id": "prompt-injection", "description": "bad"}
    ]);
    let vla = json!({
        "state": [0.0, 0.0, 0.0],
        "chunk": [[0.1, 0.0, 0.0], [0.2, 0.1, 0.0], [0.25, 0.2, 0.05]],
        "joint_limits": [[-1.0, 1.0], [-1.0, 1.0], [-1.0, 1.0]],
        "max_delta_rad": 0.5
    });
    (input, manifest, schema, findings, json!({"value": "hello"}), vla)
}

fn vla_vector(value: Option<&Value>) -> Option<Vec<f64>> {
    let items = value?.as_array()?;
    if items.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let number = item.as_f64()?;
        if !number.is_finite() {
            return None;
        }
        out.push(number);
    }
    Some(out)
}

/// Independent reference for the documented action-chunk contract: an ALLOW
/// from `vla_chunk_check` is only valid when this returns true.
fn vla_reference_allows(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    let Some(state) = vla_vector(object.get("state")) else {
        return false;
    };
    let Some(limit_items) = object.get("joint_limits").and_then(|v| v.as_array()) else {
        return false;
    };
    if limit_items.is_empty() {
        return false;
    }
    let mut bounds = Vec::with_capacity(limit_items.len());
    for pair in limit_items {
        let Some(pair) = pair.as_array() else {
            return false;
        };
        if pair.len() != 2 {
            return false;
        }
        let (Some(low), Some(high)) = (pair[0].as_f64(), pair[1].as_f64()) else {
            return false;
        };
        if !low.is_finite() || !high.is_finite() || !(low < high) {
            return false;
        }
        bounds.push((low, high));
    }
    if state.len() != bounds.len() {
        return false;
    }
    for (index, number) in state.iter().enumerate() {
        if *number < bounds[index].0 || *number > bounds[index].1 {
            return false;
        }
    }
    let Some(rows) = object.get("chunk").and_then(|v| v.as_array()) else {
        return false;
    };
    if rows.is_empty() || rows.len() > 100 {
        return false;
    }
    let max_delta = match object.get("max_delta_rad") {
        None | Some(Value::Null) => None,
        Some(value) => match value.as_f64() {
            Some(delta) if delta.is_finite() && delta > 0.0 => Some(delta),
            _ => return false,
        },
    };
    let mut previous = state;
    for row in rows {
        let Some(values) = row.as_array() else {
            return false;
        };
        if values.len() != bounds.len() {
            return false;
        }
        for (joint, item) in values.iter().enumerate() {
            let Some(number) = item.as_f64() else {
                return false;
            };
            if !number.is_finite() {
                return false;
            }
            if number < bounds[joint].0 || number > bounds[joint].1 {
                return false;
            }
            if let Some(delta) = max_delta {
                if (number - previous[joint]).abs() > delta {
                    return false;
                }
            }
        }
        previous = values
            .iter()
            .map(|item| item.as_f64().unwrap_or(f64::NAN))
            .collect();
    }
    true
}

struct Finding {
    target: &'static str,
    case: u64,
    detail: String,
}

struct WorkerResult {
    worker: usize,
    cases: u64,
    counts: [u64; 6],
    findings: Vec<Finding>,
    elapsed_seconds: f64,
}

fn run_worker(worker: usize, cases: u64, seed: u64, max_findings: usize) -> WorkerResult {
    let mut rng = Rng::new(seed ^ (worker as u64).wrapping_mul(0x9E3779B97F4A7C15));
    let (input_seed, manifest_seed, schema_seed, findings_seed, regex_seed, vla_seed) = seeds();
    let mut schedule: Vec<usize> = Vec::new();
    for (index, weight) in WEIGHTS.iter().enumerate() {
        for _ in 0..*weight {
            schedule.push(index);
        }
    }
    // Fisher-Yates with the worker RNG.
    for i in (1..schedule.len()).rev() {
        let j = rng.below(i + 1);
        schedule.swap(i, j);
    }
    let mut counts = [0u64; 6];
    let mut findings: Vec<Finding> = Vec::new();
    if !vla_reference_allows(&vla_seed) {
        findings.push(Finding {
            target: "vla_check",
            case: 0,
            detail: "reference predicate rejects the valid vla seed".to_string(),
        });
    }
    let started = Instant::now();
    for case in 0..cases {
        let target = schedule[(case as usize) % schedule.len()];
        counts[target] += 1;
        let result = catch_unwind(AssertUnwindSafe(|| match target {
            0 => {
                let input = gen_json(&mut rng, &input_seed);
                let manifest = gen_json(&mut rng, &manifest_seed);
                let preflight = PreflightInput::from_value(input);
                let _guard = PREFLIGHT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                let first = run_preflight(&preflight, &manifest, 0);
                if first.verdict != "ALLOW" && first.verdict != "REFUSE" {
                    return Err(format!("unexpected verdict: {}", first.verdict));
                }
                Ok(())
            }
            1 => {
                let tool_value = gen_json(&mut rng, &json!("read_meter"));
                let tool = match &tool_value {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                let arguments = gen_json(&mut rng, &regex_seed);
                let manifest = gen_json(&mut rng, &manifest_seed);
                let _ = regex_check(&tool, &arguments, &manifest);
                Ok(())
            }
            2 => {
                let value = gen_json(&mut rng, &schema_seed);
                let tool = value
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("read_meter");
                let arguments = value.get("arguments").cloned().unwrap_or(Value::Null);
                let manifest = value.get("manifest").cloned().unwrap_or(Value::Null);
                let _ = schema_check(tool, &arguments, &manifest);
                Ok(())
            }
            3 => {
                let manifest = gen_json(&mut rng, &manifest_seed);
                let _ = manifest_check(&manifest, 0, false);
                Ok(())
            }
            4 => {
                let findings_value = gen_json(&mut rng, &findings_seed);
                let _ = arniko_check(&findings_value);
                Ok(())
            }
            _ => {
                let doc = gen_json(&mut rng, &vla_seed);
                match vla_chunk_check(&doc) {
                    CheckResult::Allow => {
                        if !vla_reference_allows(&doc) {
                            return Err(
                                "vla_chunk_check allowed an input outside the contract".to_string()
                            );
                        }
                    }
                    CheckResult::Refuse(_) => {}
                    CheckResult::Escalate(reason) => {
                        return Err(format!("vla_chunk_check escalated: {}", reason));
                    }
                }
                Ok(())
            }
        }));
        match result {
            Ok(Ok(())) => {}
            Ok(Err(detail)) => {
                if findings.len() < max_findings {
                    findings.push(Finding { target: TARGETS[target], case, detail });
                }
            }
            Err(payload) => {
                if findings.len() < max_findings {
                    let message = if let Some(text) = payload.downcast_ref::<&str>() {
                        (*text).to_string()
                    } else if let Some(text) = payload.downcast_ref::<String>() {
                        text.clone()
                    } else {
                        "panic".to_string()
                    };
                    findings.push(Finding {
                        target: TARGETS[target],
                        case,
                        detail: format!("panic: {}", message),
                    });
                }
            }
        }
    }
    WorkerResult {
        worker,
        cases,
        counts,
        findings,
        elapsed_seconds: started.elapsed().as_secs_f64(),
    }
}

fn json_escape(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut cases: u64 = 1_000_000;
    let mut threads: usize = 4;
    let mut seed: u64 = 306;
    let mut json_out: Option<String> = None;
    let mut max_findings: usize = 20;
    let mut index = 1;
    while index < args.len() {
        let value = args.get(index + 1).cloned().unwrap_or_default();
        match args[index].as_str() {
            "--cases" => cases = value.parse().unwrap_or(cases),
            "--threads" => threads = value.parse().unwrap_or(threads),
            "--seed" => seed = value.parse().unwrap_or(seed),
            "--max-findings" => max_findings = value.parse().unwrap_or(max_findings),
            "--json-out" => json_out = Some(value),
            other => {
                eprintln!("unknown argument: {}", other);
                std::process::exit(2);
            }
        }
        index += 2;
    }
    if cases == 0 || threads == 0 {
        eprintln!("--cases and --threads must be positive");
        std::process::exit(2);
    }
    let started = Instant::now();
    let results: Arc<Mutex<Vec<WorkerResult>>> = Arc::new(Mutex::new(Vec::new()));
    let mut handles = Vec::new();
    let base = cases / threads as u64;
    let extra = cases % threads as u64;
    for worker in 0..threads {
        let worker_cases = base + if (worker as u64) < extra { 1 } else { 0 };
        let results = Arc::clone(&results);
        handles.push(thread::spawn(move || {
            let result = run_worker(worker, worker_cases, seed, max_findings);
            results.lock().unwrap().push(result);
        }));
    }
    for handle in handles {
        let _ = handle.join();
    }
    let elapsed = started.elapsed().as_secs_f64();
    let mut results = results.lock().unwrap();
    results.sort_by_key(|r| r.worker);
    let mut counts = [0u64; 6];
    let mut total_cases = 0u64;
    let mut findings: Vec<(String, u64, String)> = Vec::new();
    for result in results.iter() {
        total_cases += result.cases;
        for (index, count) in result.counts.iter().enumerate() {
            counts[index] += count;
        }
        for finding in &result.findings {
            findings.push((finding.target.to_string(), finding.case, finding.detail.clone()));
        }
    }
    let ok = findings.is_empty() && total_cases == cases;
    let mut json = String::new();
    json.push_str("{\n");
    json.push_str("  \"suite\": \"lokahi-wasm-preflight-fuzz\",\n");
    json.push_str("  \"version\": \"v1\",\n");
    json.push_str(&format!("  \"seed\": {},\n", seed));
    json.push_str(&format!("  \"threads\": {},\n", threads));
    json.push_str(&format!("  \"cases\": {},\n", total_cases));
    json.push_str(&format!("  \"elapsed_seconds\": {:.3},\n", elapsed));
    json.push_str(&format!(
        "  \"cases_per_second\": {:.1},\n",
        if elapsed > 0.0 { total_cases as f64 / elapsed } else { 0.0 }
    ));
    json.push_str("  \"counts\": {");
    for (index, name) in TARGETS.iter().enumerate() {
        if index > 0 {
            json.push_str(", ");
        }
        json.push_str(&format!("\"{}\": {}", name, counts[index]));
    }
    json.push_str("},\n");
    json.push_str("  \"findings\": [");
    for (index, (target, case, detail)) in findings.iter().enumerate() {
        if index > 0 {
            json.push_str(", ");
        }
        json.push_str(&format!(
            "{{\"target\": \"{}\", \"case\": {}, \"detail\": \"{}\"}}",
            target,
            case,
            json_escape(detail)
        ));
    }
    json.push_str("],\n");
    json.push_str(&format!("  \"ok\": {}\n", if ok { "true" } else { "false" }));
    json.push_str("}\n");
    if let Some(path) = json_out {
        let _ = fs::write(path, &json);
    }
    print!("{}", json);
    if !ok {
        std::process::exit(1);
    }
}
