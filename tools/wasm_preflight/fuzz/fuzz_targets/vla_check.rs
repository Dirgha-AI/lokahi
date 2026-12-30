#![no_main]
//! Layer 1 VLA action-chunk check under fuzz: arbitrary JSON chunks.

use libfuzzer_sys::fuzz_target;
use lokahi_wasm_preflight::checks::vla_check::vla_chunk_check;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let input: Value = serde_json::from_slice(data).unwrap_or(Value::Null);
    let _ = vla_chunk_check(&input);
});
