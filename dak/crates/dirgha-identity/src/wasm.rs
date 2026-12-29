//! Local Lokahi Wasm verifier entry point.
//!
//! [`evaluate_request_json`] is the shared request/response contract (also
//! callable on the host). On `wasm32-unknown-unknown` a minimal C ABI wraps
//! it without wasm-bindgen: the host allocates a request buffer with
//! `dirgha_alloc`, writes UTF-8 JSON, calls `dirgha_evaluate_posture`, reads
//! the packed `(ptr << 32) | len` response, and frees both buffers with
//! `dirgha_free`. Error responses are static codes and never echo input.

use crate::policy::{evaluate_posture, PolicyManifest};
use crate::schema::{DevicePostureEvidence, Identity};
use crate::sign::SoftwareKeystore;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WasmRequest {
    manifest: PolicyManifest,
    evidence: DevicePostureEvidence,
    identity: Identity,
    now_unix: u64,
    signing_key_hex: String,
    #[serde(default)]
    key_id: Option<String>,
}

/// Parse a JSON request, evaluate the posture manifest locally, and return a
/// JSON response. Any parse or key error fails closed with `ok: false`.
pub fn evaluate_request_json(input: &str) -> String {
    let request: WasmRequest = match serde_json::from_str(input) {
        Ok(request) => request,
        Err(_) => return "{\"ok\":false,\"error\":\"invalid_request\"}".to_string(),
    };
    let key_id = request
        .key_id
        .unwrap_or_else(|| request.identity.identity_id.clone());
    if key_id != request.identity.identity_id {
        return "{\"ok\":false,\"error\":\"key_id_mismatch\"}".to_string();
    }
    let signer = match SoftwareKeystore::from_key_hex(key_id, &request.signing_key_hex) {
        Ok(signer) => signer,
        Err(_) => return "{\"ok\":false,\"error\":\"invalid_signing_key\"}".to_string(),
    };
    let result = evaluate_posture(
        &request.manifest,
        &request.evidence,
        &request.identity,
        request.now_unix,
        &signer,
    );
    match serde_json::to_string(&result) {
        Ok(json) => format!("{{\"ok\":true,\"result\":{json}}}"),
        Err(_) => "{\"ok\":false,\"error\":\"serialization_failed\"}".to_string(),
    }
}

#[cfg(target_arch = "wasm32")]
mod abi {
    use super::evaluate_request_json;
    use std::alloc::{alloc, dealloc, Layout};

    #[no_mangle]
    pub extern "C" fn dirgha_alloc(len: usize) -> *mut u8 {
        if len == 0 {
            return std::ptr::null_mut();
        }
        match Layout::from_size_align(len, 1) {
            Ok(layout) => unsafe { alloc(layout) },
            Err(_) => std::ptr::null_mut(),
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn dirgha_free(ptr: *mut u8, len: usize) {
        if ptr.is_null() || len == 0 {
            return;
        }
        if let Ok(layout) = Layout::from_size_align(len, 1) {
            dealloc(ptr, layout);
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn dirgha_evaluate_posture(ptr: *const u8, len: usize) -> u64 {
        if ptr.is_null() || len == 0 {
            return pack(b"{\"ok\":false,\"error\":\"empty_request\"}");
        }
        let input = std::slice::from_raw_parts(ptr, len);
        let response = match std::str::from_utf8(input) {
            Ok(text) => evaluate_request_json(text),
            Err(_) => "{\"ok\":false,\"error\":\"invalid_utf8\"}".to_string(),
        };
        pack(response.as_bytes())
    }

    fn pack(bytes: &[u8]) -> u64 {
        let len = bytes.len();
        let ptr = dirgha_alloc(len);
        if ptr.is_null() {
            return 0;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, len);
        }
        ((ptr as u64) << 32) | (len as u64)
    }
}
