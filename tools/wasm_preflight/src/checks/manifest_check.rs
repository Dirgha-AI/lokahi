//! Manifest integrity pre-check.
//!
//! Verifies the manifest signature (HMAC-SHA256 stand-in in v0.1.4; Ed25519-ready)
//! and expiry structure before any other expensive check runs. Facts come from the
//! signed manifest, never from the agent.
//!
//! The WASM module does NOT hold verification keys (fail-safe design). Full
//! cryptographic verification against an external key happens in the host Python
//! Layer 1 / Lokahi engine. WASM performs fast structural rejection only.

use super::CheckResult;
use serde_json::Value;

/// Perform manifest signature and expiry pre-check.
///
/// The WASM module holds no verification keys, so the signature check here is
/// structural only. The host must cryptographically verify the manifest
/// signature and pass `manifest_verified = true`; an unverified signature is
/// escalated (and `preflight_check` treats every escalation as a refusal).
/// `now_us` is the host-supplied clock in microseconds since the Unix epoch and
/// is used to reject expired manifests.
pub fn manifest_check(manifest: &Value, now_us: i64, manifest_verified: bool) -> CheckResult {
    // 1. Signature must be present.
    let signature = match manifest.get("signature") {
        Some(Value::String(s)) if !s.is_empty() => s,
        _ => return CheckResult::Refuse("unsigned_manifest".to_string()),
    };

    // 2. Signature must be hex-encoded. HMAC-SHA256 = 64 chars (32 bytes),
    //    Ed25519 = 128 chars (64 bytes). Accept both.
    let is_hex = signature.chars().all(|c| c.is_ascii_hexdigit());
    let valid_len = signature.len() == 64 || signature.len() == 128;
    if !is_hex || !valid_len {
        return CheckResult::Refuse("malformed_signature".to_string());
    }

    // 3. Expiry must be present, parseable as RFC 3339 with a timezone, and in
    //    the future relative to the host clock.
    let expires = match manifest.get("expires") {
        Some(Value::String(s)) => s,
        _ => return CheckResult::Refuse("missing_expires".to_string()),
    };
    if !expires.is_ascii() {
        return CheckResult::Refuse("malformed_expires".to_string());
    }
    let has_timezone = expires.len() > 10
        && (expires[10..].contains('Z')
            || expires[10..].contains('+')
            || expires[10..].contains('-'));
    if !has_timezone {
        return CheckResult::Refuse("timezone_naive_expiry".to_string());
    }
    let expires_epoch = match parse_rfc3339_epoch(expires) {
        Some(seconds) => seconds,
        None => return CheckResult::Refuse("malformed_expires".to_string()),
    };
    let now_seconds = now_us.div_euclid(1_000_000);
    if expires_epoch <= now_seconds {
        return CheckResult::Refuse("expired_manifest".to_string());
    }

    // 4. Structural-only signatures cannot be trusted without the host's
    //    cryptographic verification.
    if !manifest_verified {
        return CheckResult::Escalate("manifest_signature_unverified".to_string());
    }

    CheckResult::Allow
}

fn parse_digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut value: u32 = 0;
    for byte in bytes {
        value = value.checked_mul(10)?.checked_add((byte - b'0') as u32)?;
    }
    Some(value)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Parse an RFC 3339 timestamp into Unix seconds, returning `None` for any
/// malformed, timezone-naive or out-of-range value.
fn parse_rfc3339_epoch(text: &str) -> Option<i64> {
    if !text.is_ascii() {
        return None;
    }
    let bytes = text.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    if bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' || bytes[13] != b':' || bytes[16] != b':'
    {
        return None;
    }
    let year = parse_digits(&bytes[0..4])? as i64;
    let month = parse_digits(&bytes[5..7])?;
    let day = parse_digits(&bytes[8..10])?;
    let hour = parse_digits(&bytes[11..13])?;
    let minute = parse_digits(&bytes[14..16])?;
    let second = parse_digits(&bytes[17..19])?;
    if month == 0 || month > 12 || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }

    let mut index = 19;
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start || index - start > 9 {
            return None;
        }
    }

    let offset_seconds: i64;
    if index < bytes.len() && bytes[index] == b'Z' {
        if index + 1 != bytes.len() {
            return None;
        }
        offset_seconds = 0;
    } else if index + 6 == bytes.len() && (bytes[index] == b'+' || bytes[index] == b'-') {
        if bytes[index + 3] != b':' {
            return None;
        }
        let offset_hours = parse_digits(&bytes[index + 1..index + 3])?;
        let offset_minutes = parse_digits(&bytes[index + 4..index + 6])?;
        if offset_hours > 23 || offset_minutes > 59 {
            return None;
        }
        let magnitude = offset_hours as i64 * 3600 + offset_minutes as i64 * 60;
        offset_seconds = if bytes[index] == b'+' { magnitude } else { -magnitude };
    } else {
        return None;
    }

    // Days from civil date (Howard Hinnant's algorithm).
    let adjusted_year = if month <= 2 { year - 1 } else { year };
    let era = if adjusted_year >= 0 { adjusted_year } else { adjusted_year - 399 } / 400;
    let year_of_era = adjusted_year - era * 400;
    let month_prime = (month as i64 + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + day as i64 - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Some(days * 86_400 + hour as i64 * 3600 + minute as i64 * 60 + second as i64 - offset_seconds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // 2027-01-01T00:00:00Z in microseconds.
    const NOW_US: i64 = 1_798_761_600_000_000;

    fn manifest(expires: &str) -> Value {
        json!({
            "signature": "a".repeat(64),
            "expires": expires
        })
    }

    #[test]
    fn non_ascii_expiry_is_refused_not_panicking() {
        let result = manifest_check(&manifest("2030-01-0\u{e9}T00:00:00Z"), NOW_US, true);
        assert_eq!(result, CheckResult::Refuse("malformed_expires".to_string()));
    }

    #[test]
    fn valid_manifest_passes() {
        let result = manifest_check(&manifest("2030-01-01T00:00:00Z"), NOW_US, true);
        assert!(matches!(result, CheckResult::Allow));
    }

    #[test]
    fn unverified_signature_is_escalated() {
        let result = manifest_check(&manifest("2030-01-01T00:00:00Z"), NOW_US, false);
        assert_eq!(
            result,
            CheckResult::Escalate("manifest_signature_unverified".to_string())
        );
    }

    #[test]
    fn unsigned_manifest_refused() {
        let result = manifest_check(&json!({"expires": "2030-01-01T00:00:00Z"}), NOW_US, true);
        assert!(matches!(result, CheckResult::Refuse(r) if r == "unsigned_manifest"));
    }

    #[test]
    fn malformed_signature_refused() {
        let result = manifest_check(
            &json!({
                "signature": "not-hex",
                "expires": "2030-01-01T00:00:00Z"
            }),
            NOW_US,
            true,
        );
        assert!(matches!(result, CheckResult::Refuse(r) if r == "malformed_signature"));
    }

    #[test]
    fn missing_expires_refused() {
        let result = manifest_check(&json!({"signature": "a".repeat(64)}), NOW_US, true);
        assert!(matches!(result, CheckResult::Refuse(r) if r == "missing_expires"));
    }

    #[test]
    fn timezone_naive_expiry_refused() {
        let result = manifest_check(&manifest("2030-01-01T00:00:00"), NOW_US, true);
        assert!(matches!(result, CheckResult::Refuse(r) if r == "timezone_naive_expiry"));
    }

    #[test]
    fn obviously_expired_refused() {
        let result = manifest_check(&manifest("2000-01-01T00:00:00Z"), NOW_US, true);
        assert!(matches!(result, CheckResult::Refuse(r) if r == "expired_manifest"));
    }

    #[test]
    fn recently_expired_refused() {
        for expires in [
            "2021-01-01T00:00:00Z",
            "2026-12-30T00:00:00Z",
            "2027-01-01T00:00:00+05:30",
        ] {
            let result = manifest_check(&manifest(expires), NOW_US, true);
            assert_eq!(
                result,
                CheckResult::Refuse("expired_manifest".to_string()),
                "{expires}"
            );
        }
    }

    #[test]
    fn malformed_dates_refused() {
        for expires in [
            "9999-99-99T99:99:99Z",
            "2030-02-30T00:00:00Z",
            "2030-13-01T00:00:00Z",
            "2030-01-01T24:00:00Z",
            "2030-01-01T00:00:00+25:00",
            "2030-01-01T00:00:00Zjunk",
        ] {
            let result = manifest_check(&manifest(expires), NOW_US, true);
            assert_eq!(
                result,
                CheckResult::Refuse("malformed_expires".to_string()),
                "{expires}"
            );
        }
    }

    #[test]
    fn timezone_offset_future_expiry_passes() {
        let result = manifest_check(&manifest("2030-01-01T00:00:00+05:30"), NOW_US, true);
        assert!(matches!(result, CheckResult::Allow));
    }

    #[test]
    fn timezone_offset_is_applied() {
        // 2027-01-01T05:00:00+05:30 is 2026-12-31T23:30:00Z, before NOW_US.
        let result = manifest_check(&manifest("2027-01-01T05:00:00+05:30"), NOW_US, true);
        assert_eq!(result, CheckResult::Refuse("expired_manifest".to_string()));
        // 2027-01-01T05:30:00+05:30 is exactly 2027-01-01T00:00:00Z.
        let exact = manifest_check(&manifest("2027-01-01T05:30:00+05:30"), NOW_US, true);
        assert_eq!(exact, CheckResult::Refuse("expired_manifest".to_string()));
    }
}
