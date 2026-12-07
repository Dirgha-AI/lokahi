//! RFC 8785 (JCS) canonical JSON, byte-compatible with the Python oracle
//! `lokahi.canonical_jcs` (canon version 2). Ported algorithm: sorted keys,
//! ECMAScript number rendering. Differential vectors in tests are values
//! produced by the Python implementation.

use serde_json::{Map, Value};

/// ECMAScript Number::toString for a finite f64 (RFC 8785 section 3.2.2.3),
/// matching Python `_jcs_number` on the probed corpus (0, 1.0, 1e21, 5e-7).
pub fn jcs_number(value: f64) -> Result<String, String> {
    if !value.is_finite() {
        return Err("RFC 8785 forbids NaN and Infinity".to_string());
    }
    if value == 0.0 {
        return Ok("0".to_string());
    }
    let negative = value < 0.0;
    // Rust Display gives the shortest round-trip decimal without exponent.
    let s = format!("{}", value.abs());
    let (digits, exponent) = decimal_digits_exponent(&s)?;
    let k = digits.len() as i64;
    let n = k + exponent;
    let text: String = if k <= n && n <= 21 {
        let mut t: String = digits.iter().collect();
        while (t.len() as i64) < n {
            t.push('0');
        }
        t
    } else if 0 < n && n <= 21 {
        let ni = n as usize;
        let mut t: String = digits[..ni].iter().collect();
        t.push('.');
        t.extend(&digits[ni..]);
        t
    } else if -6 < n && n <= 0 {
        let mut t = String::from("0.");
        for _ in 0..(-n) {
            t.push('0');
        }
        t.extend(digits.iter());
        t
    } else {
        let exp = n - 1;
        let mut t = String::new();
        t.push(digits[0]);
        if digits.len() > 1 {
            t.push('.');
            t.extend(&digits[1..]);
        }
        t.push('e');
        if exp >= 0 {
            t.push('+');
        }
        t.push_str(&exp.to_string());
        t
    };
    let _ = negative;
    Ok(if negative { format!("-{text}") } else { text })
}

/// Parse a plain decimal string (Rust `Display` form, no exponent) into
/// (significant digits, exponent) with value = digits * 10^exponent,
/// trailing zeros stripped from digits.
fn decimal_digits_exponent(s: &str) -> Result<(Vec<char>, i64), String> {
    let (int_part, frac_part) = match s.split_once('.') {
        Some((i, f)) => (i, f),
        None => (s, ""),
    };
    let mut combined: Vec<char> = int_part.chars().chain(frac_part.chars()).collect();
    let mut exponent: i64 = -(frac_part.len() as i64);
    // Strip leading zeros (integer value unchanged).
    while combined.len() > 1 && combined[0] == '0' {
        combined.remove(0);
    }
    // Strip trailing zeros, compensating exponent.
    while combined.len() > 1 && *combined.last().unwrap() == '0' {
        combined.pop();
        exponent += 1;
    }
    if combined.iter().all(|c| *c == '0') {
        return Ok((vec!['0'], 0));
    }
    Ok((combined, exponent))
}

fn write_value(value: &Value, out: &mut String) -> Result<(), String> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = num.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = num.as_f64() {
                out.push_str(&jcs_number(f)?);
            } else {
                return Err("unserialisable number".to_string());
            }
        }
        Value::String(s) => {
            // serde_json string escaping matches Python json.dumps
            // (ensure_ascii=False) on the ASCII/control corpus: ", \, and
            // control characters escaped; non-ASCII emitted raw UTF-8.
            out.push_str(&serde_json::to_string(s).map_err(|e| e.to_string())?);
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            // Sort keys explicitly (do not rely on Map ordering features).
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).map_err(|e| e.to_string())?);
                out.push(':');
                write_value(&map[*key], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

pub fn canonical_jcs(value: &Value) -> Result<Vec<u8>, String> {
    let mut out = String::new();
    write_value(value, &mut out)?;
    Ok(out.into_bytes())
}

pub fn sha256_hex_of_canonical(value: &Value) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let bytes = canonical_jcs(value)?;
    let mut h = Sha256::new();
    h.update(&bytes);
    Ok(dak_facts::hex(&h.finalize()))
}

/// Object without the named keys (receipt signing bodies in Python).
pub fn body_without(record: &Map<String, Value>, skip: &[&str]) -> Value {
    let mut m = Map::new();
    for (k, v) in record.iter() {
        if !skip.contains(&k.as_str()) {
            m.insert(k.clone(), v.clone());
        }
    }
    Value::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn jcs_vectors_match_python_oracle() {
        // Expected bytes produced by tools/lokahi.py canonical_jcs.
        let cases: Vec<(Value, &str)> = vec![
            (json!({"b":1,"a":2}), "{\"a\":2,\"b\":1}"),
            (json!({"x": 1.0}), "{\"x\":1}"),
            (json!({"x": 0.0}), "{\"x\":0}"),
            (json!({"x": 1e-7}), "{\"x\":1e-7}"),
            (json!({"x": 0.1}), "{\"x\":0.1}"),
            (json!({"x": 1.5}), "{\"x\":1.5}"),
            (json!({"x": 123456.0}), "{\"x\":123456}"),
            (
                json!({"x": [1, 2.5, true, null, "é"]}),
                "{\"x\":[1,2.5,true,null,\"é\"]}",
            ),
            (json!({}), "{}"),
        ];
        for (value, expected) in cases {
            let got = canonical_jcs(&value).unwrap();
            assert_eq!(String::from_utf8(got).unwrap(), expected, "value={value}");
        }
        // 1e21 as f64: json! macro parses as float.
        let v: Value = serde_json::from_str("{\"x\":1e21}").unwrap();
        assert_eq!(
            String::from_utf8(canonical_jcs(&v).unwrap()).unwrap(),
            "{\"x\":1e+21}"
        );
    }
}
