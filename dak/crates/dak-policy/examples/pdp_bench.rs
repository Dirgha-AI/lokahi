//! Stdlib-timing PDP bench (NOT criterion — criterion is a recorded residual
//! gap, see docs/DAK-RUST.md). Run: cargo run --offline -p dak-policy --example pdp_bench
use dak_facts::Facts;
use dak_policy::{decide_pdp, PolicyPack};
use std::time::Instant;

fn main() {
    let path = format!("{}/../..", env!("CARGO_MANIFEST_DIR"));
    let pack = PolicyPack::load(&format!("{path}/tests/vectors/pack.json")).unwrap();
    let facts = Facts {
        tool_name: Some("write_file".into()),
        tool_class: "write_reversible".into(),
        principal_kind: "agent".into(),
        approval: "verified".into(),
        residency: "allowed".into(),
        provenance: "capability_token".into(),
        args_schema_valid: "yes".into(),
        ..Facts::default()
    };
    let n = 200_000usize;
    let start = Instant::now();
    let mut allow = 0usize;
    for _ in 0..n {
        if decide_pdp(&facts, &pack).decision == "ALLOW" {
            allow += 1;
        }
    }
    let elapsed = start.elapsed();
    let mut samples: Vec<f64> = (0..20_000)
        .map(|_| {
            let t = Instant::now();
            std::hint::black_box(decide_pdp(&facts, &pack));
            t.elapsed().as_nanos() as f64 / 1000.0
        })
        .collect();
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let pct = |p: f64| samples[((p * samples.len() as f64) as usize).min(samples.len() - 1)];
    println!(
        "pdp_bench n={n} allow={allow} total_us={:.1} per_call_us={:.4} p50_us={:.4} p95_us={:.4} p99_us={:.4}",
        elapsed.as_micros(),
        elapsed.as_micros() as f64 / n as f64,
        pct(0.50),
        pct(0.95),
        pct(0.99)
    );
}
