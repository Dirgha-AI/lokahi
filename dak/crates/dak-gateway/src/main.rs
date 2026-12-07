//! dak-gateway binary: stdio MCP proxy interceptor.
//!
//! Usage: dak-gateway --pack PACK.json [--mode shadow|enforce]
//!        [--principal agent|user|workload] [--approval STATUS]
//!        [--residency STATUS] [--provenance STATUS] [--tenant ID]
//!        [--upstream-cmd PROG [ARGS...]] [-- --upstream args...]
//!
//! With `--upstream-cmd` (or everything after `--`), requests are proxied
//! to that stdio tool server; `tools/call` lines are intercepted first.
//! Without an upstream, forwarded lines are written to stdout (filter
//! mode). Default mode is SHADOW.

use dak_gateway::{handle_line, Evaluator, HostFacts, Intercept, Mode};
use dak_policy::PolicyPack;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

fn main() {
    std::process::exit(real_main());
}

fn real_main() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut pack_path: Option<String> = None;
    let mut mode = Mode::Shadow;
    let mut host = HostFacts::default();
    let mut upstream: Vec<String> = Vec::new();
    let mut receipt_key_file: Option<String> = None;
    let mut receipt_key_id = "dak-hmac-v1".to_string();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let next = |i: &mut usize| -> String {
            *i += 1;
            args.get(*i).cloned().unwrap_or_default()
        };
        match a.as_str() {
            "--pack" => pack_path = Some(next(&mut i)),
            "--mode" => match Mode::parse(&next(&mut i)) {
                Ok(m) => mode = m,
                Err(e) => {
                    eprintln!("dak-gateway: {e}");
                    return 2;
                }
            },
            "--principal" => host.principal_kind = next(&mut i),
            "--approval" => host.approval = next(&mut i),
            "--residency" => host.residency = next(&mut i),
            "--provenance" => host.provenance = next(&mut i),
            "--tenant" => host.tenant_id = next(&mut i),
            "--receipt-key-file" => receipt_key_file = Some(next(&mut i)),
            "--receipt-key-id" => receipt_key_id = next(&mut i),
            "--upstream-cmd" => {
                upstream = args[i + 1..].to_vec();
                break;
            }
            "--" => {
                upstream = args[i + 1..].to_vec();
                break;
            }
            other => {
                eprintln!("dak-gateway: unknown arg {other:?}");
                return 2;
            }
        }
        i += 1;
    }
    let pack_path = match pack_path {
        Some(p) => p,
        None => {
            eprintln!("dak-gateway: --pack is required");
            return 2;
        }
    };
    let pack = match PolicyPack::load(&pack_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("dak-gateway: pack load failed: {e}");
            return 2;
        }
    };
    let mut evaluator = Evaluator::new(pack, &mode);
    if let Some(key_path) = &receipt_key_file {
        match std::fs::read(key_path) {
            Ok(raw) => {
                let key: Vec<u8> = raw
                    .into_iter()
                    .skip_while(|b| b.is_ascii_whitespace())
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .skip_while(|b| b.is_ascii_whitespace())
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                match dak_evidence::ReceiptIssuer::new(&host.tenant_id, key, &receipt_key_id) {
                    Ok(issuer) => evaluator.issuer = Some(issuer),
                    Err(e) => {
                        eprintln!("dak-gateway: receipt issuer: {e}");
                        return 2;
                    }
                }
            }
            Err(e) => {
                eprintln!("dak-gateway: --receipt-key-file: {e}");
                return 2;
            }
        }
    }
    let stdout = Arc::new(Mutex::new(std::io::stdout()));

    if upstream.is_empty() {
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => break,
            };
            if line.trim().is_empty() {
                continue;
            }
            let out = match handle_line(&line, &mut evaluator, &host) {
                Intercept::Forward(s) => s,
                Intercept::Respond(s) => s,
            };
            let mut w = stdout.lock().unwrap();
            let _ = writeln!(w, "{out}");
            let _ = w.flush();
        }
        dump_issuer(&mut evaluator);
        eprintln!("dak-gateway: stats={}", evaluator.would_block_stats());
        return 0;
    }

    let mut child = match Command::new(&upstream[0])
        .args(&upstream[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dak-gateway: upstream spawn failed: {e}");
            return 2;
        }
    };
    let mut child_in = child.stdin.take().unwrap();
    let child_out = child.stdout.take().unwrap();
    let out_writer = Arc::clone(&stdout);
    let up_thread = std::thread::spawn(move || {
        let reader = BufReader::new(child_out);
        for line in reader.lines() {
            match line {
                Ok(l) => {
                    let mut w = out_writer.lock().unwrap();
                    let _ = writeln!(w, "{l}");
                    let _ = w.flush();
                }
                Err(_) => break,
            }
        }
    });

    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        match handle_line(&line, &mut evaluator, &host) {
            Intercept::Forward(s) => {
                if writeln!(child_in, "{s}").is_err() {
                    break;
                }
                let _ = child_in.flush();
            }
            Intercept::Respond(s) => {
                let mut w = stdout.lock().unwrap();
                let _ = writeln!(w, "{s}");
                let _ = w.flush();
            }
        }
    }
    drop(child_in);
    let _ = child.wait();
    let _ = up_thread.join();
    dump_issuer(&mut evaluator);
    eprintln!("dak-gateway: stats={}", evaluator.would_block_stats());
    0
}

fn dump_issuer(evaluator: &mut Evaluator) {
    if let Some(issuer) = evaluator.issuer.as_mut() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        issuer.checkpoint(now, true);
        eprintln!("dak-receipts={}", serde_json::json!(issuer.receipts()));
        eprintln!(
            "dak-checkpoints={}",
            serde_json::json!(issuer.checkpoints())
        );
    }
}
