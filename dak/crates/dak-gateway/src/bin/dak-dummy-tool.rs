//! Dummy MCP tool server + V-00 harness client (test support tool, also
//! useful for manual gateway smoke tests).
//!
//! Modes:
//!   (default)            stdio JSON-RPC: ack every line; tools/call ->
//!                        a success tool result naming the tool.
//!   --unix-socket PATH   bind a Unix socket, serve ONE connection, reply
//!                        "ok <line>" to its first line, exit.
//!   --client PATH        connect to a Unix socket, send "ping", print the
//!                        reply line to stdout; exit 0 on reply, 2 on error.
//!   --landlock-write-test PATH
//!                        apply Landlock read-only on "/", then try to
//!                        create PATH: prints WRITE_DENIED (exit 0) when
//!                        the kernel refuses, WRITE_ALLOWED (exit 1) if
//!                        the write unexpectedly succeeds, exit 3 when
//!                        Landlock is unavailable.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(match args.first().map(String::as_str) {
        Some("--unix-socket") => serve_socket(&args[1]),
        Some("--client") => client(&args[1]),
        Some("--landlock-write-test") => landlock_write_test(&args[1]),
        _ => serve_stdio(),
    });
}

fn serve_stdio() -> i32 {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(&line).unwrap_or(serde_json::Value::Null);
        let id = v.get("id").cloned().unwrap_or(serde_json::Value::Null);
        let name = v
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
            .unwrap_or("");
        let resp = if v.get("method").and_then(|m| m.as_str()) == Some("tools/call") {
            serde_json::json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":format!("ok {name}")}],"isError":false}})
        } else {
            serde_json::json!({"jsonrpc":"2.0","id":id,"result":{}})
        };
        let _ = writeln!(out, "{resp}");
        let _ = out.flush();
    }
    0
}

fn serve_socket(path: &str) -> i32 {
    let _ = std::fs::remove_file(path);
    let listener = match UnixListener::bind(path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("dak-dummy-tool: bind {path}: {e}");
            return 2;
        }
    };
    match listener.accept() {
        Ok((mut stream, _)) => {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let _ = writeln!(stream, "ok {}", line.trim());
            let _ = stream.flush();
            0
        }
        Err(e) => {
            eprintln!("dak-dummy-tool: accept: {e}");
            2
        }
    }
}

fn client(path: &str) -> i32 {
    match UnixStream::connect(path) {
        Ok(mut stream) => {
            if writeln!(stream, "ping").is_err() {
                return 2;
            }
            let _ = stream.flush();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => 2,
                Ok(_) => {
                    print!("{line}");
                    let _ = std::io::stdout().flush();
                    0
                }
                Err(_) => 2,
            }
        }
        Err(e) => {
            eprintln!("dak-dummy-tool: connect {path}: {e}");
            2
        }
    }
}

fn landlock_write_test(path: &str) -> i32 {
    match dak_sandbox::apply_landlock_readonly(&[Path::new("/")]) {
        Ok(()) => {}
        Err(e) => {
            println!("LANDLOCK_UNAVAILABLE {e}");
            return 3;
        }
    }
    match std::fs::File::create(path) {
        Ok(_) => {
            println!("WRITE_ALLOWED {path}");
            let _ = std::fs::remove_file(path);
            1
        }
        Err(e) => {
            println!("WRITE_DENIED {path}: {e}");
            0
        }
    }
}
