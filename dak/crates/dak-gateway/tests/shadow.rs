//! Shadow-mode integration (BRIEF step 6): the gateway binary defaults to
//! SHADOW — a would-block `code_exec` call is forwarded to the upstream
//! (never blocked) and counted in would-block stats; `--mode enforce`
//! blocks it. Also prints would-block-by-class stats for the log.

use std::io::Write;
use std::process::{Command, Stdio};

const GATEWAY: &str = env!("CARGO_BIN_EXE_dak-gateway");
const DUMMY: &str = env!("CARGO_BIN_EXE_dak-dummy-tool");

fn run_gateway(mode_args: &[&str]) -> (String, String) {
    let root = format!("{}/../..", env!("CARGO_MANIFEST_DIR"));
    let mut child = Command::new(GATEWAY)
        .args(["--pack", &format!("{root}/tests/vectors/pack.json")])
        .args(mode_args)
        .args([
            "--principal",
            "agent",
            "--approval",
            "verified",
            "--residency",
            "allowed",
            "--provenance",
            "capability_token",
            "--upstream-cmd",
            DUMMY,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    writeln!(input, r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"run_shell","arguments":{{}}}}}}"#).unwrap();
    writeln!(input, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"x"}}}}}}"#).unwrap();
    writeln!(input, r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"charge_card","arguments":{{"amount_minor":1}}}}}}"#).unwrap();
    drop(input);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "gateway exit: {:?}", out.status);
    (
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn default_mode_is_shadow_and_never_blocks() {
    // No --mode flag: shadow is the default.
    let (stdout, stderr) = run_gateway(&[]);
    // code_exec reached the dummy upstream (its "ok run_shell" reply came back).
    assert!(
        stdout.contains("ok run_shell"),
        "shadow must forward:\n{stdout}\n{stderr}"
    );
    assert!(stdout.contains("ok read_file"), "{stdout}");
    assert!(stdout.contains("ok charge_card"), "{stdout}");
    // would-block stats by class on stderr.
    assert!(stderr.contains("\"would_block\":1"), "stats: {stderr}");
    assert!(stderr.contains("code_exec"), "stats by class: {stderr}");
}

#[test]
fn enforce_mode_blocks_would_block_calls() {
    let (stdout, _stderr) = run_gateway(&["--mode", "enforce"]);
    assert!(
        !stdout.contains("ok run_shell"),
        "enforce must block code_exec:\n{stdout}"
    );
    assert!(stdout.contains("DAK REFUSE"), "{stdout}");
    assert!(stdout.contains("ok read_file"), "{stdout}");
    // money with approval=verified (host-asserted) + capability token is ALLOW.
    assert!(stdout.contains("ok charge_card"), "{stdout}");
}

#[test]
fn shadow_stats_unit() {
    let root = format!("{}/../..", env!("CARGO_MANIFEST_DIR"));
    let pack = dak_policy::PolicyPack::load(&format!("{root}/tests/vectors/pack.json")).unwrap();
    let mut ev = dak_gateway::Evaluator::new(pack, &dak_gateway::Mode::Shadow);
    let host = dak_gateway::HostFacts {
        principal_kind: "agent".into(),
        approval: "verified".into(),
        residency: "allowed".into(),
        provenance: "capability_token".into(),
        tenant_id: "default".into(),
    };
    for (name, id) in [("run_shell", 1), ("read_file", 2)] {
        let line = format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{name}","arguments":{{}}}}}}"#
        );
        let _ = dak_gateway::handle_line(&line, &mut ev, &host);
    }
    let stats = ev.would_block_stats();
    assert_eq!(stats["evaluations"], 2);
    assert_eq!(stats["would_block"], 1);
    assert_eq!(stats["would_block_by_tool_class"]["code_exec"], 1);
    // Shadow: nothing was blocked.
    assert!(ev.log.iter().all(|r| !r.blocked()));
}
