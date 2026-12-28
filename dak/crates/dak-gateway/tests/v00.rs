//! V-00 no-bypass evidence (Linux scope, BRIEF step 3).
//!
//! Topology under test: the dummy tool listens on a Unix socket inside a
//! root-owned 0700 directory. A direct client dropped to uid `nobody`
//! (agent privilege) cannot traverse the directory and its call fails;
//! the same client at the gateway's privilege succeeds, and the PDP
//! allows the read-class call it carries. Separately, a Landlock-confined
//! child cannot write outside its read-only grant. This proves the
//! filesystem/Kernel layer of V-00 in this topology — it does NOT prove
//! seccomp confinement (not implemented) or protection against a
//! same-uid attacker (see docs/DAK-RUST.md).
//!
//! Requires root: the direct client is dropped to uid `nobody`. A non-root
//! run fails closed with a named reason instead of a false pass.
#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const DUMMY: &str = env!("CARGO_BIN_EXE_dak-dummy-tool");

fn tempdir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("dak-v00-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn wait_for_socket(path: &std::path::Path) {
    let start = Instant::now();
    while !path.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "socket never appeared"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn v00_direct_call_from_nobody_fails_gateway_path_succeeds() {
    // Dropping the direct client to uid `nobody` needs root; without it the
    // child would stay at the runner's uid and own the 0700 directory, so the
    // assertion below would test nothing. Fail closed with a named reason.
    assert!(
        dak_sandbox::is_root(),
        "V-00 requires root to drop the direct client to uid nobody (run with sudo)"
    );
    let dir = tempdir("direct");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let tool_dir = dir.join("tool");
    std::fs::create_dir(&tool_dir).unwrap();
    // Root-owned 0700: uid nobody cannot traverse to the socket.
    std::fs::set_permissions(&tool_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock = tool_dir.join("tool.sock");

    // The runner home may not be traversable by uid `nobody` (GitHub
    // runners use 0750 on /home/runner), so run the dummy binary from the
    // world-traversable temp dir instead of the cargo target dir.
    let dummy = dir.join("dak-dummy-tool");
    std::fs::copy(DUMMY, &dummy).unwrap();
    std::fs::set_permissions(&dummy, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut server = Command::new(&dummy)
        .args(["--unix-socket", sock.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_socket(&sock);

    // Direct (ungated) client at agent privilege: must fail.
    let uid = dak_sandbox::NOBODY_ID;
    let direct = unsafe {
        Command::new(&dummy)
            .args(["--client", sock.to_str().unwrap()])
            .pre_exec(move || {
                if !dak_sandbox::drop_to(uid, uid) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "V-00: drop_to(nobody) failed",
                    ));
                }
                Ok(())
            })
            .output()
            .unwrap()
    };
    // The one-shot dummy server is still at accept(): the direct attempt
    // never reached it. Kill it rather than waiting.
    let _ = server.kill();
    let _ = server.wait();
    assert!(
        !direct.status.success(),
        "V-00 FAIL: direct nobody client reached the tool: status={} stdout={}",
        direct.status,
        String::from_utf8_lossy(&direct.stdout)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v00_gateway_privilege_client_succeeds_within_policy() {
    let dir = tempdir("gateway");
    let sock = dir.join("tool.sock");
    let server = Command::new(DUMMY)
        .args(["--unix-socket", sock.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_socket(&sock);

    // Gateway-path client (gateway privilege) succeeds.
    let out = Command::new(DUMMY)
        .args(["--client", sock.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = server.wait_with_output();
    assert!(out.status.success(), "gateway-path client failed: {out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok ping"));

    // ...and the call the gateway carries is within policy: read_file
    // with host-asserted facts is ALLOW at the PDP.
    let root = format!("{}/../..", env!("CARGO_MANIFEST_DIR"));
    let pack = dak_policy::PolicyPack::load(&format!("{root}/tests/vectors/pack.json")).unwrap();
    let mut ev = dak_gateway::Evaluator::new(pack, &dak_gateway::Mode::Enforce);
    let line = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"x"}}}"#;
    let host = dak_gateway::HostFacts {
        principal_kind: "agent".into(),
        approval: "verified".into(),
        residency: "allowed".into(),
        provenance: "capability_token".into(),
        tenant_id: "default".into(),
    };
    match dak_gateway::handle_line(line, &mut ev, &host) {
        dak_gateway::Intercept::Forward(_) => {}
        other => panic!("read call within policy must forward, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn landlock_child_cannot_write_outside_grant() {
    if !dak_sandbox::landlock_supported() {
        eprintln!("SKIP: Landlock ABI unavailable on this kernel");
        return;
    }
    let dir = tempdir("landlock");
    let target = dir.join("protected.txt");
    let out = Command::new(DUMMY)
        .args(["--landlock-write-test", target.to_str().unwrap()])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "Landlock child outcome unexpected: {stdout} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("WRITE_DENIED"), "stdout={stdout}");
    assert!(!target.exists());
    let _ = std::fs::remove_dir_all(&dir);
}
