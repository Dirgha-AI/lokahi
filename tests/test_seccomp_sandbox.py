# -*- coding: utf-8 -*-
"""seccomp-BPF denial filter for spawned tool processes (G-34)."""
from __future__ import annotations

import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_seccomp as sec  # noqa: E402


class TestFilterBuild(unittest.TestCase):
    def test_filter_denies_configured_syscalls_and_allows_default(self):
        insns = sec.build_filter(["socket", "ptrace"], machine="x86_64")
        # arch check + load nr + x32 boundary + (jeq, ret-errno)*2 + allow
        self.assertEqual(len(insns), 6 + 2 * 2 + 1)
        self.assertEqual(insns[0][0], sec.BPF_LD | sec.BPF_W | sec.BPF_ABS)
        self.assertEqual(insns[0][3], 4)
        self.assertEqual(insns[1][3], sec.AUDIT_ARCH_X86_64)
        self.assertEqual(insns[2][3], sec.SECCOMP_RET_KILL_PROCESS)
        self.assertEqual(insns[4][0], sec.BPF_JMP | sec.BPF_JGE | sec.BPF_K)
        self.assertEqual(insns[4][3], 0x40000000)
        self.assertEqual(insns[5][3], sec.SECCOMP_RET_ERRNO | sec.EPERM)
        self.assertEqual(insns[6][3], 41)
        self.assertEqual(insns[7][3], sec.SECCOMP_RET_ERRNO | sec.EPERM)
        self.assertEqual(insns[8][3], 101)
        self.assertEqual(insns[-1][3], sec.SECCOMP_RET_ALLOW)

    def test_unknown_syscalls_are_skipped_and_bad_arch_is_refused(self):
        insns = sec.build_filter(["not_a_syscall"], machine="x86_64")
        self.assertEqual(len(insns), 7)
        with self.assertRaises(sec.SeccompError):
            sec.build_filter(["socket"], machine="mips64")
        with self.assertRaises(sec.SeccompError):
            sec.syscall_number("socket", machine="mips64")

    def test_default_deny_is_non_empty_and_targets_dangerous_calls(self):
        for name in ("ptrace", "mount", "reboot", "bpf", "keyctl"):
            self.assertIn(name, sec.DEFAULT_DENY)


@unittest.skipUnless(sec.available(), "seccomp filter tests need Linux on x86_64/aarch64")
class TestFilterExecution(unittest.TestCase):
    def test_child_cannot_make_a_socket_when_denied(self):
        program = (
            "import socket\n"
            "try:\n"
            "    socket.socket()\n"
            "    print('made')\n"
            "except Exception as exc:\n"
            "    print(type(exc).__name__)\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", program], capture_output=True, text=True,
            preexec_fn=sec.preexec_deny_fn(["socket"]),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "PermissionError")

    def test_child_still_runs_normal_work_under_default_filter(self):
        program = "print(open('/proc/self/status').read().split('Seccomp:')[1].split()[0])"
        proc = subprocess.run(
            [sys.executable, "-c", program], capture_output=True, text=True,
            preexec_fn=sec.preexec_deny_fn(),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "2")


@unittest.skipUnless(sec.available(), "seccomp filter tests need Linux on x86_64/aarch64")
class TestExecutorSeccompWiring(unittest.TestCase):
    def test_describe_reports_seccomp_availability(self):
        from lokahi_executor import SubprocessToolExecutor
        executor = SubprocessToolExecutor()
        self.assertTrue(executor.describe()["seccomp_available"])

    def test_trusted_unsandboxed_tool_still_executes_under_seccomp(self):
        from lokahi_executor import SubprocessToolExecutor, ToolSpec
        executor = SubprocessToolExecutor(
            specs=[ToolSpec.command(
                "say", (sys.executable, "-c", "print('ok')"),
                requires_isolation=False, allow_unsandboxed=True,
            )],
            which=lambda _name: None,
        )
        result = executor.execute("say", {})
        self.assertTrue(result.ok, result.reason)
        self.assertIn("ok", result.stdout)
        self.assertFalse(result.sandboxed)

    def test_executor_installs_the_filter_for_unsandboxed_tools(self):
        from lokahi_executor import SubprocessToolExecutor, ToolSpec
        probe = SubprocessToolExecutor(
            specs=[ToolSpec.command(
                "status", (sys.executable, "-c",
                           "print(open('/proc/self/status').read().split('Seccomp:')[1].split()[0])"),
                requires_isolation=False, allow_unsandboxed=True,
            )],
            which=lambda _name: None,
        )
        result = probe.execute("status", {})
        self.assertTrue(result.ok, result.reason)
        self.assertEqual(result.stdout.strip(), "2")


if __name__ == "__main__":
    unittest.main()
