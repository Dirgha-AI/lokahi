# -*- coding: utf-8 -*-
"""seccomp-BPF denial filter for spawned tool processes (G-34).

A best-effort second containment layer for the subprocess tool executor on
Linux: the child installs a seccomp-BPF filter (with ``no_new_privs``) that
returns ``EPERM`` for a conservative list of dangerous system calls (module
loading, reboot, mount, ptrace, bpf, keyctl, ...), and allows everything else.
The filter is inherited across ``execve`` and cannot be removed by the child.

This is deliberately a denylist and a defence in depth, not a sandbox: the
bubblewrap/nsjail wrapper remains the isolation boundary, and a tool that
requires isolation is still refused when neither is installed. Only the
x86_64 and aarch64 syscall tables are known; on other architectures the
module reports itself unsupported and the executor leaves the child unfiltered
(its existing fail-closed isolation policy is unchanged).

Standard library only (``ctypes``); no kernel headers or libseccomp needed.
"""
from __future__ import annotations

import ctypes
import os
import platform
from typing import Iterable, Optional

__all__ = [
    "SeccompError",
    "DEFAULT_DENY",
    "supported",
    "available",
    "syscall_number",
    "build_filter",
    "apply_filter",
    "preexec_deny_fn",
]

PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2

AUDIT_ARCH_X86_64 = 0xC000003E
AUDIT_ARCH_AARCH64 = 0xC00000B7

BPF_LD = 0x00
BPF_W = 0x00
BPF_ABS = 0x20
BPF_JMP = 0x05
BPF_JEQ = 0x10
BPF_JGE = 0x30
BPF_RET = 0x06
BPF_K = 0x00
SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_KILL_PROCESS = 0x80000000
EPERM = 1

# x86_64 and aarch64 syscall numbers for the denied calls. A name absent on
# an architecture is simply skipped there.
_DENY_NUMBERS = {
    "x86_64": {
        "socket": 41, "ptrace": 101, "mount": 165, "umount2": 166, "swapon": 167, "swapoff": 168,
        "reboot": 169, "sethostname": 170, "setdomainname": 171, "acct": 163,
        "init_module": 175, "finit_module": 313, "delete_module": 176,
        "kexec_load": 246, "kexec_file_load": 320, "perf_event_open": 298,
        "bpf": 321, "userfaultfd": 323, "keyctl": 250, "add_key": 248,
        "request_key": 249, "open_by_handle_at": 304, "name_to_handle_at": 303,
        "settimeofday": 164, "clock_settime": 227, "unshare": 272, "setns": 308,
        "pivot_root": 155, "chroot": 161, "mknod": 133, "mknodat": 259,
        "process_vm_readv": 310, "process_vm_writev": 311, "io_uring_setup": 425,
    },
    "aarch64": {
        "socket": 198, "ptrace": 117, "mount": 40, "umount2": 39, "swapon": 224, "swapoff": 225,
        "reboot": 142, "sethostname": 161, "setdomainname": 162, "acct": 89,
        "init_module": 105, "finit_module": 273, "delete_module": 106,
        "kexec_load": 104, "kexec_file_load": 294, "perf_event_open": 241,
        "bpf": 280, "userfaultfd": 282, "keyctl": 219, "add_key": 217,
        "request_key": 218, "open_by_handle_at": 265, "name_to_handle_at": 264,
        "settimeofday": 170, "clock_settime": 112, "unshare": 97, "setns": 268,
        "pivot_root": 41, "chroot": 51, "mknodat": 33,
        "process_vm_readv": 270, "process_vm_writev": 271, "io_uring_setup": 425,
    },
}

DEFAULT_DENY = (
    "ptrace", "mount", "umount2", "reboot", "kexec_load", "kexec_file_load",
    "init_module", "finit_module", "delete_module", "perf_event_open", "bpf",
    "userfaultfd", "keyctl", "add_key", "request_key", "open_by_handle_at",
    "name_to_handle_at", "settimeofday", "clock_settime", "swapon", "swapoff",
    "sethostname", "setdomainname", "acct", "pivot_root", "io_uring_setup",
)


class SeccompError(RuntimeError):
    """seccomp could not be applied or the architecture is unsupported."""


def _machine() -> str:
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return "x86_64"
    if machine in ("aarch64", "arm64"):
        return "aarch64"
    return machine


def supported(machine: Optional[str] = None) -> bool:
    return (machine or _machine()) in _DENY_NUMBERS


def syscall_number(name: str, machine: Optional[str] = None) -> int:
    arch = machine or _machine()
    table = _DENY_NUMBERS.get(arch)
    if table is None:
        raise SeccompError(f"unsupported architecture {arch!r}")
    if name not in table:
        raise SeccompError(f"unknown syscall {name!r} for {arch}")
    return table[name]


class _SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_uint8),
                ("jf", ctypes.c_uint8), ("k", ctypes.c_uint32)]


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_uint16), ("filter", ctypes.POINTER(_SockFilter))]


def _ins(code: int, jt: int = 0, jf: int = 0, k: int = 0):
    return (code, jt, jf, k)


def build_filter(denied: Iterable[str] = DEFAULT_DENY, *, machine: Optional[str] = None) -> list[tuple]:
    """Return the cBPF instruction list: arch check, then deny-list EPERM."""
    arch = machine or _machine()
    if arch not in _DENY_NUMBERS:
        raise SeccompError(f"unsupported architecture {arch!r}")
    audit_arch = AUDIT_ARCH_X86_64 if arch == "x86_64" else AUDIT_ARCH_AARCH64
    table = _DENY_NUMBERS[arch]
    numbers: list[int] = []
    for name in denied:
        if name in table and table[name] not in numbers:
            numbers.append(table[name])
    insns = [
        # load arch (offset 4 in struct seccomp_data)
        _ins(BPF_LD | BPF_W | BPF_ABS, k=4),
        _ins(BPF_JMP | BPF_JEQ | BPF_K, jt=1, jf=0, k=audit_arch),
        _ins(BPF_RET | BPF_K, k=SECCOMP_RET_KILL_PROCESS),
        # load syscall nr (offset 0)
        _ins(BPF_LD | BPF_W | BPF_ABS, k=0),
    ]
    if arch == "x86_64":
        # The x32 ABI sets bit 30 on the syscall number; deny it so x32
        # numbers cannot fall past the denylist to ALLOW.
        insns.append(_ins(BPF_JMP | BPF_JGE | BPF_K, jt=0, jf=1, k=0x40000000))
        insns.append(_ins(BPF_RET | BPF_K, k=SECCOMP_RET_ERRNO | EPERM))
    for nr in numbers:
        # if nr == k, fall through (jt=0) to the EPERM return; otherwise skip
        # it (jf=1) to the next check.
        insns.append(_ins(BPF_JMP | BPF_JEQ | BPF_K, jt=0, jf=1, k=nr))
        insns.append(_ins(BPF_RET | BPF_K, k=SECCOMP_RET_ERRNO | EPERM))
    insns.append(_ins(BPF_RET | BPF_K, k=SECCOMP_RET_ALLOW))
    return insns


def apply_filter(denied: Iterable[str] = DEFAULT_DENY, *, machine: Optional[str] = None) -> None:
    """Install the seccomp filter in the calling process (irreversible)."""
    arch = machine or _machine()
    insns = build_filter(denied, machine=arch)
    array = (_SockFilter * len(insns))(*[_SockFilter(*i) for i in insns])
    prog = _SockFprog(len(insns), array)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise SeccompError(f"prctl(PR_SET_NO_NEW_PRIVS) failed: {ctypes.get_errno()}")
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(prog), 0, 0) != 0:
        raise SeccompError(f"prctl(PR_SET_SECCOMP) failed: {ctypes.get_errno()}")


def preexec_deny_fn(denied: Iterable[str] = DEFAULT_DENY, *, machine: Optional[str] = None):
    """Return a ``preexec_fn`` that installs the filter in a child process."""
    names = tuple(denied)
    arch = machine or _machine()

    def _preexec() -> None:
        apply_filter(names, machine=arch)

    return _preexec


def available(machine: Optional[str] = None) -> bool:
    """True when this host is Linux on a known architecture (seccomp usable)."""
    return os.name == "posix" and platform.system().lower() == "linux" and supported(machine)
