"""Pure-stdlib ctypes + struct Linux seccomp-bpf filter (x86_64 + aarch64, blocks io_uring/ptrace/userfaultfd/TIOCSTI)."""

from __future__ import annotations

import ctypes
import errno
import platform
import struct
from typing import Any, Dict, List

BPF_LD = 0x00
BPF_W = 0x00
BPF_ABS = 0x20
BPF_JMP = 0x05
BPF_JEQ = 0x10
BPF_K = 0x00
BPF_RET = 0x06

SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ERRNO = 0x00050000

PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2

TIOCSTI = 0x5412

AUDIT_ARCH_X86_64 = 0xC000003E
AUDIT_ARCH_AARCH64 = 0xC00000B7

ARCH_TABLE = {
    "x86_64": {
        "audit_arch": AUDIT_ARCH_X86_64,
        "ioctl": 16,
        "blocked": {
            "io_uring_setup": 425,
            "io_uring_enter": 426,
            "ptrace": 101,
            "userfaultfd": 323,
            "kexec_load": 246,
            "mount": 165,
            "bpf": 321,
        },
    },
    "aarch64": {
        "audit_arch": AUDIT_ARCH_AARCH64,
        "ioctl": 29,
        "blocked": {
            "io_uring_setup": 425,
            "io_uring_enter": 426,
            "ptrace": 117,
            "userfaultfd": 282,
            "kexec_load": 104,
            "mount": 40,
            "bpf": 280,
        },
    },
}


class _SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_uint16),
        ("jt", ctypes.c_uint8),
        ("jf", ctypes.c_uint8),
        ("k", ctypes.c_uint32),
    ]


class _SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_uint16),
        ("filter", ctypes.POINTER(_SockFilter)),
    ]


def _stmt(code: int, k: int) -> bytes:
    return struct.pack("HBBI", code, 0, 0, k & 0xFFFFFFFF)


def _jump(code: int, k: int, jt: int, jf: int) -> bytes:
    return struct.pack("HBBI", code, jt & 0xFF, jf & 0xFF, k & 0xFFFFFFFF)


def build_seccomp_bpf(machine: str | None = None) -> Dict[str, Any]:
    arch = machine or platform.machine()
    spec = ARCH_TABLE.get(arch)
    if not spec:
        raise RuntimeError(f"Unsupported architecture for seccomp-bpf: {arch}")

    insns: List[bytes] = []
    # 0: Load arch (seccomp_data offset 4)
    insns.append(_stmt(BPF_LD | BPF_W | BPF_ABS, 4))
    # 1: Jump over KILL if arch matches
    insns.append(_jump(BPF_JMP | BPF_JEQ | BPF_K, spec["audit_arch"], 1, 0))
    # 2: Wrong arch -> KILL
    insns.append(_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS))

    # 3: Load syscall nr (seccomp_data offset 0)
    insns.append(_stmt(BPF_LD | BPF_W | BPF_ABS, 0))

    blocked_nrs = sorted(set(spec["blocked"].values()))
    ioctl_nr = spec["ioctl"]

    # Check blocked syscalls -> if match, jump to EPERM block near tail
    eperm_ret = SECCOMP_RET_ERRNO | (errno.EPERM & 0x0000FFFF)

    # Emit exact linear checks (clean jump offsets)
    # After loop:
    #   check ioctl == args[1] (offset 24 on little-endian 64-bit) == TIOCSTI -> jump to EPERM
    #   else ALLOW
    for idx, nr in enumerate(blocked_nrs):
        # On match, return EPERM immediately via jt=ret_idx; easier: inline RET? No, jump offset:
        # Actually jt=0 fall-through vs jt skip: skip 1 returns EPERM right below!
        insns.append(_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1))
        insns.append(_stmt(BPF_RET | BPF_K, eperm_ret))

    # Check ioctl(fd, TIOCSTI, ...)
    insns.append(_jump(BPF_JMP | BPF_JEQ | BPF_K, ioctl_nr, 0, 3))
    insns.append(_stmt(BPF_LD | BPF_W | BPF_ABS, 24))  # low 32 bits of args[1]
    insns.append(_jump(BPF_JMP | BPF_JEQ | BPF_K, TIOCSTI, 0, 1))
    insns.append(_stmt(BPF_RET | BPF_K, eperm_ret))

    # Default ALLOW
    insns.append(_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW))

    return {
        "arch": arch,
        "auditArch": hex(spec["audit_arch"]),
        "blockedSyscalls": list(spec["blocked"].keys()),
        "blockedIoctl": ["TIOCSTI"],
        "instructionCount": len(insns),
        "bytecode": b"".join(insns),
    }


def install_seccomp_filter(machine: str | None = None) -> Dict[str, Any]:
    prog_info = build_seccomp_bpf(machine)
    bc = prog_info["bytecode"]
    n = prog_info["instructionCount"]
    arr = (_SockFilter * n)()
    for i in range(n):
        code, jt, jf, k = struct.unpack("HBBI", bc[i * 8 : (i + 1) * 8])
        arr[i] = _SockFilter(code=code, jt=jt, jf=jf, k=k)
    fprog = _SockFprog(len=n, filter=arr)

    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    res = int(libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(fprog)))
    if res != 0:
        err = ctypes.get_errno()
        return {"applied": False, "errno": errno.errorcode.get(err, str(err)), "arch": prog_info["arch"]}
    return {"applied": True, "arch": prog_info["arch"], "instructionCount": n}
