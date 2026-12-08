"""Pure-stdlib ctypes Linux Landlock LSM wrapper (syscalls 444/445/446, ABI v1-v5)."""

from __future__ import annotations

import ctypes
import errno
import os
import pathlib
from typing import Any, Dict, List

SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446

LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
LANDLOCK_RULE_PATH_BENEATH = 1

PR_SET_NO_NEW_PRIVS = 38

# Access rights (ABI v1+)
ACCESS_FS_EXECUTE = 1 << 0
ACCESS_FS_WRITE_FILE = 1 << 1
ACCESS_FS_READ_FILE = 1 << 2
ACCESS_FS_READ_DIR = 1 << 3
ACCESS_FS_REMOVE_DIR = 1 << 4
ACCESS_FS_REMOVE_FILE = 1 << 5
ACCESS_FS_MAKE_CHAR = 1 << 6
ACCESS_FS_MAKE_DIR = 1 << 7
ACCESS_FS_MAKE_REG = 1 << 8
ACCESS_FS_MAKE_SOCK = 1 << 9
ACCESS_FS_MAKE_FIFO = 1 << 10
ACCESS_FS_MAKE_BLOCK = 1 << 11
ACCESS_FS_MAKE_SYM = 1 << 12
# ABI v2 / v3 / v5 extensions
ACCESS_FS_REFER = 1 << 13
ACCESS_FS_TRUNCATE = 1 << 14
ACCESS_FS_IOCTL_DEV = 1 << 15

READ_ONLY_MASK = ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR
READ_WRITE_BASE_MASK = (
    ACCESS_FS_EXECUTE
    | ACCESS_FS_WRITE_FILE
    | ACCESS_FS_READ_FILE
    | ACCESS_FS_READ_DIR
    | ACCESS_FS_REMOVE_DIR
    | ACCESS_FS_REMOVE_FILE
    | ACCESS_FS_MAKE_DIR
    | ACCESS_FS_MAKE_REG
    | ACCESS_FS_MAKE_SYM
)


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _PathBeneathAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]
    _pack_ = 1


def _get_libc() -> OptionalLibc:  # type: ignore[name-defined]
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    return libc


def handled_mask_for_abi(abi_version: int) -> int:
    mask = READ_WRITE_BASE_MASK | ACCESS_FS_MAKE_CHAR | ACCESS_FS_MAKE_SOCK | ACCESS_FS_MAKE_FIFO | ACCESS_FS_MAKE_BLOCK
    if abi_version >= 2:
        mask |= ACCESS_FS_REFER
    if abi_version >= 3:
        mask |= ACCESS_FS_TRUNCATE
    if abi_version >= 5:
        mask |= ACCESS_FS_IOCTL_DEV
    return mask


def probe_landlock_abi() -> Dict[str, Any]:
    try:
        libc = _get_libc()
        ret = libc.syscall(
            ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
            ctypes.c_void_p(0),
            ctypes.c_size_t(0),
            ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION),
        )
        if ret < 0:
            err = ctypes.get_errno()
            return {"supported": False, "abi": 0, "errno": err, "reason": errno.errorcode.get(err, str(err))}
        return {"supported": True, "abi": int(ret), "handledMask": handled_mask_for_abi(int(ret))}
    except Exception as exc:
        return {"supported": False, "abi": 0, "reason": str(exc)}


class LandlockSandbox:
    def __init__(self, read_only: List[str] | None = None, read_write: List[str] | None = None):
        self.read_only = [str(p) for p in (read_only or [])]
        self.read_write = [str(p) for p in (read_write or [])]

    def apply(self) -> Dict[str, Any]:
        probe = probe_landlock_abi()
        if not probe.get("supported"):
            return {"applied": False, "probe": probe}

        abi = probe["abi"]
        mask = handled_mask_for_abi(abi)
        rw_allowed = READ_WRITE_BASE_MASK | (ACCESS_FS_TRUNCATE if abi >= 3 else 0)
        ro_allowed = READ_ONLY_MASK

        libc = _get_libc()
        attr = _RulesetAttr(handled_access_fs=mask)
        ruleset_fd = int(
            libc.syscall(
                ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
                ctypes.byref(attr),
                ctypes.c_size_t(ctypes.sizeof(attr)),
                ctypes.c_uint32(0),
            )
        )
        if ruleset_fd < 0:
            err = ctypes.get_errno()
            return {"applied": False, "stage": "create_ruleset", "errno": errno.errorcode.get(err, str(err))}

        added_paths: List[str] = []
        try:
            for path_str, access_bits in (
                [(p, ro_allowed) for p in self.read_only] + [(p, rw_allowed) for p in self.read_write]
            ):
                p = pathlib.Path(path_str)
                if not p.exists():
                    continue
                fd = os.open(str(p), os.O_PATH | os.O_CLOEXEC)
                try:
                    p_attr = _PathBeneathAttr(allowed_access=access_bits, parent_fd=fd)
                    res = int(
                        libc.syscall(
                            ctypes.c_long(SYS_LANDLOCK_ADD_RULE),
                            ctypes.c_int(ruleset_fd),
                            ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
                            ctypes.byref(p_attr),
                            ctypes.c_uint32(0),
                        )
                    )
                    if res == 0:
                        added_paths.append(str(p))
                finally:
                    os.close(fd)

            libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
            res = int(libc.syscall(ctypes.c_long(SYS_LANDLOCK_RESTRICT_SELF), ctypes.c_int(ruleset_fd), ctypes.c_uint32(0)))
            if res != 0:
                err = ctypes.get_errno()
                return {"applied": False, "stage": "restrict_self", "abi": abi, "errno": errno.errorcode.get(err, str(err))}
            return {"applied": True, "abi": abi, "pathsBound": added_paths}
        finally:
            os.close(ruleset_fd)
