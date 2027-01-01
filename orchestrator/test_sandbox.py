"""Trusted Linux test harness. No isolation => no project code is executed.

Landlock restricts filesystem access; seccomp denies network, process creation and
privileged escape mechanisms. This is intentionally Linux x86_64 only. Tests run
in a disposable source snapshot with a stripped environment and resource limits.
"""
from __future__ import annotations

import ctypes
import errno
import json
import os
from pathlib import Path
import platform
import resource
import sys
import sysconfig
import unittest


class SandboxUnavailable(RuntimeError):
    pass


def isolate(snapshot: Path, scratch: Path) -> dict:
    if sys.platform != 'linux' or platform.machine() not in {'x86_64', 'amd64'}:
        raise SandboxUnavailable('Landlock/seccomp harness supports Linux x86_64 only')
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    abi = libc.syscall(444, 0, 0, 1)
    if abi < 1:
        raise SandboxUnavailable('Kernel Landlock filesystem isolation unavailable')
    # v1 rights plus REFER (v2) and TRUNCATE (v3). Handling rights denies
    # them everywhere unless an explicit path rule below grants them.
    rights = (1 << (15 if abi >= 3 else 14 if abi >= 2 else 13)) - 1
    if abi < 3:
        raise SandboxUnavailable('Landlock ABI >= 3 required for truncate protection')
    class Ruleset(ctypes.Structure):
        _fields_ = [('handled_access_fs', ctypes.c_uint64)]
    class PathRule(ctypes.Structure):
        _pack_ = 1
        _fields_ = [('allowed_access', ctypes.c_uint64), ('parent_fd', ctypes.c_int)]
    attr = Ruleset(rights)
    ruleset = libc.syscall(444, ctypes.byref(attr), ctypes.sizeof(attr), 0)
    if ruleset < 0:
        raise SandboxUnavailable('Cannot create Landlock ruleset')
    read = (1 << 2) | (1 << 3)
    paths = {snapshot.resolve(): read, scratch.resolve(): rights & ~(1 << 0)}
    # Interpreter libraries, not arbitrary /usr, /home, /proc or /etc.
    for key in ('stdlib', 'platstdlib'):
        path = Path(sysconfig.get_path(key)).resolve()
        paths[path] = read
    for directory in ('/usr/lib/x86_64-linux-gnu', '/lib/x86_64-linux-gnu'):
        path = Path(directory).resolve()
        if path.exists():
            paths[path] = read
    try:
        for path, access in paths.items():
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                rule = PathRule(access, fd)
                if libc.syscall(445, ruleset, 1, ctypes.byref(rule), 0) != 0:
                    raise SandboxUnavailable('Cannot install Landlock path rule')
            finally:
                os.close(fd)
        if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
            raise SandboxUnavailable('Cannot set no_new_privs')
        if libc.syscall(446, ruleset, 0) != 0:
            raise SandboxUnavailable('Cannot restrict filesystem')
    finally:
        os.close(ruleset)
    class Filter(ctypes.Structure):
        _fields_ = [('code', ctypes.c_ushort), ('jt', ctypes.c_ubyte), ('jf', ctypes.c_ubyte), ('k', ctypes.c_uint32)]
    class Program(ctypes.Structure):
        _fields_ = [('len', ctypes.c_ushort), ('filter', ctypes.POINTER(Filter))]
    # Validate architecture, reject x32 ABI, deny networking, process creation,
    # namespace/mount/ptrace, cross-process I/O and kernel attack interfaces.
    # Landlock does not mediate file ownership, mode, timestamp or extended
    # attribute changes. Deny those metadata mutations even outside its paths.
    denied = {
        41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55,
        56, 57, 58, 59, 62, 101, 155, 161, 165, 166, 167, 168, 169,
        172, 173, 175, 176, 200, 234, 246, 248, 249, 250, 272, 288,
        298, 299, 303, 304, 307, 308, 310, 311, 313, 317, 321, 322,
        323, 424, 425, 426, 427, 428, 429, 430, 431, 432, 433, 435,
        438, 440, 442,
        90, 91, 92, 93, 94, 132, 133, 188, 189, 190, 197, 198, 199,
        235, 260, 261, 268, 280, 452,
        129, 141, 142, 144, 203, 251, 256, 279, 297, 312, 314,
    }
    instructions = [Filter(0x20, 0, 0, 4), Filter(0x15, 1, 0, 0xC000003E),
                    Filter(0x06, 0, 0, 0x80000000), Filter(0x20, 0, 0, 0),
                    Filter(0x35, 0, 1, 0x40000000), Filter(0x06, 0, 0, 0x80000000)]
    # glibc setrlimit uses prlimit64(0, ...). Permit that self-only form;
    # otherwise same-UID code could lower the orchestrator parent's limits.
    instructions.extend([Filter(0x15, 0, 4, 302), Filter(0x20, 0, 0, 16),
                         Filter(0x15, 0, 1, 0), Filter(0x06, 0, 0, 0x7FFF0000),
                         Filter(0x06, 0, 0, 0x00050000 | errno.EPERM)])
    for number in sorted(denied):
        instructions.extend([Filter(0x15, 0, 1, number), Filter(0x06, 0, 0, 0x00050000 | errno.EPERM)])
    instructions.append(Filter(0x06, 0, 0, 0x7FFF0000))
    filters = (Filter * len(instructions))(*instructions)
    program = Program(len(instructions), filters)
    if libc.prctl(22, 2, ctypes.byref(program), 0, 0) != 0:  # PR_SET_SECCOMP
        raise SandboxUnavailable('Cannot install seccomp filter')
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (2 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    return {'filesystem': 'Landlock', 'landlock_abi': abi, 'syscalls': 'seccomp', 'network': 'denied', 'process_creation': 'denied', 'source_writes': 'denied'}


def main() -> int:
    snapshot, scratch = (Path(p).resolve(strict=True) for p in sys.argv[1:3])
    try:
        isolation = isolate(snapshot, scratch)
    except (SandboxUnavailable, OSError) as exc:
        print(json.dumps({'sandbox_available': False, 'error': str(exc)}), flush=True)
        return 78
    os.chdir(snapshot)
    sys.path.insert(0, str(snapshot))
    sys.dont_write_bytecode = True
    print(json.dumps({'sandbox_available': True, 'isolation': isolation}), flush=True)
    pattern = sys.argv[3] if len(sys.argv) > 3 else 'test*.py'
    import re, importlib.util
    if re.fullmatch(r'test[A-Za-z0-9_*?-]{0,80}\.py', pattern) is None:
        raise ValueError('Invalid trusted discovery pattern')
    if len(sys.argv) > 4 and sys.argv[4] == '--independent':
        # Fresh isolated process: production package load_tests hooks cannot
        # replace, suppress or mutate the review suite/loader.
        spec = importlib.util.spec_from_file_location('_independent_review', snapshot / '_independent_review.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        suite = unittest.TestSuite()
        for candidate in tuple(module.__dict__.values()):
            if isinstance(candidate, type) and issubclass(candidate, unittest.TestCase) and candidate is not unittest.TestCase:
                suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(candidate))
    else:
        suite = unittest.defaultTestLoader.discover(str(snapshot / 'tests'), pattern=pattern, top_level_dir=str(snapshot))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps({'tests_run': result.testsRun, 'passed': result.wasSuccessful() and result.testsRun > 0}), flush=True)
    return 0 if result.wasSuccessful() and result.testsRun > 0 else 1


if __name__ == '__main__':
    raise SystemExit(main())
