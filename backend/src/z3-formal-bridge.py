"""Read generated SMT-LIB and check satisfiability with a pinned Z3 library."""

import ctypes
import hashlib
import json
import os
import resource
import stat
import sys


def main():
    resource.setrlimit(resource.RLIMIT_AS, (768 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (3, 3))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    library_path, expected_hash, expected_version, query_path = sys.argv[1:]

    with os.fdopen(os.open(library_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as library:
        metadata = os.fstat(library.fileno())
        if not stat.S_ISREG(metadata.st_mode) or not 0 < metadata.st_size <= 256 * 1024 * 1024:
            raise ValueError("Invalid solver library")
        if hashlib.file_digest(library, "sha256").hexdigest() != expected_hash:
            raise ValueError("Solver library digest mismatch")
        z3 = ctypes.CDLL(f"/proc/self/fd/{library.fileno()}")

    z3.Z3_get_version.argtypes = [ctypes.POINTER(ctypes.c_uint)] * 4
    z3.Z3_get_version.restype = None
    version_parts = [ctypes.c_uint() for _ in range(4)]
    z3.Z3_get_version(*[ctypes.byref(part) for part in version_parts])
    version = ".".join(str(part.value) for part in version_parts)
    if version != expected_version:
        raise ValueError("Solver library version mismatch")

    with open(query_path, "rb") as source:
        query = source.read(65537)
    if not 1 <= len(query) <= 65536:
        raise ValueError("Solver query budget exceeded")
    z3.Z3_mk_config.argtypes = []
    z3.Z3_mk_config.restype = ctypes.c_void_p
    z3.Z3_del_config.argtypes = [ctypes.c_void_p]
    z3.Z3_del_config.restype = None
    z3.Z3_mk_context.argtypes = [ctypes.c_void_p]
    z3.Z3_mk_context.restype = ctypes.c_void_p
    z3.Z3_del_context.argtypes = [ctypes.c_void_p]
    z3.Z3_del_context.restype = None
    z3.Z3_eval_smtlib2_string.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    z3.Z3_eval_smtlib2_string.restype = ctypes.c_char_p
    config = z3.Z3_mk_config()
    try:
        context = z3.Z3_mk_context(config)
        try:
            answer = z3.Z3_eval_smtlib2_string(context, query).decode("ascii").splitlines()
        finally:
            z3.Z3_del_context(context)
    finally:
        z3.Z3_del_config(config)
    if not answer or answer[0] not in ("sat", "unsat", "unknown"):
        raise ValueError("Unexpected solver response")
    status = answer[0]
    if status == "unknown" and len(answer) == 2 and '"timeout"' in answer[1]:
        status = "timeout"
    print(json.dumps({"version": version, "status": status}))


if __name__ == "__main__":
    main()
