#!/usr/local/bin/python3
"""Root-owned guest supervisor for one bounded, unprivileged Python AST parse."""
import base64
import hashlib
import json
import os
import platform
import resource
import re
import selectors
import signal
import stat
import subprocess
import sys
import sysconfig
import time

MAX_MANIFEST_BYTES = 128 * 1024
MAX_SOURCE_BYTES = 8 * 1024 * 1024
MAX_WORKER_OUTPUT = 384 * 1024
MAX_WORKER_ERROR = 16 * 1024
WORKER_PATH = "/testlab/backend/tools/python-ast-worker.py"
FLOW_PATH = "/testlab/backend/tools/python-bounded-flow.py"
EXCEPTION_PATH = "/testlab/backend/tools/python-exception-flow.py"
SCOPE_PATH = "/testlab/backend/tools/python-same-scope-loads.py"
LEXICAL_PATH = "/testlab/backend/tools/python-lexical-scopes.py"
STRAIGHT_PATH = "/testlab/backend/tools/python-straight-line-definitions.py"
GRAMMAR_PATH = "/testlab/backend/grammars/python/3.12.8/python.gram"
PROFILES = {
    "ast": (WORKER_PATH, None, "TESTLAB_PYTHON_AST_RESULT:"),
    "runtime-fixture": ("-", None, "TESTLAB_PYTHON_RUNTIME_RESULT:"),
    "runtime-project": ("-", None, "TESTLAB_PYTHON_PROJECT_RESULT:"),
    "bounded-flow": (FLOW_PATH, "flowAnalyzerSha256", "TESTLAB_PYTHON_FLOW_RESULT:"),
    "exception-flow": (EXCEPTION_PATH, "exceptionAnalyzerSha256", "TESTLAB_PYTHON_EXCEPTION_RESULT:"),
    "same-scope": (SCOPE_PATH, "sameScopeAnalyzerSha256", "TESTLAB_PYTHON_SCOPE_RESULT:"),
    "lexical-scopes": (LEXICAL_PATH, "lexicalAnalyzerSha256", "TESTLAB_PYTHON_LEXICAL_RESULT:"),
    "straight-line": (STRAIGHT_PATH, "straightLineAnalyzerSha256", "TESTLAB_PYTHON_STRAIGHT_RESULT:"),
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        while True:
            block = stream.read(1024 * 1024)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def path_ok(path):
    return (isinstance(path, str) and 0 < len(path) <= 4096 and
            not path.startswith("/") and "\\" not in path and not any(ord(char) < 32 or ord(char) == 127 for char in path) and
            all(part not in ("", ".", "..") for part in path.split("/")))


def cmdline():
    with open("/proc/cmdline", "r", encoding="ascii") as stream:
        return stream.read(8192).strip().split()


def argument(prefix):
    for item in cmdline():
        if item.startswith(prefix):
            return item[len(prefix):]
    return None


def runtime_manifest():
    executable = os.path.realpath(sys.executable)
    executable_sha = file_digest(executable)
    library_name = sysconfig.get_config_var("LDLIBRARY")
    library_dir = sysconfig.get_config_var("LIBDIR")
    library_path = os.path.join(library_dir, library_name) if library_name and library_dir else None
    library_sha = file_digest(library_path) if library_path and os.path.isfile(library_path) else None
    runtime_body = {
        "implementation": platform.python_implementation(),
        "version": platform.python_version(),
        "executableSha256": executable_sha,
        "librarySha256": library_sha
    }
    return {
        **runtime_body,
        "uid": os.getuid(), "gid": os.getgid(),
        "runtimeSha256": digest(json.dumps(runtime_body, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    }


def source_inventory_digest(entry, revision):
    row = {"path": entry["path"], "sha256": entry["sha256"], "bytes": entry["bytes"]}
    encoded = json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    payload = b"testlab-python-source-v2\n" + revision.encode("ascii") + b"\n" + encoded + b"\n"
    return digest(payload)


def list_source_files(root):
    root_info = os.lstat(root)
    if not stat.S_ISDIR(root_info.st_mode):
        raise ValueError("SOURCE_ROOT_TYPE")
    found = []
    for current, directories, files in os.walk(root, topdown=True, followlinks=False):
        for name in list(directories):
            path = os.path.join(current, name)
            info = os.lstat(path)
            if not stat.S_ISDIR(info.st_mode):
                raise ValueError("SOURCE_DIRECTORY_TYPE")
        for name in files:
            path = os.path.join(current, name)
            info = os.lstat(path)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("SOURCE_FILE_TYPE")
            found.append(os.path.relpath(path, root).replace(os.sep, "/"))
    return sorted(found, key=lambda value: value.encode("utf-8"))


def read_source(path, expected_bytes, expected_sha):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size != expected_bytes:
            raise ValueError("SOURCE_FILE_METADATA")
        chunks = []
        h = hashlib.sha256()
        total = 0
        while True:
            block = os.read(descriptor, 1024 * 1024)
            if not block:
                break
            total += len(block)
            if total > MAX_SOURCE_BYTES:
                raise ValueError("SOURCE_BYTE_LIMIT")
            h.update(block)
            chunks.append(block)
        if total != expected_bytes or h.hexdigest() != expected_sha:
            raise ValueError("SOURCE_DIGEST_MISMATCH")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


PROJECT_PATH = re.compile(r"(?:[a-z_][a-z0-9_]*/){0,7}[a-z_][a-z0-9_]*\.py\Z")
PROJECT_MODULE = re.compile(r"(?:[a-z_][a-z0-9_]*\.){0,7}test_[a-z0-9_]+\Z")


def project_source_inventory(manifest, revision, root):
    if (not isinstance(manifest, dict) or set(manifest) != {"version", "revisionSha256", "inventoryDigest", "testModule", "entries", "toolchain"} or
            manifest.get("version") != 3 or manifest.get("revisionSha256") != revision or
            not isinstance(manifest.get("testModule"), str) or len(manifest["testModule"]) > 120 or
            not PROJECT_MODULE.fullmatch(manifest["testModule"]) or
            not isinstance(manifest.get("entries"), list) or not 1 <= len(manifest["entries"]) <= 32):
        raise ValueError("PROJECT_MANIFEST_SCOPE")
    entries = []
    total = 0
    for entry in manifest["entries"]:
        if (not isinstance(entry, dict) or set(entry) != {"path", "sha256", "bytes"} or
                not isinstance(entry.get("path"), str) or len(entry["path"]) > 120 or not PROJECT_PATH.fullmatch(entry["path"]) or
                type(entry.get("bytes")) is not int or not 0 <= entry["bytes"] <= 65536 or
                not isinstance(entry.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])):
            raise ValueError("PROJECT_MANIFEST_ENTRY")
        total += entry["bytes"]
        if total > 512 * 1024:
            raise ValueError("PROJECT_SOURCE_BUDGET")
        entries.append({"path": entry["path"], "sha256": entry["sha256"], "bytes": entry["bytes"]})
    paths = [entry["path"] for entry in entries]
    if paths != sorted(set(paths)) or manifest["testModule"].replace(".", "/") + ".py" not in paths or list_source_files(root) != paths:
        raise ValueError("PROJECT_SOURCE_INVENTORY_MISMATCH")
    expected_directories = {"/".join(path.split("/")[:depth]) for path in paths for depth in range(1, len(path.split("/")))}
    observed_directories = {os.path.relpath(os.path.join(current, name), root).replace(os.sep, "/") for current, directories, _ in os.walk(root, topdown=True, followlinks=False) for name in directories}
    if observed_directories != expected_directories:
        raise ValueError("PROJECT_DIRECTORY_INVENTORY_MISMATCH")
    identity = {"testModule": manifest["testModule"], "entries": entries}
    inventory = digest(b"testlab-python-project-v1\n" + revision.encode("ascii") + b"\n" + json.dumps(identity, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n")
    if manifest.get("inventoryDigest") != inventory:
        raise ValueError("PROJECT_INVENTORY_DIGEST")
    for entry in entries:
        read_source(os.path.join(root, *entry["path"].split("/")), entry["bytes"], entry["sha256"])
    return inventory


def project_worker_source(test_module, source_root="/inputs/source"):
    # A fixed supervisor-owned unittest harness, not a submitted command.
    # The child imports only the operator-selected module from the read-only
    # project. It cannot attest its own identity or cleanup.
    if not isinstance(test_module, str) or len(test_module) > 120 or not PROJECT_MODULE.fullmatch(test_module):
        raise ValueError("PROJECT_MODULE_INVALID")
    return ("import importlib, io, json, os, sys, unittest\n"
            "sys.path.insert(0, " + repr(source_root) + ")\n"
            "module = " + repr(test_module) + "\n"
            "selected = importlib.import_module(module)\n"
            "expected_path = os.path.join(" + repr(source_root) + ", module.replace('.', '/') + '.py')\n"
            "if os.path.realpath(getattr(selected, '__file__', '')) != os.path.realpath(expected_path): raise RuntimeError('selected test module is outside approved project')\n"
            "suite = unittest.defaultTestLoader.loadTestsFromModule(selected)\n"
            "result = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)\n"
            "summary = {'schemaVersion': 1, 'testModule': module, 'testsRun': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped), 'expectedFailures': len(result.expectedFailures), 'unexpectedSuccesses': len(result.unexpectedSuccesses)}\n"
            "print(json.dumps(summary, separators=(',', ':')), flush=True)\n"
            "raise SystemExit(0 if result.wasSuccessful() and result.testsRun else 1)\n").encode("utf-8")


def apply_limits():
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    resource.setrlimit(resource.RLIMIT_NPROC, (16, 16))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    os.setgroups([])
    os.setgid(1000)
    os.setuid(1000)


def kill_and_reap(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        return False
    try:
        os.killpg(process.pid, 0)
        return False
    except ProcessLookupError:
        return True


def result_prefix():
    profile = argument("testlab_profile=") or "ast"
    return PROFILES.get(profile, PROFILES["ast"])[2]


def collect_bounded(process, request_bytes, timeout, stdout_limit, stderr_limit):
    """Stream all three pipes with one deadline and bounded output memory."""
    deadline = time.monotonic() + timeout
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    limits = {"stdout": stdout_limit, "stderr": stderr_limit}
    pending = memoryview(request_bytes)
    position = 0
    timed_out = truncated = False
    with selectors.DefaultSelector() as selector:
        for name in ("stdout", "stderr"):
            pipe = getattr(process, name)
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, name)
        if pending:
            os.set_blocking(process.stdin.fileno(), False)
            selector.register(process.stdin, selectors.EVENT_WRITE, "stdin")
        else:
            process.stdin.close()
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            for key, _ in selector.select(remaining):
                pipe, name = key.fileobj, key.data
                if name == "stdin":
                    try:
                        position += os.write(pipe.fileno(), pending[position:position + 16384])
                    except BlockingIOError:
                        continue
                    except BrokenPipeError:
                        position = len(pending)
                    if position == len(pending):
                        selector.unregister(pipe)
                        pipe.close()
                else:
                    try:
                        block = os.read(pipe.fileno(), min(16384, limits[name] - len(buffers[name]) + 1))
                    except BlockingIOError:
                        continue
                    if not block:
                        selector.unregister(pipe)
                        pipe.close()
                    else:
                        available = limits[name] - len(buffers[name])
                        buffers[name].extend(block[:available])
                        if len(block) > available:
                            truncated = True
                            break
            if truncated:
                break
    if not timed_out and not truncated:
        try:
            process.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            timed_out = True
    if timed_out or truncated:
        cleanup = kill_and_reap(process)
    else:
        # Descendants retaining the group are not a successful cleanup.
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            cleanup = True
        else:
            cleanup = kill_and_reap(process)
            # A descendant outliving the worker invalidates the observation
            # even if it can subsequently be terminated.
            cleanup = False
    for pipe in (process.stdin, process.stdout, process.stderr):
        pipe.close()
    return bytes(buffers["stdout"]), bytes(buffers["stderr"]), timed_out, truncated, cleanup


def worker_run(request_bytes, worker_path):
    process = subprocess.Popen(
        [sys.executable, "-I", "-S", "-B", worker_path],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        cwd="/tmp",
        env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/tmp",
             "LANG": "C.UTF-8", "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1"},
        close_fds=True, start_new_session=True, preexec_fn=apply_limits
    )
    try:
        stdout, stderr, timed_out, truncated, cleanup = collect_bounded(
            process, request_bytes, 15, MAX_WORKER_OUTPUT, MAX_WORKER_ERROR)
        child_uid = child_gid = None
        if worker_path == "-":
            # Popen succeeded after apply_limits dropped privileges; never trust
            # the submitted program to report its own identity or result.
            child_uid = child_gid = 1000
            for name in os.listdir("/proc"):
                if not name.isdigit():
                    continue
                try:
                    with open("/proc/" + name + "/status", "r", encoding="utf-8") as stream:
                        for line in stream:
                            if line.startswith("Uid:") and "1000" in line.split()[1:]:
                                cleanup = False
                except (FileNotFoundError, ProcessLookupError):
                    continue
        elif process.returncode == 0 and not truncated:
            parsed = json.loads(stdout.decode("utf-8"))
            child_uid = parsed.get("runtime", {}).get("uid")
            child_gid = parsed.get("runtime", {}).get("gid")
        return {
            "exitCode": process.returncode,
            "timedOut": timed_out,
            "truncated": truncated,
            "cleanupVerified": cleanup,
            "childUid": child_uid, "childGid": child_gid,
            "stdout": stdout[:MAX_WORKER_OUTPUT],
            "stderr": stderr[:MAX_WORKER_ERROR]
        }
    except Exception:
        cleanup = kill_and_reap(process)
        if not cleanup:
            raise RuntimeError("CLEANUP_UNVERIFIED")
        raise


def main():
    challenge = argument("testlab_challenge=")
    revision = argument("testlab_revision=")
    if (os.getuid() != 0 or not challenge or len(challenge) != 64 or
            any(char not in "0123456789abcdef" for char in challenge) or
            not revision or len(revision) != 64 or
            any(char not in "0123456789abcdef" for char in revision)):
        raise ValueError("GUEST_SCOPE_INVALID")
    if platform.python_version() != "3.12.8":
        raise ValueError("GUEST_PYTHON_VERSION")
    profile = argument("testlab_profile=") or "ast"
    if profile not in PROFILES:
        raise ValueError("GUEST_PROFILE_INVALID")
    worker_path, extra_hash, _prefix = PROFILES[profile]
    if not os.path.ismount("/inputs") or not os.path.isdir("/testlab"):
        raise ValueError("GUEST_MOUNTS_MISSING")
    with open("/proc/mounts", "r", encoding="utf-8") as stream:
        mounts = stream.read()
    if not any(line.split()[1] == "/inputs" and "ro," in line.split()[3] + "," for line in mounts.splitlines() if len(line.split()) >= 4):
        raise ValueError("INPUT_MOUNT_NOT_READ_ONLY")

    manifest_path = "/inputs/manifest.json"
    manifest_info = os.stat(manifest_path, follow_symlinks=False)
    if not stat.S_ISREG(manifest_info.st_mode) or manifest_info.st_size > MAX_MANIFEST_BYTES:
        raise ValueError("MANIFEST_METADATA")
    with open(manifest_path, "rb") as stream:
        manifest = json.loads(stream.read(MAX_MANIFEST_BYTES + 1).decode("utf-8"))
    if profile == "runtime-project":
        inventory_digest = project_source_inventory(manifest, revision, "/inputs/source")
        entry = None
        source = None
        worker_schema = 1
    else:
        if (manifest.get("version") != 2 or manifest.get("revisionSha256") != revision or
                not isinstance(manifest.get("entries"), list) or len(manifest["entries"]) != 1):
            raise ValueError("MANIFEST_SCOPE")
        worker_schema = manifest.get("workerSchemaVersion", 1)
        if type(worker_schema) is not int or (worker_schema != 1 and (profile != "straight-line" or worker_schema != 2)):
            raise ValueError("WORKER_SCHEMA_INVALID")
        entry = manifest["entries"][0]
        if (not path_ok(entry.get("path")) or not isinstance(entry.get("bytes"), int) or
                entry["bytes"] < 0 or entry["bytes"] > MAX_SOURCE_BYTES or
                not isinstance(entry.get("sha256"), str) or len(entry["sha256"]) != 64 or
                any(c not in "0123456789abcdef" for c in entry["sha256"])):
            raise ValueError("MANIFEST_ENTRY")
        inventory_digest = source_inventory_digest(entry, revision)
        if manifest.get("inventoryDigest") != inventory_digest:
            raise ValueError("INVENTORY_DIGEST")
        if list_source_files("/inputs/source") != ["payload.bin"]:
            raise ValueError("SOURCE_INVENTORY_MISMATCH")
        source = read_source("/inputs/source/payload.bin", entry["bytes"], entry["sha256"])

    expected = manifest.get("toolchain")
    if not isinstance(expected, dict):
        raise ValueError("TOOLCHAIN_MANIFEST_MISSING")
    runtime = runtime_manifest()
    analyzer_sha = file_digest(WORKER_PATH)
    grammar_sha = file_digest(GRAMMAR_PATH)
    if (expected.get("pythonVersion") != "3.12.8" or
            expected.get("analyzerSha256") != analyzer_sha or
            expected.get("grammarSha256") != grammar_sha or
            expected.get("runtimeSha256") != runtime["runtimeSha256"] or
            (extra_hash is not None and expected.get(extra_hash) != file_digest(worker_path))):
        raise ValueError("TOOLCHAIN_DIGEST_MISMATCH")

    if profile == "runtime-project":
        worker_input = project_worker_source(manifest["testModule"])
    else:
        request = {
            "schemaVersion": worker_schema, "path": entry["path"],
            "revisionSha256": revision, "sourceSha256": entry["sha256"],
            "sourceBase64": base64.b64encode(source).decode("ascii")
        }
        worker_input = source if profile == "runtime-fixture" else json.dumps(request, separators=(",", ":")).encode("utf-8")
    worker = worker_run(worker_input, worker_path)
    report = {
        "schemaVersion": 3 if profile == "runtime-project" else 2, "challenge": challenge, "revisionSha256": revision,
        "inputVerified": True,
        **({"testModule": manifest["testModule"]} if profile == "runtime-project" else {"sourcePath": entry["path"], "sourceSha256": entry["sha256"]}),
        "inventoryDigest": inventory_digest,
        "toolchainVerified": True, "runtimeSha256": runtime["runtimeSha256"],
        "workerExitCode": worker["exitCode"], "timedOut": worker["timedOut"],
        "truncated": worker["truncated"], "cleanupVerified": worker["cleanupVerified"],
        "childUid": worker["childUid"], "childGid": worker["childGid"],
        "stdoutBase64": base64.b64encode(worker["stdout"]).decode("ascii"),
        "stderrBase64": base64.b64encode(worker["stderr"]).decode("ascii")
    }
    encoded = base64.b64encode(json.dumps(report, separators=(",", ":")).encode("utf-8")).decode("ascii")
    print(result_prefix() + encoded, flush=True)
    return 0 if worker["exitCode"] == 0 and not worker["timedOut"] and not worker["truncated"] and worker["cleanupVerified"] else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        project = argument("testlab_profile=") == "runtime-project"
        reason = str(error) if project and re.fullmatch(r"[A-Z][A-Z0-9_]{0,95}", str(error)) else type(error).__name__
        failure = {
            "schemaVersion": 3 if project else 2, "challenge": argument("testlab_challenge="),
            "revisionSha256": argument("testlab_revision="),
            "inputVerified": False, "error": reason,
            "cleanupVerified": str(error) != "CLEANUP_UNVERIFIED", "timedOut": False, "truncated": False
        }
        encoded = base64.b64encode(json.dumps(failure, separators=(",", ":")).encode("utf-8")).decode("ascii")
        print(result_prefix() + encoded, flush=True)
        raise SystemExit(1)
