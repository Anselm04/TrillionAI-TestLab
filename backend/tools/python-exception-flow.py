#!/usr/bin/env python3
"""Bounded CPython 3.12.8 exception-syntax observations.

Source is parsed as data and is never executed. A handler name can overlap a
raised name; that overlap is not a decision that the handler runs. This is not
semantic analysis, not a proof, and not whole-system assurance.
"""
import ast
import base64
import hashlib
import json
import os
import platform
import sys
import sysconfig

EXPECTED_VERSION = (3, 12, 8)
MAX_REQUEST_BYTES = 12 * 1024 * 1024
MAX_SOURCE_BYTES = 8 * 1024 * 1024
MAX_AST_NODES = 200_000
MAX_OUTPUT_BYTES = 384 * 1024
ANALYZER_ID = "testlab-python-exception-flow"
ANALYZER_VERSION = "0.1.0"
TRY_TYPES = (ast.Try, ast.TryStar) if hasattr(ast, "TryStar") else (ast.Try,)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def valid_digest(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def valid_path(value):
    return (isinstance(value, str) and 0 < len(value) <= 4096 and
            not value.startswith("/") and "\\" not in value and
            not any(ord(char) < 32 or ord(char) == 127 for char in value) and
            all(part not in ("", ".", "..") for part in value.split("/")))


def runtime_manifest():
    executable = os.path.realpath(sys.executable)
    executable_sha = file_sha256(executable)
    library_name = sysconfig.get_config_var("LDLIBRARY")
    library_dir = sysconfig.get_config_var("LIBDIR")
    library_path = os.path.join(library_dir, library_name) if library_name and library_dir else None
    library_sha = file_sha256(library_path) if library_path and os.path.isfile(library_path) else None
    runtime = {
        "implementation": platform.python_implementation(),
        "version": platform.python_version(),
        "uid": os.getuid(),
        "gid": os.getgid(),
        "executableSha256": executable_sha,
        "librarySha256": library_sha,
    }
    runtime["runtimeSha256"] = sha256(json.dumps({
        "implementation": runtime["implementation"],
        "version": runtime["version"],
        "executableSha256": executable_sha,
        "librarySha256": library_sha,
    }, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    return runtime


def assurance_block():
    return {
        "wholeSystem": "NOT_ASSURED",
        "proof": "NOT_A_PROOF",
        "semanticAnalysis": "NOT_IMPLEMENTED",
        "scope": "SINGLE_FILE",
        "reachability": "NOT_DECIDED",
        "executed": False,
        "customerRunStatus": "NOT_EXECUTED",
    }


def coverage_block(visited, truncated):
    return {
        "astNodesVisited": visited,
        "truncated": truncated,
        "exceptions": "SYNTACTIC_HANDLER_NAMES",
        "reachability": "NOT_DECIDED",
        "nameOverlap": "NOT_A_CATCH_DECISION",
        "semanticAnalysis": "NOT_IMPLEMENTED",
        "proof": "NOT_A_PROOF",
        "wholeSystem": "NOT_ASSURED",
    }


class Budget:
    def __init__(self):
        self.visited = 0
        self.truncated = False

    def enter(self):
        self.visited += 1
        if self.visited > MAX_AST_NODES:
            self.truncated = True
            return False
        return True


def handler_of(node):
    if node.type is None:
        return {"kind": "BARE", "names": []}
    if isinstance(node.type, ast.Name):
        return {"kind": "NAMED", "names": [node.type.id]}
    if isinstance(node.type, ast.Tuple) and node.type.elts and all(isinstance(elt, ast.Name) for elt in node.type.elts):
        return {"kind": "NAMED", "names": [elt.id for elt in node.type.elts]}
    return {"kind": "DYNAMIC", "names": []}


def raise_of(node):
    exc = node.exc
    if exc is None:
        return {"kind": "RERAISE", "name": None}
    target = exc.func if isinstance(exc, ast.Call) else exc
    if isinstance(target, ast.Name):
        return {"kind": "INSTANCE" if isinstance(exc, ast.Call) else "TYPE", "name": target.id}
    return {"kind": "DYNAMIC", "name": None}


def walk(statements, scope, tries, loose, stack, budget):
    for stmt in statements:
        if budget.truncated or not budget.enter():
            return
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            qname = stmt.name if scope == "<module>" else f"{scope}.{stmt.name}"
            walk(stmt.body, qname, tries, loose, [], budget)
            continue
        if isinstance(stmt, ast.ClassDef):
            qname = stmt.name if scope == "<module>" else f"{scope}.{stmt.name}"
            walk(stmt.body, qname, tries, loose, [], budget)
            continue
        if isinstance(stmt, ast.Raise):
            item = raise_of(stmt)
            item["lineno"] = stmt.lineno
            item["scope"] = scope
            if stack:
                stack[-1]["record"][stack[-1]["region"]].append(item)
            else:
                loose.append(item)
            continue
        if isinstance(stmt, TRY_TYPES):
            if len(tries) >= 8000:
                budget.truncated = True
                return
            record = {
                "scope": scope,
                "lineno": stmt.lineno,
                "star": isinstance(stmt, getattr(ast, "TryStar", ())),
                "handlers": [handler_of(handler) for handler in stmt.handlers],
                "hasElse": bool(stmt.orelse),
                "hasFinally": bool(stmt.finalbody),
                "bodyRaises": [],
                "handlerRaises": [],
                "elseRaises": [],
                "finallyRaises": [],
            }
            tries.append(record)
            walk(stmt.body, scope, tries, loose, [*stack, {"record": record, "region": "bodyRaises"}], budget)
            named = {name for handler in record["handlers"] if handler["kind"] == "NAMED" for name in handler["names"]}
            for item in record["bodyRaises"]:
                item["nameOverlap"] = bool(item.get("name") and item["name"] in named)
            for handler in stmt.handlers:
                walk(handler.body, scope, tries, loose, [*stack, {"record": record, "region": "handlerRaises"}], budget)
            walk(stmt.orelse, scope, tries, loose, [*stack, {"record": record, "region": "elseRaises"}], budget)
            walk(stmt.finalbody, scope, tries, loose, [*stack, {"record": record, "region": "finallyRaises"}], budget)
            continue
        if isinstance(stmt, ast.Match):
            for case in stmt.cases:
                walk(case.body, scope, tries, loose, stack, budget)
            continue
        for body in (getattr(stmt, "body", None), getattr(stmt, "orelse", None)):
            if isinstance(body, list) and body and isinstance(body[0], ast.stmt):
                walk(body, scope, tries, loose, stack, budget)


def analyze_tree(tree, budget):
    tries = []
    loose = []
    walk(tree.body, "<module>", tries, loose, [], budget)
    if budget.truncated:
        status = "TRUNCATED"
    elif tries or loose:
        status = "UNRESOLVED_REMAINS"
    else:
        status = "STRUCTURED"
    return status, tries, loose


def failed(path, source_sha, source_len, diagnostic):
    return {
        "schemaVersion": 1,
        "status": "FAILED",
        "sourcePath": path,
        "sourceSha256": source_sha,
        "sourceBytes": source_len,
        "language": "python",
        "languageVersion": platform.python_version(),
        "executed": False,
        "semanticAnalysis": "NOT_IMPLEMENTED",
        "tries": [],
        "unhandledRaises": [],
        "diagnostics": [diagnostic],
        "assurance": assurance_block(),
        "coverage": coverage_block(0, False),
    }


def analyze_source(path, source):
    source_sha = sha256(source)
    try:
        text = source.decode("utf-8")
    except UnicodeDecodeError as error:
        return failed(path, source_sha, len(source), {
            "code": "UNSUPPORTED_ENCODING", "message": "Source is not valid UTF-8", "byteOffset": error.start,
        })
    try:
        tree = ast.parse(text, filename=path, mode="exec", type_comments=False, feature_version=(3, 12))
    except SyntaxError as error:
        return failed(path, source_sha, len(source), {
            "code": "SYNTAX_ERROR", "message": str(error.msg)[:512], "line": error.lineno, "column": error.offset,
        })
    except (ValueError, TypeError, RecursionError, MemoryError) as error:
        return failed(path, source_sha, len(source), {"code": "PARSER_LIMIT_OR_ERROR", "message": type(error).__name__})
    budget = Budget()
    try:
        status, tries, loose = analyze_tree(tree, budget)
    except RecursionError:
        return failed(path, source_sha, len(source), {"code": "PARSER_LIMIT_OR_ERROR", "message": "RecursionError"})
    return {
        "schemaVersion": 1,
        "status": status,
        "sourcePath": path,
        "sourceSha256": source_sha,
        "sourceBytes": len(source),
        "language": "python",
        "languageVersion": platform.python_version(),
        "executed": False,
        "semanticAnalysis": "NOT_IMPLEMENTED",
        "tries": tries,
        "unhandledRaises": loose,
        "diagnostics": [{"code": "TRUNCATED", "message": "Exception walk exceeded its node budget"}] if budget.truncated else [],
        "assurance": assurance_block(),
        "coverage": coverage_block(budget.visited, budget.truncated),
    }


def emit(value, exit_code=0):
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_OUTPUT_BYTES:
        value = {
            "schemaVersion": 1, "status": "TRUNCATED", "executed": False, "semanticAnalysis": "NOT_IMPLEMENTED",
            "tries": [], "unhandledRaises": [],
            "diagnostics": [{"code": "OUTPUT_LIMIT", "message": "Exception output exceeded the byte budget"}],
            "assurance": assurance_block(),
            "coverage": coverage_block(0, True),
        }
        encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sys.stdout.buffer.write(encoded)
    sys.stdout.buffer.flush()
    return exit_code


def main():
    if sys.version_info[:3] != EXPECTED_VERSION or platform.python_implementation() != "CPython":
        return emit({"schemaVersion": 1, "status": "BLOCKED", "reason": "PYTHON_TOOLCHAIN_VERSION_MISMATCH",
                     "expected": "3.12.8", "actual": platform.python_version(), "executed": False,
                     "semanticAnalysis": "NOT_IMPLEMENTED"}, 2)
    request_bytes = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    if len(request_bytes) > MAX_REQUEST_BYTES:
        return emit({"schemaVersion": 1, "status": "BLOCKED", "reason": "REQUEST_BYTE_LIMIT",
                     "executed": False, "semanticAnalysis": "NOT_IMPLEMENTED"}, 2)
    try:
        request = json.loads(request_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return emit({"schemaVersion": 1, "status": "BLOCKED", "reason": "INVALID_REQUEST",
                     "executed": False, "semanticAnalysis": "NOT_IMPLEMENTED"}, 2)
    if (not isinstance(request, dict) or request.get("schemaVersion") != 1 or
            not valid_path(request.get("path")) or not valid_digest(request.get("revisionSha256")) or
            not valid_digest(request.get("sourceSha256")) or not isinstance(request.get("sourceBase64"), str)):
        return emit({"schemaVersion": 1, "status": "BLOCKED", "reason": "INVALID_SOURCE_SCOPE",
                     "executed": False, "semanticAnalysis": "NOT_IMPLEMENTED"}, 2)
    try:
        source = base64.b64decode(request["sourceBase64"], validate=True)
    except (ValueError, base64.binascii.Error):
        return emit({"schemaVersion": 1, "status": "BLOCKED", "reason": "INVALID_SOURCE_ENCODING",
                     "executed": False, "semanticAnalysis": "NOT_IMPLEMENTED"}, 2)
    if len(source) > MAX_SOURCE_BYTES or sha256(source) != request["sourceSha256"]:
        return emit({"schemaVersion": 1, "status": "BLOCKED", "reason": "SOURCE_DIGEST_OR_SIZE_MISMATCH",
                     "executed": False, "semanticAnalysis": "NOT_IMPLEMENTED"}, 2)
    try:
        runtime = runtime_manifest()
        result = analyze_source(request["path"], source)
        result["revisionSha256"] = request["revisionSha256"]
        result["runtime"] = runtime
        result["analyzer"] = {
            "analyzerId": ANALYZER_ID,
            "analyzerVersion": ANALYZER_VERSION,
            "analyzerSha256": file_sha256(__file__),
            "grammarId": "cpython-ast",
            "grammarVersion": "3.12.8",
            "runtimeSha256": runtime["runtimeSha256"],
        }
        result["executed"] = False
        result["semanticAnalysis"] = "NOT_IMPLEMENTED"
        return emit(result)
    except (OSError, ValueError, MemoryError) as error:
        return emit({"schemaVersion": 1, "status": "BLOCKED", "reason": type(error).__name__,
                     "executed": False, "semanticAnalysis": "NOT_IMPLEMENTED"}, 2)


if __name__ == "__main__":
    raise SystemExit(main())
