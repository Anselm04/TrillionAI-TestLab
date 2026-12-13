#!/usr/bin/env python3
"""Bounded CPython 3.12.8 AST extractor. Source is parsed as data, never executed."""
import ast
import base64
import hashlib
import json
import os
import platform
import sys
import sysconfig
from pathlib import Path

EXPECTED_VERSION = (3, 12, 8)
MAX_REQUEST_BYTES = 12 * 1024 * 1024
MAX_SOURCE_BYTES = 8 * 1024 * 1024
MAX_AST_NODES = 200_000
MAX_SYMBOLS = 100_000
MAX_REFERENCES = 200_000
MAX_IMPORTS = 50_000
MAX_OUTPUT_BYTES = 384 * 1024
ANALYZER_ID = "testlab-python-ast"
ANALYZER_VERSION = "0.1.0"
GRAMMAR_ID = "cpython-peg-python"
GRAMMAR_VERSION = "3.12.8"
GRAMMAR_PATH = Path(__file__).resolve().parents[1] / "grammars" / "python" / "3.12.8" / "python.gram"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def valid_digest(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def valid_path(value):
    return (isinstance(value, str) and 0 < len(value) <= 4096 and
            not value.startswith("/") and "\\" not in value and not any(ord(char) < 32 or ord(char) == 127 for char in value) and
            all(part not in ("", ".", "..") for part in value.split("/")))


def runtime_manifest():
    executable = os.path.realpath(sys.executable)
    executable_sha = file_sha256(executable)
    library_name = sysconfig.get_config_var("LDLIBRARY")
    library_dir = sysconfig.get_config_var("LIBDIR")
    library_path = os.path.join(library_dir, library_name) if library_name and library_dir else None
    library_sha = file_sha256(library_path) if library_path and os.path.isfile(library_path) else None
    return {
        "implementation": platform.python_implementation(),
        "version": platform.python_version(),
        "uid": os.getuid(), "gid": os.getgid(),
        "executableSha256": executable_sha,
        "librarySha256": library_sha,
        "runtimeSha256": sha256(json.dumps({
            "implementation": platform.python_implementation(),
            "version": platform.python_version(),
            "executableSha256": executable_sha,
            "librarySha256": library_sha
        }, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    }


def source_offsets(source):
    offsets = [0]
    index = 0
    while index < len(source):
        if source[index] == 10:
            index += 1
            offsets.append(index)
        elif source[index] == 13:
            index += 2 if index + 1 < len(source) and source[index + 1] == 10 else 1
            offsets.append(index)
        else:
            index += 1
    return offsets


def source_range(node, offsets, source_length):
    line = getattr(node, "lineno", None)
    column = getattr(node, "col_offset", None)
    end_line = getattr(node, "end_lineno", None)
    end_column = getattr(node, "end_col_offset", None)
    if not all(isinstance(v, int) for v in (line, column, end_line, end_column)):
        return None
    if line < 1 or end_line < line or line > len(offsets) or end_line > len(offsets):
        return None
    start = offsets[line - 1] + column
    end = offsets[end_line - 1] + end_column
    if start < 0 or end <= start or end > source_length:
        return None
    return {
        "startByte": start, "endByte": end,
        "startLine": line, "endLine": end_line
    }


def stable_id(path, kind, name, start, end):
    value = json.dumps([path, kind, name, start, end], ensure_ascii=False, separators=(",", ":"))
    return sha256(value.encode("utf-8"))


def parser_output(request, source, runtime, analyzer_sha, grammar_sha):
    path = request["path"]
    source_sha = request["sourceSha256"]
    base = {
        "schemaVersion": 1,
        "status": "FAILED",
        "parseStatus": "FAILED",
        "sourcePath": path,
        "sourceSha256": source_sha,
        "sourceBytes": len(source),
        "language": "python",
        "languageVersion": runtime["version"],
        "analyzer": {
            "analyzerId": ANALYZER_ID, "analyzerVersion": ANALYZER_VERSION,
            "analyzerSha256": analyzer_sha, "grammarId": GRAMMAR_ID,
            "grammarVersion": GRAMMAR_VERSION, "grammarSha256": grammar_sha,
            "runtimeSha256": runtime["runtimeSha256"],
            "pythonExecutableSha256": runtime["executableSha256"],
            "pythonLibrarySha256": runtime["librarySha256"]
        },
        "topLevelNodes": [], "symbols": [], "references": [], "dependencies": [],
        "completedCapabilities": [], "diagnostics": [],
        "coverage": {"astNodesVisited": 0, "topLevelNodes": 0, "symbols": 0,
                     "references": 0, "dependencies": 0, "truncated": False}
    }
    try:
        text = source.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        base["parseStatus"] = "UNSUPPORTED"
        base["status"] = "UNSUPPORTED"
        base["diagnostics"] = [{"code": "UNSUPPORTED_ENCODING", "message": "Source is not valid UTF-8",
                                "byteOffset": error.start}]
        return base
    try:
        tree = ast.parse(text, filename=path, mode="exec", type_comments=True, feature_version=(3, 12))
    except SyntaxError as error:
        base["diagnostics"] = [{
            "code": "SYNTAX_ERROR", "message": str(error.msg)[:512],
            "line": error.lineno, "column": error.offset,
            "endLine": error.end_lineno, "endColumn": error.end_offset
        }]
        return base
    except (ValueError, TypeError, RecursionError, MemoryError) as error:
        base["diagnostics"] = [{"code": "PARSER_LIMIT_OR_ERROR", "message": type(error).__name__}]
        return base

    offsets = source_offsets(source)
    visited = []
    parents = {}
    stack = [(tree, None)]
    truncated = False
    while stack:
        node, parent = stack.pop()
        if len(visited) >= MAX_AST_NODES:
            truncated = True
            break
        visited.append(node)
        if parent is not None:
            parents[id(node)] = parent
        children = list(ast.iter_child_nodes(node))
        for child in reversed(children):
            stack.append((child, node))

    top_level = []
    for node in tree.body:
        location = source_range(node, offsets, len(source))
        if location is None:
            truncated = True
            continue
        kind = type(node).__name__
        node_id = stable_id(path, kind, kind, location["startByte"], location["endByte"])
        top_level.append({"nodeId": node_id, "kind": kind, **location})
        if len(top_level) >= MAX_AST_NODES:
            truncated = True
            break

    scope_nodes = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    scope_ids = {}
    symbols = []

    def enclosing_scope(node):
        parent = parents.get(id(node))
        while parent is not None:
            found = scope_ids.get(id(parent))
            if found is not None:
                return found
            parent = parents.get(id(parent))
        return None

    for node in visited:
        if not isinstance(node, scope_nodes):
            continue
        location = source_range(node, offsets, len(source))
        if location is None:
            truncated = True
            continue
        kind = "class" if isinstance(node, ast.ClassDef) else "function"
        symbol_id = stable_id(path, kind, node.name, location["startByte"], location["endByte"])
        scope_ids[id(node)] = symbol_id
        scope_id = enclosing_scope(node)
        symbols.append({
            "symbolId": symbol_id, "name": node.name, "kind": kind,
            "path": path, "sourceSha256": source_sha, **location,
            "scopeId": scope_id,
            "exported": scope_id is None and not node.name.startswith("_"),
            "visibilityBasis": "PYTHON_PUBLIC_NAME_CONVENTION"
        })

    for node in visited:
        name = None
        kind = None
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            name, kind = node.id, "variable"
        elif isinstance(node, ast.arg):
            name, kind = node.arg, "parameter"
        if name is None:
            continue
        location = source_range(node, offsets, len(source))
        if location is None:
            truncated = True
            continue
        symbol_id = stable_id(path, kind, name, location["startByte"], location["endByte"])
        scope_id = enclosing_scope(node)
        symbols.append({
            "symbolId": symbol_id, "name": name, "kind": kind,
            "path": path, "sourceSha256": source_sha, **location,
            "scopeId": scope_id,
            "exported": scope_id is None and not name.startswith("_"),
            "visibilityBasis": "PYTHON_PUBLIC_NAME_CONVENTION"
        })
        if len(symbols) >= MAX_SYMBOLS:
            truncated = True
            break

    references = []
    dependencies = []
    for node in visited:
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            location = source_range(node, offsets, len(source))
            if location is None:
                truncated = True
                continue
            reference_id = stable_id(path, "NAME_READ", node.id, location["startByte"], location["endByte"])
            references.append({
                "referenceId": reference_id, "name": node.id, "kind": "NAME_READ",
                "path": path, "sourceSha256": source_sha, **location,
                "resolution": "UNRESOLVED", "targetSymbolIds": [],
                "unresolvedReason": "PYTHON_LEXICAL_AND_DYNAMIC_BINDING_ANALYSIS_NOT_QUALIFIED"
            })
            if len(references) >= MAX_REFERENCES:
                truncated = True
                break
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            location = source_range(node, offsets, len(source))
            if location is None:
                truncated = True
                continue
            modules = [alias.name for alias in node.names] if isinstance(node, ast.Import) else [
                ("." * node.level) + (node.module or "")
            ]
            for module in modules:
                dependency_id = stable_id(path, "PYTHON_IMPORT", module, location["startByte"], location["endByte"])
                dependencies.append({
                    "dependencyId": dependency_id, "fromPath": path, "toPath": None,
                    "kind": "PYTHON_IMPORT", "status": "UNRESOLVED",
                    "requested": module,
                    "unresolvedReason": "PROJECT_AND_ENVIRONMENT_MODULE_RESOLUTION_REQUIRED",
                    **location
                })
                if isinstance(node, ast.ImportFrom):
                    if len(node.names) > 4096:
                        truncated = True
                        break
                    dependencies[-1]["importedMembers"] = [
                        {"name": alias.name, "alias": alias.asname} for alias in node.names
                    ]
                if len(dependencies) >= MAX_IMPORTS:
                    truncated = True
                    break
        if len(dependencies) >= MAX_IMPORTS:
            break

    symbols.sort(key=lambda item: (item["startByte"], item["endByte"], item["symbolId"]))
    references.sort(key=lambda item: (item["startByte"], item["endByte"], item["referenceId"]))
    dependencies.sort(key=lambda item: (item["startByte"], item["endByte"], item["dependencyId"]))
    top_level.sort(key=lambda item: (item["startByte"], item["endByte"], item["nodeId"]))

    base["parseStatus"] = "PARTIAL" if truncated else "PARSED"
    base["status"] = base["parseStatus"]
    base["topLevelNodes"] = top_level
    base["symbols"] = symbols
    base["references"] = references
    base["dependencies"] = dependencies
    base["completedCapabilities"] = ["AST", "SYMBOLS", "REFERENCES", "IMPORTS"]
    base["diagnostics"] = ([{"code": "ANALYSIS_BUDGET_REACHED", "message": "One or more bounded AST output budgets were reached"}]
                           if truncated else [])
    base["coverage"] = {
        "astNodesVisited": len(visited), "topLevelNodes": len(top_level),
        "symbols": len(symbols), "references": len(references),
        "dependencies": len(dependencies), "truncated": truncated
    }
    return base


def emit(value, exit_code=0):
    encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_OUTPUT_BYTES:
        value = dict(value)
        value["status"] = "PARTIAL"
        value["parseStatus"] = "PARTIAL"
        value["topLevelNodes"] = []
        value["symbols"] = []
        value["references"] = []
        value["dependencies"] = []
        value["completedCapabilities"] = []
        value["diagnostics"] = [{"code": "OUTPUT_LIMIT", "message": "Parser output exceeded the byte budget"}]
        value["coverage"] = {"astNodesVisited": 0, "topLevelNodes": 0, "symbols": 0,
                             "references": 0, "dependencies": 0, "truncated": True}
        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    sys.stdout.buffer.write(encoded)
    sys.stdout.buffer.flush()
    return exit_code


def main():
    if sys.version_info[:3] != EXPECTED_VERSION:
        return emit({"schemaVersion": 1, "status": "BLOCKED", "reason": "PYTHON_TOOLCHAIN_VERSION_MISMATCH",
                     "expected": "3.12.8", "actual": platform.python_version()}, 2)
    if not GRAMMAR_PATH.is_file():
        return emit({"schemaVersion": 1, "status": "BLOCKED", "reason": "PINNED_GRAMMAR_SOURCE_MISSING"}, 2)
    request_bytes = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    if len(request_bytes) > MAX_REQUEST_BYTES:
        return emit({"schemaVersion": 1, "status": "BLOCKED", "reason": "REQUEST_BYTE_LIMIT"}, 2)
    try:
        request = json.loads(request_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return emit({"schemaVersion": 1, "status": "BLOCKED", "reason": "INVALID_REQUEST"}, 2)
    if (not isinstance(request, dict) or request.get("schemaVersion") != 1 or
            not valid_path(request.get("path")) or
            not valid_digest(request.get("revisionSha256")) or
            not valid_digest(request.get("sourceSha256")) or
            not isinstance(request.get("sourceBase64"), str)):
        return emit({"schemaVersion": 1, "status": "BLOCKED", "reason": "INVALID_SOURCE_SCOPE"}, 2)
    try:
        source = base64.b64decode(request["sourceBase64"], validate=True)
    except (ValueError, base64.binascii.Error):
        return emit({"schemaVersion": 1, "status": "BLOCKED", "reason": "INVALID_SOURCE_ENCODING"}, 2)
    if len(source) > MAX_SOURCE_BYTES or sha256(source) != request["sourceSha256"]:
        return emit({"schemaVersion": 1, "status": "BLOCKED", "reason": "SOURCE_DIGEST_OR_SIZE_MISMATCH"}, 2)
    try:
        runtime = runtime_manifest()
        analyzer_sha = file_sha256(Path(__file__).resolve())
        grammar_sha = file_sha256(GRAMMAR_PATH)
        result = parser_output(request, source, runtime, analyzer_sha, grammar_sha)
        result["revisionSha256"] = request["revisionSha256"]
        result["runtime"] = runtime
        return emit(result)
    except (OSError, ValueError, MemoryError) as error:
        return emit({"schemaVersion": 1, "status": "BLOCKED", "reason": type(error).__name__}, 2)


if __name__ == "__main__":
    raise SystemExit(main())
