#!/usr/bin/env python3
"""Static lexical scope classification for a bounded CPython source file."""
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import symtable
import sys

VERSION = (3, 12, 8)
MAX_SOURCE = 1024 * 1024
MAX_REQUEST = 2 * MAX_SOURCE
MAX_OUTPUT = 384 * 1024
MAX_SCOPES = 2048
MAX_SYMBOLS = 16384
SHA256 = re.compile(r"[a-f0-9]{64}")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def valid_path(path):
    return (isinstance(path, str) and 0 < len(path) <= 4096 and "\\" not in path
            and not any(ord(char) < 32 or ord(char) == 127 for char in path)
            and all(part not in ("", ".", "..") for part in path.split("/")))


def scan(tree):
    pending = [(tree, None)]
    rows = []
    remaining = MAX_SYMBOLS
    while pending:
        if len(rows) >= MAX_SCOPES:
            return None
        scope, parent = pending.pop()
        symbols = scope.get_symbols()
        remaining -= len(symbols)
        if remaining < 0:
            return None
        scope_id = len(rows)
        children = scope.get_children()
        if scope_id + 1 + len(pending) + len(children) > MAX_SCOPES:
            return None
        rows.append({
            "id": scope_id, "parentId": parent, "name": scope.get_name(),
            "kind": scope.get_type(), "line": scope.get_lineno(),
            "symbols": [{
                "name": symbol.get_name(),
                "local": symbol.is_local(), "global": symbol.is_global(),
                "declaredGlobal": symbol.is_declared_global(), "nonlocal": symbol.is_nonlocal(),
                "free": symbol.is_free(), "parameter": symbol.is_parameter(),
                "imported": symbol.is_imported(), "assigned": symbol.is_assigned(),
                "referenced": symbol.is_referenced(), "namespace": symbol.is_namespace()
            } for symbol in sorted(symbols, key=lambda entry: entry.get_name())],
        })
        pending.extend((child, scope_id) for child in reversed(children))
    return rows


def emit(payload):
    encoded = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(encoded) > MAX_OUTPUT:
        payload.update(status="TRUNCATED", reason="OUTPUT_BUDGET_EXCEEDED", scopes=[])
        encoded = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    sys.stdout.buffer.write(encoded + b"\n")


def main():
    result = {
        "schemaVersion": 1, "scope": "SINGLE_FILE_LEXICAL_SYMBOLS",
        "executed": False, "runtimeDispatch": "NOT_EVALUATED", "scopes": [],
    }
    if sys.implementation.name != "cpython" or sys.version_info[:3] != VERSION:
        emit(dict(result, status="BLOCKED", reason="TOOLCHAIN_VERSION_MISMATCH"))
        return
    content = sys.stdin.buffer.read(MAX_REQUEST + 1)
    if len(content) > MAX_REQUEST:
        emit(dict(result, status="BLOCKED", reason="REQUEST_BUDGET_EXCEEDED"))
        return
    try:
        request = json.loads(content.decode("utf-8"))
        if not isinstance(request, dict) or request.get("schemaVersion") != 1:
            raise ValueError("invalid request schema")
        path = request.get("path")
        revision = request.get("revisionSha256")
        source_sha = request.get("sourceSha256")
        if not valid_path(path) or not all(isinstance(value, str) and SHA256.fullmatch(value)
                                          for value in (revision, source_sha)):
            raise ValueError("invalid source identity")
        source = base64.b64decode(request.get("sourceBase64"), validate=True)
        if len(source) > MAX_SOURCE or digest(source) != source_sha:
            raise ValueError("invalid source bytes")
        text = source.decode("utf-8")
    except (ValueError, TypeError, binascii.Error, RecursionError):
        emit(dict(result, status="BLOCKED", reason="INVALID_SOURCE_REQUEST"))
        return
    result.update({
        "sourcePath": path, "sourceSha256": source_sha, "revisionSha256": revision,
        "sourceBytes": len(source), "languageVersion": ".".join(map(str, VERSION)),
        "analyzerSha256": digest(Path(__file__).read_bytes()),
        "runtime": {"implementation": "CPython", "version": "3.12.8", "uid": os.getuid(), "gid": os.getgid()},
    })
    try:
        scopes = scan(symtable.symtable(text, path, "exec"))
    except SyntaxError as error:
        emit(dict(result, status="FAILED", reason="INVALID_PYTHON_SCOPE_OR_SYNTAX", line=error.lineno))
        return
    except (RecursionError, MemoryError, ValueError):
        emit(dict(result, status="FAILED", reason="COMPILER_LIMIT_OR_ERROR"))
        return
    if scopes is None:
        result.update(status="TRUNCATED", reason="SCOPE_OR_SYMBOL_BUDGET_EXCEEDED")
    else:
        result.update(status="CLASSIFIED", scopes=scopes)
    emit(result)


if __name__ == "__main__":
    main()
