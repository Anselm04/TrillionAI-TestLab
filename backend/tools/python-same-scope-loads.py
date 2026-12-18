#!/usr/bin/env python3
"""Classify Name loads against one CPython 3.12.8 symbol table.

A parameter that is not assigned in the function is bound to that function.
Any local assignment leaves the reaching definition NOT_DECIDED. Free, global
and nonlocal names stay unresolved. Lambdas and comprehensions are refused.
Source is not executed. This is not semantic analysis.
"""
import ast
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
MAX_USES = 1024
SHA256 = re.compile(r"[a-f0-9]{64}")
ALLOWED = {"schemaVersion", "path", "sourceBase64", "sourceSha256", "revisionSha256"}


class UnmodeledScope(Exception):
    pass


def digest(data):
    return hashlib.sha256(data).hexdigest()


def valid_path(path):
    return (isinstance(path, str) and 0 < len(path) <= 4096 and "\\" not in path
            and not any(ord(char) < 32 or ord(char) == 127 for char in path)
            and all(part not in ("", ".", "..") for part in path.split("/")))


def emit(payload):
    encoded = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(encoded) > MAX_OUTPUT:
        payload.update(status="TRUNCATED", reason="OUTPUT_BUDGET_EXCEEDED", uses=[])
        encoded = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    sys.stdout.buffer.write(encoded + b"\n")


def scope_key(scope):
    return (scope.get_lineno(), scope.get_name(), scope.get_type())


def child_scope(scope, name, lineno, entered):
    matches = [child for child in scope.get_children()
               if child.get_name() == name and child.get_lineno() == lineno and child.get_type() in ("function", "class")]
    if len(matches) != 1:
        seen = [scope_key(child) for child in scope.get_children()]
        raise UnmodeledScope(f"missing {name}@{lineno} among {seen}")
    entered.add(scope_key(matches[0]))
    return matches[0]


def account_for_children(scope, entered):
    for child in scope.get_children():
        key = scope_key(child)
        if key not in entered:
            raise UnmodeledScope(f"unentered {key}")
        account_for_children(child, entered)


def classify_symbol(symbol):
    if symbol is None or symbol.is_free() or symbol.is_global() or symbol.is_nonlocal() or symbol.is_declared_global():
        return "OUTSIDE_SCOPE_UNRESOLVED"
    if symbol.is_assigned():
        return "REACHING_DEFINITION_NOT_DECIDED"
    if symbol.is_parameter():
        return "BOUND_TO_PARAMETER"
    return "OUTSIDE_SCOPE_UNRESOLVED"


def record(node, scope, uses):
    if len(uses) >= MAX_USES:
        raise UnmodeledScope()
    try:
        symbol = scope.lookup(node.id)
    except KeyError:
        symbol = None
    uses.append({
        "name": node.id,
        "line": node.lineno,
        "scopeName": scope.get_name(),
        "scopeLine": scope.get_lineno(),
        "classification": classify_symbol(symbol),
    })


def walk(node, scope, uses, entered):
    if isinstance(node, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
        raise UnmodeledScope()
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        for decorator in node.decorator_list:
            walk(decorator, scope, uses, entered)
        arguments = node.args
        for default in (*arguments.defaults, *arguments.kw_defaults):
            if default is not None:
                walk(default, scope, uses, entered)
        for arg in (*arguments.posonlyargs, *arguments.args, arguments.vararg, *arguments.kwonlyargs, arguments.kwarg):
            if arg is not None and arg.annotation is not None:
                walk(arg.annotation, scope, uses, entered)
        if node.returns is not None:
            walk(node.returns, scope, uses, entered)
        child = child_scope(scope, node.name, node.lineno, entered)
        for statement in node.body:
            walk(statement, child, uses, entered)
        return
    if isinstance(node, ast.ClassDef):
        for decorator in node.decorator_list:
            walk(decorator, scope, uses, entered)
        for base in (*node.bases, *node.keywords):
            walk(base, scope, uses, entered)
        child = child_scope(scope, node.name, node.lineno, entered)
        for statement in node.body:
            walk(statement, child, uses, entered)
        return
    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
        record(node, scope, uses)
        return
    for child in ast.iter_child_nodes(node):
        walk(child, scope, uses, entered)


def classify(text, path):
    tree = ast.parse(text, filename=path)
    table = symtable.symtable(text, path, "exec")
    uses = []
    entered = set()
    walk(tree, table, uses, entered)
    account_for_children(table, entered)
    return uses


def main():
    result = {
        "schemaVersion": 1, "scope": "SAME_SCOPE_NAME_LOADS", "executed": False,
        "reachingDefinitions": "NOT_DECIDED", "semanticAnalysis": "NOT_IMPLEMENTED", "uses": [],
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
        if not isinstance(request, dict) or set(request) != ALLOWED or request.get("schemaVersion") != 1:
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
        uses = classify(text, path)
    except UnmodeledScope as error:
        emit(dict(result, status="UNMODELED_SCOPE", reason="LAMBDA_COMPREHENSION_OR_SCOPE_MISMATCH", detail=str(error)[:300]))
        return
    except SyntaxError:
        emit(dict(result, status="FAILED", reason="INVALID_PYTHON_SCOPE_OR_SYNTAX"))
        return
    except (RecursionError, MemoryError, ValueError):
        emit(dict(result, status="FAILED", reason="COMPILER_LIMIT_OR_ERROR"))
        return
    result.update(status="CLASSIFIED", uses=uses)
    emit(result)


if __name__ == "__main__":
    main()
