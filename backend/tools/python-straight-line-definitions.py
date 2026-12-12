#!/usr/bin/env python3
"""Bounded straight-line local definition observations; submitted source is never executed."""
import ast
import base64
import binascii
import hashlib
import json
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


def digest(data):
    return hashlib.sha256(data).hexdigest()


def valid_path(path):
    return (isinstance(path, str) and 0 < len(path) <= 4096 and "\\" not in path
            and not any(ord(char) < 32 or ord(char) == 127 for char in path)
            and all(part not in ("", ".", "..") for part in path.split("/")))


def emit(payload):
    encoded = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(encoded) > MAX_OUTPUT:
        payload.update(status="TRUNCATED", reason="OUTPUT_BUDGET_EXCEEDED", reachingDefinitions="NOT_DECIDED", uses=[])
        encoded = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    sys.stdout.buffer.write(encoded + b"\n")


class UnmodeledScope(Exception):
    pass


def classify(text, path):
    tree = ast.parse(text, filename=path)
    # Compilation checks scope/syntax constraints; the code object is never executed.
    compile(tree, path, "exec")
    table = symtable.symtable(text, path, "exec")
    uses = []
    if not tree.body or len(tree.body) > 64:
        raise UnmodeledScope("function budget or empty module")
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef) or fn.decorator_list or fn.returns is not None or fn.type_params:
            raise UnmodeledScope("only undecorated synchronous functions")
        args = fn.args
        if args.defaults or args.kw_defaults or args.kwonlyargs or args.vararg or args.kwarg:
            raise UnmodeledScope("only simple positional parameters")
        params = (*args.posonlyargs, *args.args)
        if any(arg.annotation is not None for arg in params):
            raise UnmodeledScope("parameter annotations")
        children = [child for child in table.get_children()
                    if child.get_name() == fn.name and child.get_lineno() == fn.lineno
                    and child.get_type() == "function"]
        if len(children) != 1 or children[0].get_children():
            raise UnmodeledScope("ambiguous or nested scope")
        scope = children[0]
        definitions = {arg.arg: {"kind": "PARAMETER", "line": arg.lineno,
                                  "column": arg.col_offset} for arg in params}
        def read(expr):
            if isinstance(expr, ast.Constant):
                return
            if not isinstance(expr, ast.Name) or not isinstance(expr.ctx, ast.Load):
                raise UnmodeledScope("unsupported expression")
            if len(uses) >= MAX_USES:
                raise UnmodeledScope("load budget exceeded")
            symbol = scope.lookup(expr.id)
            local = symbol.is_local() and not symbol.is_global() and not symbol.is_nonlocal()
            definition = definitions.get(expr.id) if local else None
            uses.append({"name": expr.id, "line": expr.lineno, "column": expr.col_offset,
                         "scopeName": fn.name, "scopeLine": fn.lineno,
                         "classification": ("UNIQUE_REACHING_DEFINITION" if definition else
                                            "LOCAL_BEFORE_DEFINITION" if local else
                                            "OUTSIDE_SCOPE_UNRESOLVED"),
                         "definition": definition})
        terminated = False
        for statement in fn.body:
            if terminated:
                raise UnmodeledScope("statements after return")
            if isinstance(statement, ast.Assign) and len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name):
                read(statement.value)
                target = statement.targets[0]
                definitions[target.id] = {"kind": "ASSIGNMENT", "line": target.lineno,
                                          "column": target.col_offset}
            elif isinstance(statement, ast.Return):
                if statement.value is not None:
                    read(statement.value)
                terminated = True
            elif isinstance(statement, ast.Pass):
                continue
            else:
                raise UnmodeledScope("unsupported statement")
    return uses


def main():
    result = {
        "schemaVersion": 1, "scope": "STRAIGHT_LINE_LOCAL_DEFINITIONS", "executed": False,
        "reachingDefinitions": "NOT_DECIDED", "implementationLinked": False, "proof": "NOT_A_PROOF", "semanticAnalysis": "NOT_IMPLEMENTED", "uses": [],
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
    })
    try:
        uses = classify(text, path)
    except UnmodeledScope as error:
        emit(dict(result, status="UNMODELED_SCOPE", reason="OUTSIDE_STRAIGHT_LINE_SUBSET", detail=str(error)[:300]))
        return
    except SyntaxError:
        emit(dict(result, status="FAILED", reason="INVALID_PYTHON_SCOPE_OR_SYNTAX"))
        return
    except (RecursionError, MemoryError, ValueError):
        emit(dict(result, status="FAILED", reason="COMPILER_LIMIT_OR_ERROR"))
        return
    result.update(status="CLASSIFIED", reachingDefinitions="BOUNDED_STRAIGHT_LINE_ONLY", uses=uses)
    emit(result)


if __name__ == "__main__":
    main()
