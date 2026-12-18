#!/usr/bin/env python3
"""Bounded local definition observations; submitted source is never executed."""
import ast
import base64
import binascii
from collections import deque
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


def digest(data):
    return hashlib.sha256(data).hexdigest()


def valid_path(path):
    return (isinstance(path, str) and 0 < len(path) <= 4096 and "\\" not in path
            and not any(ord(char) < 32 or ord(char) == 127 for char in path)
            and all(part not in ("", ".", "..") for part in path.split("/")))


def emit(payload):
    encoder = json.JSONEncoder(ensure_ascii=True, separators=(",", ":"))
    encoded = bytearray()
    for part in encoder.iterencode(payload):
        encoded.extend(part.encode("ascii"))
        if len(encoded) > MAX_OUTPUT:
            payload.update(status="TRUNCATED", reason="OUTPUT_BUDGET_EXCEEDED",
                           reachingDefinitions="NOT_DECIDED", uses=[])
            encoded = encoder.encode(payload).encode("ascii")
            break
    sys.stdout.buffer.write(encoded + b"\n")


class UnmodeledScope(Exception):
    pass


def structured_uses(fn, scope, params):
    """Solve may-reaching definitions over syntactic, normal-control edges."""
    nodes = []
    origins = []
    masks = {}
    initial = 0

    def origin(target, kind):
        name = target.arg if isinstance(target, ast.arg) else target.id
        bit = 1 << len(origins)
        origins.append((bit, {"kind": kind, "line": target.lineno, "column": target.col_offset}))
        masks[name] = masks.get(name, 0) | bit
        return bit

    if len(params) > MAX_USES:
        raise UnmodeledScope("parameter budget exceeded")
    for param in params:
        initial |= origin(param, "PARAMETER")

    def reserve_node():
        if len(nodes) >= MAX_USES:
            raise UnmodeledScope("control flow node budget exceeded")
        index = len(nodes)
        nodes.append(None)
        return index

    def block(statements, successor, loop=None, depth=0):
        if depth > 64:
            raise UnmodeledScope("control nesting budget exceeded")
        for statement in reversed(statements):
            index = reserve_node()
            expression = target = None
            edges = (successor,)
            if isinstance(statement, ast.Assign) and len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name):
                expression = statement.value
                name = statement.targets[0].id
                target = (name, origin(statement.targets[0], "ASSIGNMENT"))
            elif isinstance(statement, ast.If):
                expression = statement.test
                edges = (block(statement.body, successor, loop, depth + 1),
                         block(statement.orelse, successor, loop, depth + 1))
            elif isinstance(statement, ast.While):
                expression = statement.test
                edges = (block(statement.body, index, (successor, index), depth + 1),
                         block(statement.orelse, successor, loop, depth + 1))
            elif isinstance(statement, ast.For) and isinstance(statement.target, ast.Name):
                expression = statement.iter
                # Evaluate the iterable once. On each step, bind the target only
                # along the path that obtained an item. Continue reuses the iterator.
                advance = reserve_node()
                bind = reserve_node()
                edges = (advance,)
                body = block(statement.body, advance, (successor, advance), depth + 1)
                exhausted = block(statement.orelse, successor, loop, depth + 1)
                nodes[advance] = (None, None, (bind, exhausted))
                nodes[bind] = (None, (statement.target.id, origin(statement.target, "LOOP_TARGET")), (body,))
            elif isinstance(statement, ast.Return):
                expression = statement.value
                edges = ()
            elif isinstance(statement, ast.Break) and loop is not None:
                edges = (loop[0],)
            elif isinstance(statement, ast.Continue) and loop is not None:
                edges = (loop[1],)
            elif not isinstance(statement, ast.Pass):
                raise UnmodeledScope("unsupported statement")

            if isinstance(expression, ast.Constant):
                expression = None
            if expression is not None and not isinstance(expression, ast.Name):
                raise UnmodeledScope("unsupported expression")
            nodes[index] = (expression, target, edges)
            successor = index
        return successor

    entry = block(fn.body, None)
    unbound = {
        name: 1 << (len(origins) + index)
        for index, (name, mask) in enumerate(masks.items()) if not (initial & mask)
    }
    for bit in unbound.values():
        initial |= bit

    states = {entry: initial}
    pending = deque([entry])
    queued = {entry}
    transfers = 0
    while pending:
        index = pending.popleft()
        queued.remove(index)
        transfers += 1
        if transfers > 16 * MAX_USES:
            raise UnmodeledScope("control flow transfer budget exceeded")
        _, target, edges = nodes[index]
        state = states[index]
        if target is not None:
            name, bit = target
            state = (state & ~(masks[name] | unbound.get(name, 0))) | bit
        for edge in edges:
            if edge is None:
                continue
            previous = states.get(edge)
            if previous is None or (previous | state) != previous:
                states[edge] = (previous or 0) | state
                if edge not in queued:
                    pending.append(edge)
                    queued.add(edge)

    uses = []
    for index, state in states.items():
        expression, _, _ = nodes[index]
        if expression is None:
            continue
        name = expression.id
        symbol = scope.lookup(name)
        local = symbol.is_local() and not symbol.is_global() and not symbol.is_nonlocal()
        candidates = state & masks.get(name, 0) if local else 0
        definitions = [definition for bit, definition in origins if candidates & bit]
        definitions.sort(key=lambda item: (item["line"], item["column"]))
        may_be_unbound = bool(state & unbound.get(name, 0)) if local else None
        if not local:
            classification = "OUTSIDE_SCOPE_UNRESOLVED"
        elif not definitions:
            classification = "LOCAL_BEFORE_DEFINITION"
        elif may_be_unbound:
            classification = "POSSIBLY_UNBOUND_LOCAL"
        elif len(definitions) == 1:
            classification = "UNIQUE_REACHING_DEFINITION"
        else:
            classification = "MULTIPLE_REACHING_DEFINITIONS"
        uses.append({"name": name, "line": expression.lineno, "column": expression.col_offset,
                     "scopeName": fn.name, "scopeLine": fn.lineno, "classification": classification,
                     "definitions": definitions, "mayBeUnbound": may_be_unbound})
    return sorted(uses, key=lambda use: (use["line"], use["column"]))


def classify(text, path, structured=False):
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
        if structured:
            uses.extend(structured_uses(fn, scope, params))
            if len(uses) > MAX_USES:
                raise UnmodeledScope("load budget exceeded")
            continue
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
        if not isinstance(request, dict) or set(request) != ALLOWED or request.get("schemaVersion") not in (1, 2):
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
    structured = request["schemaVersion"] == 2
    if structured:
        result.update(schemaVersion=2, scope="STRUCTURED_LOCAL_DEFINITIONS")
    result.update({
        "sourcePath": path, "sourceSha256": source_sha, "revisionSha256": revision,
        "sourceBytes": len(source), "languageVersion": ".".join(map(str, VERSION)),
        "analyzerSha256": digest(Path(__file__).read_bytes()),
        "runtime": {"implementation": "CPython", "version": "3.12.8", "uid": os.getuid(), "gid": os.getgid()},
    })
    try:
        uses = classify(text, path, structured)
    except UnmodeledScope as error:
        emit(dict(result, status="UNMODELED_SCOPE", reason=("OUTSIDE_STRUCTURED_SUBSET" if structured else
                          "OUTSIDE_STRAIGHT_LINE_SUBSET"), detail=str(error)[:300]))
        return
    except SyntaxError:
        emit(dict(result, status="FAILED", reason="INVALID_PYTHON_SCOPE_OR_SYNTAX"))
        return
    except (RecursionError, MemoryError, ValueError):
        emit(dict(result, status="FAILED", reason="COMPILER_LIMIT_OR_ERROR"))
        return
    result.update(status="CLASSIFIED", uses=uses, reachingDefinitions=(
        "BOUNDED_SYNTACTIC_CONTROL_FLOW" if structured else "BOUNDED_STRAIGHT_LINE_ONLY"
    ))
    emit(result)


if __name__ == "__main__":
    main()
