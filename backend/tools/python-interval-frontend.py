"""Pinned CPython AST normalization for closed integer interval analysis.
Never imports, compiles to executable bytecode, or evaluates submitted source.
"""
import ast
import hashlib
import json
import re
import sys
from pathlib import Path

SAFE = 9007199254740991
ID = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
SHA = re.compile(r"^[a-f0-9]{64}$")

def normalize(request):
    if not isinstance(request, dict) or set(request) != {"path", "source", "sourceSha256", "revisionSha256"}:
        raise ValueError("INVALID_SOURCE_REQUEST")
    path, source = request["path"], request["source"]
    if not isinstance(path, str) or not re.fullmatch(r"(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\.py", path) or not isinstance(source, str) or any(not isinstance(request[k], str) or not SHA.fullmatch(request[k]) for k in ("sourceSha256", "revisionSha256")):
        raise ValueError("INVALID_SOURCE_REQUEST")
    raw = source.encode("utf-8")
    if len(raw) > 32768 or not raw or b"\r" in raw or hashlib.sha256(raw).hexdigest() != request["sourceSha256"]:
        raise ValueError("SOURCE_IDENTITY_MISMATCH")
    try:
        tree = ast.parse(source, filename=path)
    except (SyntaxError, ValueError):
        raise ValueError("PARSER_REJECTED")
    if sum(1 for _ in ast.walk(tree)) > 2048 or len(tree.body) != 1 or not isinstance(tree.body[0], ast.FunctionDef):
        raise ValueError("OUTSIDE_CLOSED_SOURCE")
    fn = tree.body[0]
    args = fn.args
    if fn.decorator_list or fn.type_comment or args.posonlyargs or args.vararg or args.kwonlyargs or args.kwarg or args.defaults or not 1 <= len(args.args) <= 16 or any(a.annotation is not None and not (isinstance(a.annotation, ast.Name) and a.annotation.id == "int") for a in args.args) or fn.returns is not None and not (isinstance(fn.returns, ast.Name) and fn.returns.id == "int"):
        raise ValueError("UNSUPPORTED_ENTRY_PROFILE")
    names = [a.arg for a in args.args]
    if not ID.fullmatch(fn.name) or len(set(names)) != len(names) or any(not ID.fullmatch(n) for n in names):
        raise ValueError("INVALID_ENTRY_SYMBOL")
    # JavaScript reserved words would be rejected by the internal parser.
    # Use canonical generated identifiers to avoid cross-language clashes.
    mapping = {n: f"v{i}" for i, n in enumerate(names)}
    lines = raw.splitlines(keepends=True)
    offsets = [0]
    for row in lines:
        offsets.append(offsets[-1] + len(row))
    output, ranges = [], []
    def span(node):
        a = offsets[node.lineno-1] + node.col_offset
        b = offsets[node.end_lineno-1] + node.end_col_offset
        if not 0 <= a < b <= len(raw):
            raise ValueError("SOURCE_RANGE_UNCONFIRMED")
        return {"path": path, "startByte": a, "endByte": b}
    def emit(text, node=None):
        if len(output) >= 512:
            raise ValueError("NORMALIZATION_BUDGET")
        output.append(text)
        if node is not None:
            ranges.append({"generatedLine": len(output)-1, "sourceStatementRange": span(node)})
    def integer(node):
        if isinstance(node, ast.Constant) and type(node.value) is int and -SAFE <= node.value <= SAFE:
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            value = integer(node.operand)
            if value is not None:
                return -value
        return None
    def expr(node, depth=0):
        if depth > 64:
            raise ValueError("EXPRESSION_BUDGET")
        value = integer(node)
        if value is not None:
            return str(value)
        if isinstance(node, ast.Name) and node.id in mapping:
            return mapping[node.id]
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return "(-" + expr(node.operand, depth+1) + ")"
        if isinstance(node, ast.BinOp):
            op = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*"}.get(type(node.op))
            if op:
                return "(" + expr(node.left, depth+1) + op + expr(node.right, depth+1) + ")"
        raise ValueError("UNSUPPORTED_INTERVAL_EXPRESSION")
    def condition(node):
        if not isinstance(node, ast.Compare) or len(node.ops) != 1 or len(node.comparators) != 1 or not isinstance(node.left, ast.Name) or node.left.id not in mapping:
            raise ValueError("UNSUPPORTED_INTERVAL_CONDITION")
        op = {ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=", ast.Eq: "===", ast.NotEq: "!=="}.get(type(node.ops[0]))
        value = integer(node.comparators[0])
        if op is None or value is None:
            raise ValueError("UNSUPPORTED_INTERVAL_CONDITION")
        return mapping[node.left.id] + op + str(value)
    def statement(node, depth=0):
        if depth > 8:
            raise ValueError("INTERVAL_NESTING_BUDGET")
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            if isinstance(node, ast.Assign):
                if len(node.targets) != 1 or node.type_comment:
                    raise ValueError("UNSUPPORTED_ASSIGNMENT")
                name = node.targets[0]
            else:
                name = node.target
                if not isinstance(node.annotation, ast.Name) or node.annotation.id != "int":
                    raise ValueError("UNSUPPORTED_ANNOTATION")
            if not isinstance(name, ast.Name) or not ID.fullmatch(name.id) or node.value is None:
                raise ValueError("UNSUPPORTED_ASSIGNMENT")
            value = expr(node.value)
            if name.id not in mapping:
                if depth != 0:
                    raise ValueError("SCOPE_DECLARATION_UNSUPPORTED")
                mapping[name.id] = f"v{len(mapping)}"
                emit("let " + mapping[name.id] + "=" + value + ";", node)
            else:
                emit(mapping[name.id] + "=" + value + ";", node)
            return
        if isinstance(node, ast.If):
            emit("if(" + condition(node.test) + "){", node)
            for n in node.body:
                statement(n, depth+1)
            emit("}")
            if node.orelse:
                emit("else{")
                for n in node.orelse:
                    statement(n, depth+1)
                emit("}")
            return
        if isinstance(node, ast.While) and not node.orelse:
            emit("while(" + condition(node.test) + "){", node)
            for n in node.body:
                statement(n, depth+1)
            emit("}")
            return
        raise ValueError("UNSUPPORTED_INTERVAL_STATEMENT")
    if not fn.body or not isinstance(fn.body[-1], ast.Return) or fn.body[-1].value is None:
        raise ValueError("FINAL_RETURN_REQUIRED")
    emit("function probe(" + ",".join(mapping[n] for n in names) + "){", fn)
    for n in fn.body[:-1]:
        statement(n)
    emit("return " + expr(fn.body[-1].value) + ";", fn.body[-1])
    emit("}")
    normalized = "\n".join(output)
    if len(normalized.encode("utf-8")) > 32768:
        raise ValueError("NORMALIZATION_BUDGET")
    return {"status":"NORMALIZED","sourceSha256":request["sourceSha256"],"revisionSha256":request["revisionSha256"],"normalized":normalized,"parameterMap":{n:mapping[n] for n in names},"symbolMap":mapping,"ranges":ranges}

if __name__ == "__main__":
    try:
        if sys.version_info[:3] != (3, 12, 8) or len(sys.argv) != 2:
            raise ValueError("PINNED_PYTHON_REQUIRED")
        with open(sys.argv[1], "rb") as f:
            data=f.read(131073)
        if len(data)>131072:
            raise ValueError("SOURCE_BUDGET")
        print(json.dumps(normalize(json.loads(data)), separators=(",", ":")))
    except (ValueError, KeyError, TypeError, UnicodeError, OverflowError, RecursionError) as e:
        print(json.dumps({"status":"BLOCKED","reason":str(e)[:80]}, separators=(",", ":")))
