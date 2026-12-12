#!/usr/bin/env python3
"""Bounded single-file CPython 3.12.8 flow observations.

Source is parsed with ast.parse and is never executed. Names are followed only
when a single unconditional binding syntactically precedes the use. Recursion
is detected and is not unfolded. This is not semantic analysis, not a proof,
and not whole-system assurance.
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
MAX_FUNCTIONS = 2_000
MAX_CALLS = 8_000
MAX_PROPERTIES = 8_000
MAX_OUTPUT_BYTES = 384 * 1024
MAX_FLOW_DEPTH = 4
MAX_LITERAL_CHARS = 200
ANALYZER_ID = "testlab-python-bounded-flow"
ANALYZER_VERSION = "0.1.0"
GRAMMAR_ID = "cpython-ast"
GRAMMAR_VERSION = "3.12.8"
METHOD_RESOLUTIONS = {"BOUNDED_CLASS_METHOD", "BOUNDED_SIBLING_METHOD", "METHOD_SELF"}
SETTLED_CALLS = {"DIRECT", "INDIRECT_STABLE_FUNCTION", *METHOD_RESOLUTIONS}
SETTLED_FLOWS = {"LITERAL", "PARAMETER", "IMPLICIT_NONE"}
SETTLED_RETURNS = {"LITERAL", "PARAMETER", "IMPLICIT_NONE"}
PROPERTY_BUILTINS = {"getattr", "setattr", "delattr", "hasattr"}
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


def literal_of(value):
    if isinstance(value, bool):
        return {"type": "bool", "value": "true" if value else "false"}
    if isinstance(value, int):
        if value.bit_length() > 4 * MAX_LITERAL_CHARS:
            return None
        text = str(value)
        if len(text) > MAX_LITERAL_CHARS:
            return None
        return {"type": "int", "value": text}
    if value is None:
        return {"type": "none", "value": "None"}
    if isinstance(value, str):
        if len(value) > MAX_LITERAL_CHARS or any(0xD800 <= ord(char) <= 0xDFFF for char in value):
            return None
        return {"type": "str", "value": value}
    if isinstance(value, bytes):
        if len(value) > MAX_LITERAL_CHARS:
            return None
        return {"type": "bytes", "value": value.hex()}
    return None


def classify_assigned_value(node):
    if isinstance(node, ast.Constant):
        literal = literal_of(node.value)
        if literal is not None:
            return ("const", literal)
    if isinstance(node, ast.Name):
        return ("name", node.id)
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and
            not node.args and not node.keywords):
        return ("call", node.func.id)
    return ("other",)


def assurance_block():
    return {
        "wholeSystem": "NOT_ASSURED",
        "proof": "NOT_A_PROOF",
        "semanticAnalysis": "NOT_IMPLEMENTED",
        "scope": "SINGLE_FILE",
        "imports": "NOT_FOLLOWED",
        "exceptions": "NOT_MODELED",
        "concurrency": "NOT_MODELED",
        "reachability": "NOT_DECIDED",
        "order": "SYNTACTIC_LINE_ORDER_NOT_PATH_SENSITIVE",
        "executed": False,
        "customerRunStatus": "NOT_EXECUTED",
    }


def coverage_block(visited, truncated):
    return {
        "astNodesVisited": visited,
        "truncated": truncated,
        "dynamicProperties": "SYNTACTIC_NAME_OR_UNRESOLVED",
        "indirectCalls": "SINGLE_UNCONDITIONAL_ALIAS_OR_UNRESOLVED",
        "mutableVariables": "SYNTACTIC_STORES",
        "recursion": "DETECTED_NOT_UNFOLDED",
        "interprocedural": "BOUNDED_DIRECT_FLOW",
        "flowDepth": MAX_FLOW_DEPTH,
        "order": "SYNTACTIC_LINE_ORDER_NOT_PATH_SENSITIVE",
        "reachability": "NOT_DECIDED",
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


def new_scope(parent, kind, qname):
    return {
        "parent": parent,
        "kind": kind,
        "qname": qname,
        "parameters": [],
        "stores": {},
        "functions": {},
        "classes": {},
        "escapes": set(),
        "unmodeled": False,
        "conditional": False,
    }


def new_function(parent, qname, node, class_qname=None):
    scope = new_scope(parent, "function", qname)
    args = node.args
    positional = [item.arg for item in [*args.posonlyargs, *args.args]]
    keyword_only = [item.arg for item in args.kwonlyargs]
    parameters = positional + keyword_only
    defaults = dict(zip(positional[len(positional) - len(args.defaults):], args.defaults))
    defaults.update({name: value for name, value in zip(keyword_only, args.kw_defaults) if value is not None})
    scope["parameters"] = parameters
    scope["positional_count"] = len(positional)
    scope["defaults"] = defaults
    scope["opaque"] = bool(
        args.vararg or args.kwarg or len(set(parameters)) != len(parameters) or
        any(not isinstance(value, ast.Constant) or literal_of(value.value) is None for value in defaults.values())
    )
    scope["async"] = isinstance(node, ast.AsyncFunctionDef)
    scope["has_yield"] = False
    scope["has_await"] = False
    scope["returns"] = []
    scope["body"] = node.body
    scope["posonly_count"] = len(args.posonlyargs)
    scope["calls"] = []
    scope["class_qname"] = class_qname
    scope["method_name"] = node.name if class_qname else None
    scope["lineno"] = node.lineno
    scope["conditional_def"] = False
    return scope


def record_store(scope, name, kind, lineno, conditional, value=("other",)):
    scope["stores"].setdefault(name, []).append({
        "kind": kind,
        "lineno": lineno,
        "conditional": conditional,
        "value": value,
    })


def walk_target(target, scope, kind, lineno, conditional, value, budget, properties):
    if budget.truncated or not isinstance(target, ast.AST):
        return
    if isinstance(target, ast.Name):
        record_store(scope, target.id, kind, lineno, conditional, value)
        return
    if isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            walk_target(elt, scope, "UNPACK", lineno, conditional, ("other",), budget, properties)
        return
    if isinstance(target, ast.Starred):
        walk_target(target.value, scope, "UNPACK", lineno, conditional, ("other",), budget, properties)
        return
    if isinstance(target, ast.Attribute):
        remember_attribute(scope, target, "STORE", properties, budget)
        walk(target.value, scope, budget, properties, target, conditional)
        return
    if isinstance(target, ast.Subscript):
        remember_subscript(scope, target, "STORE", properties, budget)
        walk(target.value, scope, budget, properties, target, conditional)
        walk(target.slice, scope, budget, properties, target, conditional)
        return
    scope["unmodeled"] = True


def assignment_scope(scope):
    current = scope
    while current is not None and current["kind"] == "comprehension":
        current = current["parent"]
    return current or scope


def remember_attribute(scope, node, context, properties, budget):
    if len(properties) >= MAX_PROPERTIES:
        budget.truncated = True
        return
    properties.append({
        "kind": "attribute",
        "scope": scope,
        "node": node,
        "name": node.attr,
        "context": context,
        "lineno": getattr(node, "lineno", 0),
    })


def remember_subscript(scope, node, context, properties, budget):
    if len(properties) >= MAX_PROPERTIES:
        budget.truncated = True
        return
    properties.append({
        "kind": "subscript",
        "scope": scope,
        "node": node,
        "context": context,
        "lineno": getattr(node, "lineno", 0),
    })


def remember_call(scope, node, budget):
    owner = scope
    while owner is not None and owner["kind"] not in ("function", "module"):
        owner = owner["parent"]
    if owner is None:
        return
    if len(owner["calls"]) >= MAX_CALLS:
        budget.truncated = True
        return
    owner["calls"].append(node)


def walk(node, scope, budget, properties, parent=None, conditional=False):
    if budget.truncated or node is None or not isinstance(node, ast.AST):
        return
    if not budget.enter():
        return
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        define_function(node, scope, budget, properties, conditional)
        return
    if isinstance(node, ast.ClassDef):
        define_class(node, scope, budget, properties, conditional)
        return
    if isinstance(node, ast.Lambda):
        scope["unmodeled"] = True
        child = new_scope(scope, "lambda", scope["qname"])
        walk(node.body, child, budget, properties, node, True)
        return
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
        child = new_scope(scope, "comprehension", scope["qname"])
        for generator in node.generators:
            walk(generator, child, budget, properties, node, True)
        walk(node.elt, child, budget, properties, node, True)
        return
    if isinstance(node, ast.DictComp):
        child = new_scope(scope, "comprehension", scope["qname"])
        for generator in node.generators:
            walk(generator, child, budget, properties, node, True)
        walk(node.key, child, budget, properties, node, True)
        walk(node.value, child, budget, properties, node, True)
        return
    if isinstance(node, ast.Assign):
        target_scope = assignment_scope(scope)
        simple_name = len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
        value = classify_assigned_value(node.value) if simple_name else ("other",)
        for target in node.targets:
            walk_target(target, target_scope, "ASSIGN", node.lineno, conditional or not simple_name,
                        value, budget, properties)
        if not (simple_name and value[0] == "call"):
            walk(node.value, scope, budget, properties, node, conditional)
        return
    if isinstance(node, ast.AnnAssign):
        target_scope = assignment_scope(scope)
        value = classify_assigned_value(node.value) if isinstance(node.target, ast.Name) and node.value is not None else ("other",)
        walk_target(node.target, target_scope, "ANNASSIGN", node.lineno, conditional, value, budget, properties)
        walk(node.annotation, scope, budget, properties, node, conditional)
        walk(node.value, scope, budget, properties, node, conditional)
        return
    if isinstance(node, ast.AugAssign):
        walk_target(node.target, assignment_scope(scope), "AUGASSIGN", node.lineno, conditional,
                    ("other",), budget, properties)
        walk(node.value, scope, budget, properties, node, conditional)
        return
    if isinstance(node, ast.NamedExpr):
        value = classify_assigned_value(node.value)
        if isinstance(node.target, ast.Name):
            record_store(assignment_scope(scope), node.target.id, "NAMED_EXPR", node.lineno, True, value)
        else:
            scope["unmodeled"] = True
        walk(node.value, scope, budget, properties, node, conditional)
        return
    if isinstance(node, (ast.For, ast.AsyncFor)):
        if isinstance(node, ast.AsyncFor):
            scope["unmodeled"] = True
        walk_target(node.target, assignment_scope(scope), "FOR", node.lineno, True, ("other",), budget, properties)
        walk(node.iter, scope, budget, properties, node, conditional)
        for stmt in node.body:
            walk(stmt, scope, budget, properties, node, True)
        for stmt in node.orelse:
            walk(stmt, scope, budget, properties, node, True)
        return
    if isinstance(node, (ast.With, ast.AsyncWith)):
        scope["unmodeled"] = True
        for item in node.items:
            walk(item.context_expr, scope, budget, properties, node, conditional)
            if item.optional_vars is not None:
                walk_target(item.optional_vars, assignment_scope(scope), "WITH", node.lineno, True,
                            ("other",), budget, properties)
        for stmt in node.body:
            walk(stmt, scope, budget, properties, node, True)
        return
    if isinstance(node, ast.If):
        walk(node.test, scope, budget, properties, node, conditional)
        for stmt in node.body:
            walk(stmt, scope, budget, properties, node, True)
        for stmt in node.orelse:
            walk(stmt, scope, budget, properties, node, True)
        return
    if isinstance(node, (ast.While, ast.IfExp)):
        for child in ast.iter_child_nodes(node):
            walk(child, scope, budget, properties, node, True)
        return
    if isinstance(node, TRY_TYPES) or isinstance(node, (ast.Raise, ast.Match, ast.Assert)):
        scope["unmodeled"] = True
        for child in ast.iter_child_nodes(node):
            walk(child, scope, budget, properties, node, True)
        return
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        assignment_scope(scope)["escapes"].update(node.names)
        assignment_scope(scope)["unmodeled"] = True
        return
    if isinstance(node, ast.Import):
        bind_import(scope, node, conditional)
        return
    if isinstance(node, ast.ImportFrom):
        bind_import(scope, node, conditional)
        return
    if isinstance(node, ast.Return):
        if scope["kind"] == "function":
            scope["returns"].append(node)
        walk(node.value, scope, budget, properties, node, conditional)
        return
    if isinstance(node, (ast.Yield, ast.YieldFrom)):
        if scope["kind"] == "function":
            scope["has_yield"] = True
        else:
            scope["unmodeled"] = True
        walk(getattr(node, "value", None), scope, budget, properties, node, conditional)
        return
    if isinstance(node, ast.Await):
        if scope["kind"] == "function":
            scope["has_await"] = True
        scope["unmodeled"] = True
        walk(node.value, scope, budget, properties, node, conditional)
        return
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id in PROPERTY_BUILTINS:
            if len(properties) >= MAX_PROPERTIES:
                budget.truncated = True
            else:
                properties.append({
                    "kind": "builtin",
                    "scope": scope,
                    "node": node,
                    "op": node.func.id,
                    "lineno": node.lineno,
                })
        else:
            remember_call(scope, node, budget)
        walk(node.func, scope, budget, properties, node, conditional)
        for arg in node.args:
            walk(arg, scope, budget, properties, node, conditional)
        for keyword in node.keywords:
            walk(keyword.value, scope, budget, properties, node, conditional)
        return
    if isinstance(node, ast.Attribute):
        is_callee = isinstance(parent, ast.Call) and parent.func is node
        if not is_callee:
            context = "DEL" if isinstance(node.ctx, ast.Del) else "LOAD"
            remember_attribute(scope, node, context, properties, budget)
        walk(node.value, scope, budget, properties, node, conditional)
        return
    if isinstance(node, ast.Subscript):
        is_callee = isinstance(parent, ast.Call) and parent.func is node
        if not is_callee:
            context = "DEL" if isinstance(getattr(node, "ctx", None), ast.Del) else "LOAD"
            remember_subscript(scope, node, context, properties, budget)
        walk(node.value, scope, budget, properties, node, conditional)
        walk(node.slice, scope, budget, properties, node, conditional)
        return
    if isinstance(node, ast.Name) and isinstance(getattr(node, "ctx", None), (ast.Store, ast.Del)):
        record_store(assignment_scope(scope), node.id, "STORE", getattr(node, "lineno", 0), True, ("other",))
        return
    if isinstance(node, ast.Delete):
        for target in node.targets:
            walk_target(target, assignment_scope(scope), "DELETE", node.lineno, conditional, ("other",), budget, properties)
        return
    for child in ast.iter_child_nodes(node):
        walk(child, scope, budget, properties, node, conditional)


def bind_import(scope, node, conditional):
    target = assignment_scope(scope)
    names = node.names
    if any(alias.name == "*" for alias in names):
        target["unmodeled"] = True
        return
    module = getattr(node, "module", None)
    for alias in names:
        if isinstance(node, ast.Import):
            bound = alias.asname or alias.name.split(".", 1)[0]
            requested = alias.name
        else:
            bound = alias.asname or alias.name
            requested = f"{module}.{alias.name}" if module else alias.name
        record_store(target, bound, "IMPORT", node.lineno, conditional, ("import", requested))
        root = target
        while root["parent"] is not None:
            root = root["parent"]
        root.setdefault("dependencies", []).append(requested)


def define_function(node, scope, budget, properties, conditional, class_qname=None):
    if len(functions_of(scope)) >= MAX_FUNCTIONS:
        budget.truncated = True
        return
    lexical = scope["lexical"] if scope["kind"] == "class" else scope
    qname = node.name if lexical["kind"] == "module" and class_qname is None else (
        f"{class_qname}.{node.name}" if class_qname else f"{lexical['qname']}.{node.name}"
    )
    if class_qname is None and lexical["kind"] == "module":
        qname = node.name
    binding_scope = scope if scope["kind"] == "class" else lexical
    record_store(binding_scope, node.name, "DEF", node.lineno, conditional or bool(node.decorator_list), ("def", qname))
    if scope["kind"] != "class":
        lexical["functions"][node.name] = qname
    if node.decorator_list or getattr(node, "type_params", None):
        lexical["unmodeled"] = True
    for decorator in node.decorator_list:
        walk(decorator, lexical, budget, properties, node, conditional)
    function = new_function(lexical, qname, node, class_qname)
    function["conditional_def"] = conditional or bool(node.decorator_list)
    root = lexical
    while root["parent"] is not None:
        root = root["parent"]
    root.setdefault("function_objects", {})[qname] = function
    for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]:
        if arg.annotation is not None:
            walk(arg.annotation, lexical, budget, properties, node, conditional)
    if node.returns is not None:
        walk(node.returns, lexical, budget, properties, node, conditional)
    for stmt in node.body:
        walk(stmt, function, budget, properties, node, False)


def functions_of(scope):
    current = scope
    while current is not None and "function_objects" not in current and current["kind"] != "module":
        current = current["parent"]
    if current is None:
        return {}
    return current.get("function_objects", {})


def define_class(node, scope, budget, properties, conditional):
    lexical = scope["lexical"] if scope["kind"] == "class" else scope
    qname = node.name if lexical["kind"] == "module" else f"{lexical['qname']}.{node.name}"
    record_store(lexical, node.name, "CLASS", node.lineno, conditional or bool(node.decorator_list), ("class", qname))
    info = {
        "qname": qname,
        "methods": {},
        "simple": not node.bases and not node.keywords and not node.decorator_list and not getattr(node, "type_params", None),
        "constants": {},
        "lineno": node.lineno,
        "conditional": conditional or bool(node.decorator_list),
    }
    lexical.setdefault("class_objects", {})[qname] = info
    lexical.setdefault("classes_by_name", {}).setdefault(node.name, []).append(info)
    if node.decorator_list or getattr(node, "type_params", None) or node.bases or node.keywords:
        info["simple"] = False
        lexical["unmodeled"] = bool(node.decorator_list or getattr(node, "type_params", None)) or lexical["unmodeled"]
    for decorator in node.decorator_list:
        walk(decorator, lexical, budget, properties, node, conditional)
    for base in node.bases:
        walk(base, lexical, budget, properties, node, conditional)
    class_scope = new_scope(lexical, "class", qname)
    class_scope["lexical"] = lexical
    for stmt in node.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if stmt.decorator_list or isinstance(stmt, ast.AsyncFunctionDef) or getattr(stmt, "type_params", None):
                info["simple"] = False
            info["methods"][stmt.name] = f"{qname}.{stmt.name}"
            define_function(stmt, class_scope, budget, properties, False, qname)
            continue
        if isinstance(stmt, ast.Pass) or (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)):
            continue
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            literal = literal_of(stmt.value.value) if isinstance(stmt.value, ast.Constant) else None
            field = stmt.targets[0].id
            if literal is not None and field not in info["constants"] and field not in info["methods"]:
                info["constants"][field] = literal
            else:
                info["simple"] = False
                info["constants"].pop(field, None)
            walk(stmt, class_scope, budget, properties, node, conditional)
            continue
        info["simple"] = False
        walk(stmt, class_scope, budget, properties, node, conditional)


def store_visible(scope, store, use_lineno, use_scope):
    if store["conditional"]:
        return False
    if store["lineno"] < use_lineno:
        return True
    return (scope["kind"] == "module" and use_scope["kind"] == "function" and
            store["kind"] in {"DEF", "CLASS"})


def dominating_store(scope, name, use_lineno, use_scope=None):
    if use_scope is None:
        use_scope = scope
    current = scope
    while current is not None:
        if current["kind"] == "function" and name in current["parameters"]:
            stores = current["stores"].get(name, [])
            if stores:
                return {"kind": "mutable"}
            return {"kind": "parameter", "index": current["parameters"].index(name), "scope": current}
        if name in current["escapes"]:
            return {"kind": "escapes"}
        stores = current["stores"].get(name)
        if stores:
            if len(stores) != 1 or not store_visible(current, stores[0], use_lineno, use_scope):
                return {"kind": "mutable"}
            value = stores[0]["value"]
            kind = stores[0]["kind"]
            if kind == "DEF" and value[0] == "def":
                return {"kind": "function", "target": value[1]}
            if kind == "CLASS" and value[0] == "class":
                return {"kind": "class", "target": value[1]}
            if kind == "ASSIGN" and value[0] == "const":
                return {"kind": "const", "literal": value[1]}
            if kind == "ASSIGN" and value[0] == "name":
                return {"kind": "alias", "name": value[1], "scope": current, "lineno": stores[0]["lineno"]}
            if kind == "ASSIGN" and value[0] == "call":
                return {"kind": "instance", "name": value[1], "scope": current, "lineno": stores[0]["lineno"]}
            if kind == "IMPORT" and value[0] == "import":
                return {"kind": "import", "module": value[1]}
            return {"kind": "mutable"}
        if current["kind"] == "class":
            current = current.get("lexical")
            continue
        current = current["parent"]
    return {"kind": "unresolved"}


def resolve_alias(found, seen):
    if found["kind"] != "alias":
        return found
    if found["name"] in seen:
        return {"kind": "mutable"}
    target = dominating_store(found["scope"], found["name"], found["lineno"])
    if target["kind"] == "alias":
        return resolve_alias(target, seen | {found["name"]})
    return target


def class_info(scope, qname):
    current = scope
    while current is not None:
        info = current.get("class_objects", {}).get(qname)
        if info is not None:
            return info
        current = current["parent"]
    return None


def classify_calls(functions):
    classified = []
    for function in functions.values():
        for node in function["calls"]:
            item = {
                "node": node,
                "scope": function["qname"],
                "owner": function,
                "lineno": node.lineno,
                "col": node.col_offset,
                "resolution": "INDIRECT_NOT_RESOLVED",
            }
            func = node.func
            if isinstance(func, ast.Name):
                found = dominating_store(function, func.id, node.lineno)
                aliased = found["kind"] == "alias"
                if aliased:
                    found = resolve_alias(found, {func.id})
                if found["kind"] == "function":
                    item["resolution"] = "INDIRECT_STABLE_FUNCTION" if aliased else "DIRECT"
                    item["target"] = found["target"]
                    item["callee"] = func.id
                elif found["kind"] == "parameter":
                    item["resolution"] = "PARAMETER_INDIRECT"
                    item["callee"] = func.id
                elif found["kind"] == "import":
                    item["resolution"] = "IMPORT_NOT_FOLLOWED"
                    item["callee"] = func.id
                elif found["kind"] == "mutable":
                    item["resolution"] = "INDIRECT_MUTABLE"
                    item["callee"] = func.id
                elif found["kind"] == "unresolved":
                    item["resolution"] = "UNRESOLVED_NAME"
                    item["callee"] = func.id
                else:
                    item["callee"] = func.id
            elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                item["callee"] = func.attr
                found = dominating_store(function, func.value.id, node.lineno)
                if found["kind"] == "instance":
                    class_found = dominating_store(found["scope"], found["name"], found["lineno"])
                    info = class_info(found["scope"], class_found["target"]) if class_found["kind"] == "class" else None
                    if (info and info["simple"] and not info["conditional"] and
                            func.attr in info["methods"] and info["lineno"] < node.lineno):
                        item["resolution"] = "BOUNDED_CLASS_METHOD"
                        item["target"] = info["methods"][func.attr]
                    else:
                        item["resolution"] = "INDIRECT_NOT_RESOLVED"
                elif found["kind"] == "parameter" and found["index"] == 0 and function.get("class_qname"):
                    info = class_info(function, function["class_qname"])
                    if info and info["simple"] and func.attr in info["methods"]:
                        item["target"] = info["methods"][func.attr]
                        item["resolution"] = "METHOD_SELF" if func.attr == function["method_name"] else "BOUNDED_SIBLING_METHOD"
                    else:
                        item["resolution"] = "INDIRECT_NOT_RESOLVED"
                elif found["kind"] == "import":
                    item["resolution"] = "IMPORT_NOT_FOLLOWED"
                else:
                    item["resolution"] = "INDIRECT_NOT_RESOLVED"
            else:
                item["callee"] = None
            if any(keyword.arg is None for keyword in node.keywords) or any(isinstance(arg, ast.Starred) for arg in node.args):
                item["opaque_call"] = True
            classified.append(item)
    return classified


def build_edges(calls):
    edges = {}
    for call in calls:
        if call.get("target") and call["resolution"] in SETTLED_CALLS:
            edges.setdefault(call["scope"], set()).add(call["target"])
    return edges


def can_reach(edges, start, goal):
    seen = set()
    stack = [start]
    steps = 0
    while stack:
        node = stack.pop()
        steps += 1
        if steps > MAX_FUNCTIONS * 4:
            return True
        for nxt in edges.get(node, ()):
            if nxt == goal:
                return True
            if nxt not in seen:
                seen.add(nxt)
                stack.append(nxt)
    return False


def bind_arguments(call, functions):
    target = functions.get(call["target"])
    if (call.get("opaque_call") or target is None or target["opaque"] or
            target["async"] or target["conditional_def"]):
        return None

    node = call["node"]
    offset = int(call["resolution"] in METHOD_RESOLUTIONS)
    positional_count = target["positional_count"]
    positional = target["parameters"][offset:positional_count]
    if (offset > positional_count or len(node.args) > len(positional) or
            any(isinstance(arg, ast.Starred) for arg in node.args)):
        return None

    bound = dict(zip(positional, node.args))
    keyword_parameters = set(target["parameters"][max(offset, target["posonly_count"]):])
    for keyword in node.keywords:
        if keyword.arg not in keyword_parameters or keyword.arg in bound:
            return None
        bound[keyword.arg] = keyword.value
    for name in target["parameters"][offset:]:
        if name not in bound:
            default = target["defaults"].get(name)
            if default is None:
                return None
            bound[name] = default
    return bound


def always_returns(body):
    for statement in body:
        if isinstance(statement, ast.Return):
            return True
        if isinstance(statement, ast.If) and always_returns(statement.body) and always_returns(statement.orelse):
            return True
    return False

def same_summary(parts):
    if not parts:
        return {"status": "IMPLICIT_NONE"}
    first = parts[0]
    if all(part == first for part in parts) and first["status"] in SETTLED_RETURNS:
        return dict(first)
    return {"status": "AMBIGUOUS"}


def bind_parameter(call, parameter, arguments):
    argument = arguments.get(parameter)
    if isinstance(argument, ast.Constant):
        literal = literal_of(argument.value)
        return {"status": "LITERAL", "literal": literal} if literal else {"status": "NOT_FOLLOWED"}
    if isinstance(argument, ast.Name):
        found = dominating_store(call["owner"], argument.id, call["lineno"])
        if found["kind"] == "parameter":
            return {"status": "PARAMETER", "parameter": argument.id}
        if found["kind"] == "const":
            return {"status": "LITERAL", "literal": found["literal"]}
    return {"status": "NOT_FOLLOWED"}


def analyze_tree(tree):
    budget = Budget()
    properties = []
    module = new_scope(None, "module", "<module>")
    module["function_objects"] = {}
    module["class_objects"] = {}
    module["dependencies"] = []
    module["calls"] = []
    for stmt in tree.body:
        walk(stmt, module, budget, properties, None, False)
        if budget.truncated:
            break
    functions = module["function_objects"]
    if budget.truncated or len(functions) > MAX_FUNCTIONS:
        budget.truncated = True
        return empty_analysis(module, budget, properties)
    call_owners = dict(functions)
    if module["calls"]:
        call_owners["<module>"] = module
    calls = classify_calls(call_owners)
    edges = build_edges(calls)
    for call in calls:
        target = call.get("target")
        call["recursive"] = bool(target) and can_reach(edges, target, call["scope"])
    summaries = {}

    def summarize(qname, stack):
        if qname in summaries and qname not in stack:
            return summaries[qname]
        if qname in stack or len(stack) >= MAX_FLOW_DEPTH:
            return {"status": "RECURSION_NOT_UNFOLDED"} if qname in stack else {"status": "NOT_FOLLOWED"}
        function = functions[qname]
        if (function["opaque"] or function["async"] or function["has_yield"] or function["has_await"] or
                function["unmodeled"] or function["conditional_def"]):
            summaries[qname] = {"status": "NOT_MODELED"}
            return summaries[qname]
        if not function["returns"]:
            summaries[qname] = {"status": "IMPLICIT_NONE"}
            return summaries[qname]
        stack.append(qname)
        summaries[qname] = summarize_returns(function, stack)
        stack.pop()
        return summaries[qname]

    def summarize_returns(function, stack):
        parts = [summarize_value(function, ret.value, stack) for ret in function["returns"]]
        if not always_returns(function["body"]):
            parts.append({"status": "IMPLICIT_NONE"})
        return same_summary(parts)

    def summarize_value(function, value, stack):
        if value is None:
            return {"status": "IMPLICIT_NONE"}
        if isinstance(value, ast.Constant):
            literal = literal_of(value.value)
            return {"status": "LITERAL", "literal": literal} if literal else {"status": "NOT_MODELED"}
        if isinstance(value, ast.Name):
            found = dominating_store(function, value.id, value.lineno)
            if found["kind"] == "parameter":
                return {"status": "PARAMETER", "parameter": value.id}
            if found["kind"] == "const":
                return {"status": "LITERAL", "literal": found["literal"]}
            return {"status": "AMBIGUOUS"}
        if isinstance(value, ast.Attribute) and isinstance(value.value, ast.Name):
            found = dominating_store(function, value.value.id, value.lineno)
            if found["kind"] == "instance":
                class_found = dominating_store(found["scope"], found["name"], found["lineno"])
                info = class_info(found["scope"], class_found["target"]) if class_found["kind"] == "class" else None
                if info and info["simple"] and value.attr in info["constants"]:
                    return {"status": "LITERAL", "literal": info["constants"][value.attr]}
            return {"status": "AMBIGUOUS"}
        if isinstance(value, ast.Call):
            match = next((call for call in calls if call["node"] is value and call["owner"] is function), None)
            if match is None:
                return {"status": "AMBIGUOUS"}
            return flow_of(match, stack)
        return {"status": "AMBIGUOUS"}

    def flow_of(call, stack):
        if call["resolution"] not in SETTLED_CALLS or "target" not in call:
            return {"status": "NOT_FOLLOWED"}
        if call["recursive"]:
            return {"status": "RECURSION_NOT_UNFOLDED"}
        arguments = bind_arguments(call, functions)
        if arguments is None:
            return {"status": "NOT_MODELED"}
        summary = summarize(call["target"], stack)
        if summary["status"] in {"LITERAL", "IMPLICIT_NONE", "RECURSION_NOT_UNFOLDED"}:
            return dict(summary)
        if summary["status"] == "PARAMETER":
            return bind_parameter(call, summary["parameter"], arguments)
        if summary["status"] == "AMBIGUOUS":
            return {"status": "AMBIGUOUS"}
        return {"status": "NOT_FOLLOWED"}

    for call in calls:
        call["flow"] = flow_of(call, [])
    for function in functions.values():
        if function["conditional_def"] or function["opaque"] or function["async"] or function["has_yield"] or function["has_await"] or function["unmodeled"]:
            function["summary"] = {"status": "NOT_MODELED"}
        elif not function["returns"]:
            function["summary"] = {"status": "IMPLICIT_NONE"}
        else:
            function["summary"] = summarize_returns(function, [function["qname"]])
    recursion = recursion_groups(functions, edges)
    rendered_properties = render_properties(properties, module)
    return {
        "module": module,
        "functions": functions,
        "calls": calls,
        "properties": rendered_properties,
        "recursion": recursion,
        "budget": budget,
    }


def recursion_groups(functions, edges):
    groups = []
    seen = set()
    for name in sorted(functions):
        if name in seen or not can_reach(edges, name, name):
            continue
        members = sorted(other for other in functions if can_reach(edges, name, other) and can_reach(edges, other, name))
        if not members:
            continue
        groups.append({
            "kind": "DIRECT" if members == [name] else "MUTUAL",
            "functions": members,
        })
        seen.update(members)
    return groups


def render_properties(raw_properties, module):
    rendered = []
    for item in raw_properties:
        scope = item["scope"]
        owner = scope if scope["kind"] == "function" else module
        record = {
            "scope": owner["qname"] if owner["kind"] == "function" else "<module>",
            "lineno": item["lineno"],
            "context": item.get("context", "LOAD"),
            "resolution": "ATTRIBUTE_NOT_RESOLVED",
        }
        if item["kind"] == "builtin":
            node = item["node"]
            record["op"] = item["op"]
            record["context"] = "STORE" if item["op"] == "setattr" else "DEL" if item["op"] == "delattr" else "LOAD"
            key = node.args[1] if len(node.args) > 1 else None
            if isinstance(key, ast.Constant) and isinstance(key.value, str) and len(key.value) <= MAX_LITERAL_CHARS:
                record["name"] = key.value
                record["resolution"] = "CONSTANT_NAME_UNRESOLVED"
            else:
                record["resolution"] = "DYNAMIC_NOT_RESOLVED"
            rendered.append(record)
            continue
        if item["kind"] == "subscript":
            slice_node = item["node"].slice
            if isinstance(slice_node, ast.Constant) and literal_of(slice_node.value) is not None and not isinstance(slice_node.value, (str, bytes)) or (
                    isinstance(slice_node, ast.Constant) and isinstance(slice_node.value, str) and len(slice_node.value) <= MAX_LITERAL_CHARS):
                record["resolution"] = "CONSTANT_KEY_UNRESOLVED"
                record["name"] = slice_node.value if isinstance(slice_node.value, str) else str(slice_node.value)
            else:
                record["resolution"] = "DYNAMIC_NOT_RESOLVED"
            rendered.append(record)
            continue
        record["name"] = item["name"]
        receiver = item["node"].value
        if item["context"] != "LOAD" or not isinstance(receiver, ast.Name):
            record["resolution"] = "MUTATION_NOT_RESOLVED" if item["context"] != "LOAD" else "ATTRIBUTE_NOT_RESOLVED"
            rendered.append(record)
            continue
        found = dominating_store(scope if scope["kind"] == "function" else module, receiver.id, item["lineno"])
        info = None
        if found["kind"] == "instance":
            class_found = dominating_store(found["scope"], found["name"], found["lineno"])
            if class_found["kind"] == "class":
                info = class_info(found["scope"], class_found["target"])
        if info and info["simple"] and item["name"] in info["constants"]:
            record["resolution"] = "SYNTACTIC_CLASS_CONSTANT"
            record["literal"] = info["constants"][item["name"]]
        else:
            record["resolution"] = "ATTRIBUTE_NOT_RESOLVED"
        rendered.append(record)
    rendered.sort(key=lambda entry: (entry["scope"], entry["lineno"], entry.get("name") or "", entry["resolution"]))
    return rendered


def empty_analysis(module, budget, properties):
    return {
        "module": module,
        "functions": {},
        "calls": [],
        "properties": [],
        "recursion": [],
        "budget": budget,
    }


def mutation_rows(scope):
    rows = []
    names = set(scope["stores"]) | set(scope.get("parameters", [])) | set(scope.get("escapes", set()))
    for name in sorted(names):
        stores = scope["stores"].get(name, [])
        if name in scope.get("escapes", set()):
            classification = "ESCAPES"
        elif name in scope.get("parameters", []) and not stores:
            classification = "PARAMETER"
        elif name in scope.get("parameters", []) and stores:
            classification = "PARAMETER_MUTABLE"
        elif len(stores) == 1 and not stores[0]["conditional"] and stores[0]["kind"] == "DEF":
            classification = "FUNCTION"
        elif len(stores) == 1 and not stores[0]["conditional"] and stores[0]["kind"] == "CLASS":
            classification = "CLASS"
        elif len(stores) == 1 and not stores[0]["conditional"] and stores[0]["kind"] == "IMPORT":
            classification = "IMPORT"
        elif len(stores) == 1 and not stores[0]["conditional"] and stores[0]["kind"] == "ASSIGN" and stores[0]["value"][0] == "const":
            classification = "STABLE_CONST"
        else:
            classification = "MUTABLE"
        rows.append({
            "scope": scope["qname"],
            "name": name,
            "classification": classification,
            "stores": len(stores),
        })
    return rows


def scope_unsettled(scope):
    return bool(scope.get("unmodeled") or scope.get("escapes"))


def render_result(analysis):
    module = analysis["module"]
    functions = analysis["functions"]
    budget = analysis["budget"]
    calls = []
    for call in analysis["calls"]:
        flow = dict(call["flow"])
        calls.append({
            "scope": call["scope"],
            "lineno": call["lineno"],
            "col": call["col"],
            "callee": call.get("callee"),
            "resolution": call["resolution"],
            "recursive": bool(call["recursive"]),
            "flow": flow,
        })
        if call.get("target"):
            calls[-1]["target"] = call["target"]
    calls.sort(key=lambda item: (item["scope"], item["lineno"], item["col"], item["callee"] or ""))
    function_rows = []
    mutations = mutation_rows(module)
    unsettled = scope_unsettled(module) or budget.truncated
    for function in functions.values():
        summary = function["summary"]
        row = {
            "name": function["qname"],
            "parameters": list(function["parameters"]),
            "async": function["async"],
            "returnStatus": summary["status"],
        }
        if "literal" in summary:
            row["literal"] = summary["literal"]
        if "parameter" in summary:
            row["parameter"] = summary["parameter"]
        function_rows.append(row)
        mutations.extend(mutation_rows(function))
        if summary["status"] not in SETTLED_RETURNS or function["async"] or scope_unsettled(function):
            unsettled = True
    function_rows.sort(key=lambda item: item["name"])
    mutations.sort(key=lambda item: (item["scope"], item["name"]))
    for call in calls:
        if call["resolution"] not in SETTLED_CALLS or call["flow"]["status"] not in SETTLED_FLOWS:
            unsettled = True
    for prop in analysis["properties"]:
        if prop["resolution"] != "SYNTACTIC_CLASS_CONSTANT":
            unsettled = True
    if budget.truncated:
        status = "TRUNCATED"
    elif unsettled:
        status = "UNRESOLVED_REMAINS"
    else:
        status = "STRUCTURED"
    flows = [{
        "scope": call["scope"],
        "lineno": call["lineno"],
        "target": call.get("target"),
        "status": call["flow"]["status"],
        **({"literal": call["flow"]["literal"]} if "literal" in call["flow"] else {}),
        **({"parameter": call["flow"]["parameter"]} if "parameter" in call["flow"] else {}),
    } for call in calls]
    return {
        "status": status,
        "executed": False,
        "semanticAnalysis": "NOT_IMPLEMENTED",
        "functions": function_rows,
        "mutations": mutations,
        "properties": analysis["properties"],
        "calls": calls,
        "flows": flows,
        "recursion": analysis["recursion"],
        "dependencies": [{"requested": name, "followed": False} for name in module.get("dependencies", [])],
        "diagnostics": [{"code": "TRUNCATED", "message": "Flow analysis exceeded its node budget"}] if budget.truncated else [],
        "assurance": assurance_block(),
        "coverage": coverage_block(budget.visited, budget.truncated),
    }


def failed_parse(path, source_sha, source_len, diagnostic):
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
        "functions": [],
        "mutations": [],
        "properties": [],
        "calls": [],
        "flows": [],
        "recursion": [],
        "dependencies": [],
        "diagnostics": [diagnostic],
        "assurance": assurance_block(),
        "coverage": coverage_block(0, False),
    }


def analyze_source(path, source):
    source_sha = sha256(source)
    try:
        text = source.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        return failed_parse(path, source_sha, len(source), {
            "code": "UNSUPPORTED_ENCODING",
            "message": "Source is not valid UTF-8",
            "byteOffset": error.start,
        })
    try:
        tree = ast.parse(text, filename=path, mode="exec", type_comments=False, feature_version=(3, 12))
    except SyntaxError as error:
        return failed_parse(path, source_sha, len(source), {
            "code": "SYNTAX_ERROR",
            "message": str(error.msg)[:512],
            "line": error.lineno,
            "column": error.offset,
        })
    except (ValueError, TypeError, RecursionError, MemoryError) as error:
        return failed_parse(path, source_sha, len(source), {
            "code": "PARSER_LIMIT_OR_ERROR",
            "message": type(error).__name__,
        })
    try:
        rendered = render_result(analyze_tree(tree))
    except RecursionError:
        return failed_parse(path, source_sha, len(source), {
            "code": "PARSER_LIMIT_OR_ERROR",
            "message": "RecursionError",
        })
    rendered.update({
        "schemaVersion": 1,
        "sourcePath": path,
        "sourceSha256": source_sha,
        "sourceBytes": len(source),
        "language": "python",
        "languageVersion": platform.python_version(),
    })
    return rendered


def emit(value, exit_code=0):
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_OUTPUT_BYTES:
        value = {
            "schemaVersion": 1,
            "status": "TRUNCATED",
            "executed": False,
            "semanticAnalysis": "NOT_IMPLEMENTED",
            "functions": [],
            "mutations": [],
            "properties": [],
            "calls": [],
            "flows": [],
            "recursion": [],
            "dependencies": [],
            "diagnostics": [{"code": "OUTPUT_LIMIT", "message": "Flow output exceeded the byte budget"}],
            "assurance": assurance_block(),
            "coverage": coverage_block(0, True),
        }
        encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sys.stdout.buffer.write(encoded)
    sys.stdout.buffer.flush()
    return exit_code


def main():
    if sys.version_info[:3] != EXPECTED_VERSION or platform.python_implementation() != "CPython":
        return emit({
            "schemaVersion": 1,
            "status": "BLOCKED",
            "reason": "PYTHON_TOOLCHAIN_VERSION_MISMATCH",
            "expected": "3.12.8",
            "actual": platform.python_version(),
            "executed": False,
            "semanticAnalysis": "NOT_IMPLEMENTED",
        }, 2)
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
            "grammarId": GRAMMAR_ID,
            "grammarVersion": GRAMMAR_VERSION,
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
