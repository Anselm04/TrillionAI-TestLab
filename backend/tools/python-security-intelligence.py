"""Native CPython static source/symbol observations; never execute or import customer source."""
import ast
import hashlib
import importlib.util
import itertools
import json
from pathlib import Path
import re
import symtable
import sys

# Reuse the existing trusted, pinned request validation for closed Python.
_SHARED=Path(__file__).with_name("python-async-intelligence.py")
_SPEC=importlib.util.spec_from_file_location("testlab_closed_python_request",_SHARED)
_request=importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_request)
VERSION=(3,12,8)
MAX_NODES=2048
MAX_FINDINGS=128
MAX_REQUEST=_request.MAX_REQUEST
MAX_OUTPUT=128*1024
digest=lambda data:hashlib.sha256(data).hexdigest()
SUBPROCESS={"run","Popen","call","check_call","check_output"}
BUILTINS={"eval":"BUILTIN_EVAL","exec":"BUILTIN_EXEC"}
class Unsupported(Exception):
    pass

def base():
    return dict(schemaVersion=1,scope="CLOSED_PYTHON_DYNAMIC_CODE_AND_SHELL",
                findings=[],executed=False,executedCustomerSource=False,securityProved=False,productionReady=False,deploymentAuthorized=False)

def analyze(request):
    report=base()
    try:
        path,raw,text=_request.decode_source_request(request)
    except ValueError:
        return dict(report,status="BLOCKED",reason="INVALID_SOURCE_REQUEST")
    report.update(path=path,sourceSha256=request["sourceSha256"],revisionSha256=request["revisionSha256"],
                  compilerVersion=".".join(map(str,sys.version_info[:3])),analyzerSha256=digest(Path(__file__).read_bytes()),
                  requestValidatorSha256=digest(_SHARED.read_bytes()))
    try:
        tree=ast.parse(text,path,"exec")
        if sum(1 for _ in itertools.islice(ast.walk(tree),MAX_NODES+1))>MAX_NODES:
            return dict(report,status="BLOCKED",reason="AST_BUDGET")
        compile(tree,path,"exec",dont_inherit=True,optimize=0)
        symbols=symtable.symtable(text,path,"exec")
    except SyntaxError:
        return dict(report,status="INVALID",reason="COMPILER_REJECTED")
    except (RecursionError,ValueError,MemoryError):
        return dict(report,status="BLOCKED",reason="COMPILER_BUDGET")
    starts=[0]+[m.end() for m in re.finditer(b"\n",raw)]
    def span(node):
        start=starts[node.lineno-1]+node.col_offset
        end=starts[node.end_lineno-1]+node.end_col_offset
        if not 0<=start<end<=len(raw):
            raise Unsupported("SOURCE_RANGE")
        return dict(startByte=start,endByte=end)
    try:
        imports={};functions={};started=False
        for node in tree.body:
            if isinstance(node,(ast.Import,ast.ImportFrom)) and not started:
                if isinstance(node,ast.Import):
                    for item in node.names:
                        if item.name not in {"os","subprocess"}:
                            raise Unsupported("EXTERNAL_IMPORT")
                        name=item.asname or item.name
                        if name in imports:raise Unsupported("DUPLICATE_IMPORT")
                        imports[name]=(item.name,None)
                else:
                    if node.level!=0 or node.module not in {"os","subprocess"}:
                        raise Unsupported("EXTERNAL_IMPORT")
                    for item in node.names:
                        if item.name not in ({"system"} if node.module=="os" else SUBPROCESS):
                            raise Unsupported("UNKNOWN_IMPORTED_MEMBER")
                        name=item.asname or item.name
                        if name in imports:raise Unsupported("DUPLICATE_IMPORT")
                        imports[name]=(node.module,item.name)
            elif isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
                started=True
                if node.name in functions or node.name in imports or node.name in BUILTINS or node.decorator_list:
                    raise Unsupported("SHADOWED_MODULE_DECLARATION")
                functions[node.name]=node
            else:
                raise Unsupported("MODULE_NOT_CLOSED_FUNCTIONS")
        for name in imports:
            if name not in symbols.get_identifiers() or not symbols.lookup(name).is_imported():
                raise Unsupported("UNBOUND_IMPORT")
        tables={child.get_name():child for child in symbols.get_children()}
        if not functions or set(tables)!=set(functions):raise Unsupported("SYMBOL_TABLE_SCOPE")
        findings=[];partial=False
        def combine(origins):
            return "UNRESOLVED" if "UNRESOLVED" in origins else "PARAMETER_DERIVED" if "PARAMETER_DERIVED" in origins else "LITERAL"
        for fn in functions.values():
            table=tables[fn.name];values={}
            args=fn.args
            if args.vararg or args.kwarg or args.kwonlyargs or args.posonlyargs or args.defaults:
                partial=True;continue
            for arg in args.args:values[arg.arg]="PARAMETER_DERIVED"
            def global_name(name):
                return name in table.get_identifiers() and table.lookup(name).is_global() and not table.lookup(name).is_free()
            def binding(node):
                if isinstance(node,ast.Name) and global_name(node.id):
                    if node.id in imports:
                        return imports[node.id]
                    if node.id in BUILTINS and node.id not in symbols.get_identifiers():
                        return ("builtins",node.id)
                if isinstance(node,ast.Attribute) and isinstance(node.value,ast.Name) and global_name(node.value.id):
                    source=imports.get(node.value.id)
                    if source and source[1] is None:
                        return source[0],node.attr
                return None
            def provenance(node,depth=0):
                if depth>32:return "UNRESOLVED"
                if isinstance(node,ast.Constant) and type(node.value) in (str,int,float,bool,type(None)):return "LITERAL"
                if isinstance(node,ast.Name) and node.id in values and table.lookup(node.id).is_local():return values[node.id]
                if isinstance(node,ast.BinOp) and isinstance(node.op,ast.Add):
                    return combine([provenance(node.left,depth+1),provenance(node.right,depth+1)])
                if isinstance(node,ast.JoinedStr):
                    return combine([provenance(p.value,depth+1) if isinstance(p,ast.FormattedValue) else provenance(p,depth+1) for p in node.values])
                if isinstance(node,(ast.List,ast.Tuple)):
                    return combine([provenance(e,depth+1) for e in node.elts])
                return "UNRESOLVED"
            def inspect(root):
                nonlocal partial
                nodes=list(ast.walk(root))
                if any(isinstance(n,(ast.Lambda,ast.ListComp,ast.SetComp,ast.DictComp,ast.GeneratorExp,ast.NamedExpr,ast.Yield,ast.YieldFrom,ast.Await)) for n in nodes):
                    partial=True;return
                parents={child:node for node in nodes for child in ast.iter_child_nodes(node)}
                for node in nodes:
                    if isinstance(node,(ast.Name,ast.Attribute)):
                        b=binding(node)
                        if b and (b[0]=="builtins" or b[1] is not None):
                            parent=parents.get(node)
                            if not isinstance(parent,ast.Call) or parent.func is not node:partial=True
                    if not isinstance(node,ast.Call):continue
                    b=binding(node.func)
                    if not b:
                        partial=True;continue
                    lib,name=b
                    if len(node.args)!=1 or any(isinstance(a,ast.Starred) for a in node.args) or any(k.arg is None for k in node.keywords):
                        partial=True;continue
                    argument=node.args[0];sink=None
                    if lib=="subprocess" and name in SUBPROCESS:
                        shell=[k.value for k in node.keywords if k.arg=="shell"]
                        if len(shell)>1 or shell and (not isinstance(shell[0],ast.Constant) or type(shell[0].value) is not bool):
                            partial=True;continue
                        if shell and shell[0].value is True:
                            sink="SUBPROCESS_SHELL"
                        elif not isinstance(argument,(ast.List,ast.Tuple)) or any(isinstance(a,ast.Starred) for a in argument.elts):
                            partial=True
                    elif lib=="os" and name=="system" and not node.keywords:sink="OS_SYSTEM"
                    elif lib=="builtins" and name in BUILTINS and not node.keywords:sink=BUILTINS[name]
                    else:partial=True
                    if sink:
                        if len(findings)>=MAX_FINDINGS:raise Unsupported("FINDING_BUDGET")
                        origin=provenance(argument)
                        if origin=="UNRESOLVED":partial=True
                        findings.append(dict(sink=sink,origin=origin,callee=lib+"."+name,
                            bindingBasis="BUILTIN_GLOBAL_CANDIDATE" if lib=="builtins" else "NATIVE_SYMBOL_TABLE_STD_MODULE_NAME",
                            range=span(node),inputRange=span(argument)))
            for statement in fn.body:
                if isinstance(statement,ast.Assign) and len(statement.targets)==1 and isinstance(statement.targets[0],ast.Name):
                    name=statement.targets[0].id
                    inspect(statement.value)
                    if name in values:partial=True;values[name]="UNRESOLVED"
                    elif name in imports or name in BUILTINS:partial=True
                    else:values[name]=provenance(statement.value)
                elif isinstance(statement,ast.Expr):inspect(statement.value)
                elif isinstance(statement,ast.Return):
                    if statement.value:inspect(statement.value)
                else:partial=True
        status="PARTIAL" if partial else "FINDINGS_OBSERVED" if findings else "NO_FINDINGS_OBSERVED"
        return dict(report,status=status,findings=findings,limitations=[
            "Native CPython symbols and bounded direct parameter/local provenance, not general taint or injection proof",
            "Standard module names and builtin global candidates only; runtime provider identity not resolved; unknown aliases/branches partial; no module or source executed"])
    except (Unsupported,RecursionError,MemoryError,KeyError,IndexError) as exc:
        return dict(report,status="UNSUPPORTED",reason=str(exc) if isinstance(exc,Unsupported) else "ANALYSIS_BUDGET")

def main():
    if sys.implementation.name!="cpython" or sys.version_info[:3]!=VERSION:
        result=dict(base(),status="BLOCKED",reason="TOOLCHAIN_VERSION_MISMATCH")
    else:
        try:
            content=sys.stdin.buffer.read(MAX_REQUEST+1)
            if len(content)>MAX_REQUEST:raise ValueError()
            result=analyze(json.loads(content.decode("utf-8")))
        except (ValueError,UnicodeError,RecursionError,MemoryError):
            result=dict(base(),status="BLOCKED",reason="INVALID_SOURCE_REQUEST")
    encoded=json.dumps(result,ensure_ascii=True,separators=(",",":")).encode()
    if len(encoded)>MAX_OUTPUT:
        encoded=json.dumps(dict(base(),status="BLOCKED",reason="OUTPUT_BUDGET")).encode()
    sys.stdout.buffer.write(encoded+b"\n")
if __name__=="__main__":main()
