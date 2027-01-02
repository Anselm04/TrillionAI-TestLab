"""Closed CPython compiler/symbol-table coroutine observations, without evaluation."""
import ast
import base64
import binascii
import hashlib
import json
import itertools
from pathlib import Path
import re
import symtable
import sys

VERSION=(3,12,8)
MAX_SOURCE=32768
MAX_REQUEST=2*MAX_SOURCE
MAX_NODES=2048
MAX_CALLS=128
MAX_OUTPUT=128*1024
SHA=re.compile(r"[a-f0-9]{64}")
PATH=re.compile(r"(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\.py")
KEYS={"schemaVersion","path","sourceSha256","revisionSha256","sourceBase64"}
digest=lambda data:hashlib.sha256(data).hexdigest()

class Unsupported(Exception):
    pass

def base():
    return dict(schemaVersion=1,scope="CLOSED_COROUTINE_OBSERVATIONS",calls=[],findings=[],
                executed=False,productionReady=False,deploymentAuthorized=False)

def decode_source_request(request):
    try:
        if not isinstance(request,dict) or set(request)!=KEYS or request["schemaVersion"]!=1:
            raise ValueError()
        path=request["path"]
        if not isinstance(path,str) or len(path)>256 or not PATH.fullmatch(path):
            raise ValueError()
        if any(not isinstance(request[k],str) or not SHA.fullmatch(request[k]) for k in ("sourceSha256","revisionSha256")):
            raise ValueError()
        encoded=request["sourceBase64"]
        if not isinstance(encoded,str) or len(encoded)>MAX_REQUEST:
            raise ValueError()
        raw=base64.b64decode(encoded,validate=True)
        if not 0<len(raw)<=MAX_SOURCE or digest(raw)!=request["sourceSha256"] or b"\r" in raw.replace(b"\r\n",b"\n"):
            raise ValueError()
        text=raw.decode("utf-8")
    except (ValueError,TypeError,KeyError,binascii.Error) as exc:
        raise ValueError("INVALID_SOURCE_REQUEST") from exc
    return path,raw,text

def analyze(request):
    report=base()
    try:
        path,raw,text=decode_source_request(request)
    except ValueError:
        return dict(report,status="BLOCKED",reason="INVALID_SOURCE_REQUEST")
    report.update(path=path,sourceSha256=request["sourceSha256"],revisionSha256=request["revisionSha256"],
                  compilerVersion=".".join(map(str,sys.version_info[:3])),analyzerSha256=digest(Path(__file__).read_bytes()))
    try:
        tree=ast.parse(text,filename=path,mode="exec")
        if sum(1 for _ in itertools.islice(ast.walk(tree),MAX_NODES+1))>MAX_NODES:
            return dict(report,status="BLOCKED",reason="AST_BUDGET")
        # Compiler validation catches context errors the AST alone accepts.
        # Code object is discarded; never executed, imported or persisted.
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
        if not tree.body or any(not isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) for n in tree.body):
            raise Unsupported("MODULE_NOT_CLOSED_FUNCTIONS")
        names={}
        for fn in tree.body:
            args=fn.args
            if (fn.name in names or fn.decorator_list or fn.returns or args.vararg or args.kwarg or args.kwonlyargs or
                args.defaults or args.posonlyargs or any(a.annotation for a in args.args) or getattr(fn,"type_params",[])):
                raise Unsupported("FUNCTION_SHAPE")
            names[fn.name]=fn
        tables={child.get_name():child for child in symbols.get_children()}
        if set(tables)!=set(names):
            raise Unsupported("SYMBOL_TABLE_SCOPE")
        calls=[];findings=[];total_nodes=0;unresolved_await=False
        for fn in tree.body:
            table=tables[fn.name]
            nodes=[];parents={};stack=[(fn,0)]
            while stack:
                node,depth=stack.pop()
                if depth>64 or len(nodes)>=MAX_NODES:
                    raise Unsupported("AST_BUDGET")
                nodes.append(node);total_nodes+=1
                if total_nodes>MAX_NODES:
                    raise Unsupported("AST_BUDGET")
                children=list(ast.iter_child_nodes(node))
                for child in reversed(children):
                    parents[child]=node;stack.append((child,depth+1))
            if (any(isinstance(n,(ast.Import,ast.ImportFrom,ast.Global,ast.Nonlocal,ast.ClassDef,ast.Lambda,ast.Yield,ast.YieldFrom,
                                  ast.ListComp,ast.SetComp,ast.DictComp,ast.GeneratorExp,ast.NamedExpr,ast.Delete))
                    or n is not fn and isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) for n in nodes)):
                raise Unsupported("DYNAMIC_SCOPE_OR_ASYNC_GENERATOR")
            # Any name assigned/parameterized in this actual compiler scope
            # shadows the module declaration, whole-function not line-order.
            for name in names:
                if name in table.get_identifiers():
                    symbol=table.lookup(name)
                    if symbol.is_local() or symbol.is_parameter() or symbol.is_free():
                        raise Unsupported("SHADOWED_FUNCTION")
            resolved_awaits=set()
            for node in nodes:
                if not isinstance(node,ast.Call):
                    continue
                if not isinstance(node.func,ast.Name) or node.func.id not in names:
                    raise Unsupported("UNRESOLVED_CALL")
                target=names[node.func.id]
                if not isinstance(target,ast.AsyncFunctionDef):
                    continue
                if len(calls)>=MAX_CALLS:
                    raise Unsupported("CALL_BUDGET")
                location=span(node)
                item=dict(callee=target.name,caller=fn.name,**location,targetRange=span(target))
                parent=parents[node]
                if node.keywords or any(isinstance(a,ast.Starred) for a in node.args):
                    item["disposition"]="UNRESOLVED_ARGUMENTS"
                elif len(node.args)!=len(target.args.args):
                    item["disposition"]="ARGUMENT_COUNT_MISMATCH"
                elif isinstance(parent,ast.Await) and parent.value is node:
                    item["disposition"]="AWAITED"
                    resolved_awaits.add(parent)
                elif isinstance(parent,ast.Expr):
                    item["disposition"]="DISCARDED"
                elif isinstance(parent,ast.Return):
                    item["disposition"]="RETURNED_UNAWAITED" if isinstance(fn,ast.AsyncFunctionDef) else "TRANSFERRED_UNRESOLVED"
                elif isinstance(parent,ast.Assign) and parent.value is node and len(parent.targets)==1 and isinstance(parent.targets[0],ast.Name):
                    item["disposition"]="STORED_UNRESOLVED"
                    target_name=parent.targets[0].id
                    refs=[n for n in nodes if isinstance(n,ast.Name) and n.id==target_name and n is not parent.targets[0]]
                    # Strictly adjacent same lexical function body and single load.
                    if parent in fn.body and len(refs)==1 and isinstance(refs[0].ctx,ast.Load):
                        index=fn.body.index(parent)
                        consumer=parents[refs[0]]
                        statement=parents.get(consumer)
                        if (isinstance(consumer,ast.Await) and isinstance(statement,ast.Expr) and
                            index+1<len(fn.body) and fn.body[index+1] is statement):
                            item["disposition"]="STORED_AND_AWAITED"
                            item["consumerRange"]=span(refs[0])
                            resolved_awaits.add(consumer)
                else:
                    item["disposition"]="UNRESOLVED_CONSUMPTION"
                calls.append(item)
                finding={"DISCARDED":"DISCARDED_COROUTINE","RETURNED_UNAWAITED":"RETURNED_UNAWAITED_COROUTINE",
                         "ARGUMENT_COUNT_MISMATCH":"ARGUMENT_COUNT_MISMATCH"}.get(item["disposition"])
                if finding:
                    findings.append(dict(code=finding,**location))
            unresolved_await=unresolved_await or any(isinstance(n,ast.Await) and n not in resolved_awaits for n in nodes)
        if any(c["disposition"]=="ARGUMENT_COUNT_MISMATCH" for c in calls):
            status="INVALID_CALL"
        elif not calls or unresolved_await or any(c["disposition"].endswith("UNRESOLVED") or c["disposition"].startswith("UNRESOLVED") for c in calls):
            status="PARTIAL"
        else:
            status="OBSERVED"
        return dict(report,status=status,calls=calls,findings=findings,limitations=[
            "Actual CPython compiler and symbol table; direct closed function call shapes only",
            "No scheduling, race, rejection, dynamic binding or general control-flow proof"])
    except (Unsupported,RecursionError,MemoryError,IndexError,KeyError) as exc:
        return dict(report,status="UNSUPPORTED",reason=str(exc) if isinstance(exc,Unsupported) else "ANALYSIS_BUDGET")

def main():
    if sys.implementation.name!="cpython" or sys.version_info[:3]!=VERSION:
        result=dict(base(),status="BLOCKED",reason="TOOLCHAIN_VERSION_MISMATCH")
    else:
        try:
            content=sys.stdin.buffer.read(MAX_REQUEST+1)
            if len(content)>MAX_REQUEST:
                raise ValueError()
            result=analyze(json.loads(content.decode("utf-8")))
        except (ValueError,UnicodeError,RecursionError,MemoryError):
            result=dict(base(),status="BLOCKED",reason="INVALID_SOURCE_REQUEST")
    encoded=json.dumps(result,separators=(",",":"),ensure_ascii=True).encode()
    if len(encoded)>MAX_OUTPUT:
        encoded=json.dumps(dict(base(),status="BLOCKED",reason="OUTPUT_BUDGET")).encode()
    sys.stdout.buffer.write(encoded+b"\n")

if __name__=="__main__":
    main()
