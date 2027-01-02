"""Static closed scalar annotation checks; never evaluate submitted Python."""
import ast
import base64
import binascii
import hashlib
import json
from pathlib import Path
import re
import sys

VERSION=(3,12,8)
MAX_SOURCE=65536
MAX_REQUEST=2*MAX_SOURCE
MAX_NODES=4096
MAX_CHECKS=256
MAX_OUTPUT=128*1024
SHA=re.compile(r"[a-f0-9]{64}")
SCALARS={"int","float","bool","str","bytes"}
NUMERIC={"int","float","bool"}
KEYS={"schemaVersion","path","sourceSha256","revisionSha256","sourceBase64"}

def digest(data):
    return hashlib.sha256(data).hexdigest()

def base():
    return dict(schemaVersion=1,scope="CLOSED_SCALAR_ANNOTATIONS",executed=False,
                runtimeTypes="NOT_EXECUTED",checks=[],productionReady=False,deploymentAuthorized=False)

class Unsupported(Exception):
    pass

def analyze(request):
    report=base()
    try:
        if not isinstance(request,dict) or set(request)!=KEYS or request["schemaVersion"]!=1:
            raise ValueError("request")
        path=request["path"]
        if not isinstance(path,str) or not 0<len(path)<=512 or not path.endswith(".py") or "\\" in path or any(ord(c)<32 or ord(c)==127 for c in path) or any(p in ("",".","..") for p in path.split("/")):
            raise ValueError("path")
        if any(not isinstance(request[k],str) or not SHA.fullmatch(request[k]) for k in ("sourceSha256","revisionSha256")):
            raise ValueError("digest")
        encoded=request["sourceBase64"]
        if not isinstance(encoded,str) or len(encoded)>MAX_REQUEST:
            raise ValueError("budget")
        source=base64.b64decode(encoded,validate=True)
        if len(source)>MAX_SOURCE or digest(source)!=request["sourceSha256"]:
            raise ValueError("bytes")
        text=source.decode("utf-8")
        if b"\r" in source.replace(b"\r\n",b""):
            raise ValueError("bare CR unsupported")
    except (ValueError,TypeError,KeyError,binascii.Error):
        return dict(report,status="BLOCKED",reason="INVALID_SOURCE_REQUEST")
    report.update(sourcePath=path,sourceSha256=request["sourceSha256"],revisionSha256=request["revisionSha256"],
                  sourceBytes=len(source),languageVersion=".".join(map(str,sys.version_info[:3])),
                  analyzerSha256=digest(Path(__file__).read_bytes()))
    try:
        tree=ast.parse(text,filename=path,mode="exec")
        if sum(1 for _ in ast.walk(tree))>MAX_NODES:
            raise Unsupported("NODE_BUDGET")
    except SyntaxError:
        return dict(report,status="INVALID",reason="INVALID_SYNTAX")
    except (RecursionError,MemoryError,ValueError,Unsupported):
        return dict(report,status="UNSUPPORTED",reason="PARSER_OR_NODE_BUDGET")
    starts=[0]+[m.end() for m in re.finditer(b"\n",source)]
    checks=[]
    def span(node):
        start=starts[node.lineno-1]+node.col_offset
        end=starts[node.end_lineno-1]+node.end_col_offset
        if not 0<=start<end<=len(source):
            raise Unsupported("SOURCE_RANGE")
        return dict(startByte=start,endByte=end)
    def annotation(node):
        if isinstance(node,ast.Name) and node.id in SCALARS:
            return node.id
        raise Unsupported("ANNOTATION_NOT_CLOSED_SCALAR")
    def binding(name,env):
        if name in SCALARS or name in env:
            raise Unsupported("REDECLARED_OR_SHADOWED_NAME")
    def inferred(node,env,depth=0):
        if depth>32:
            raise Unsupported("EXPRESSION_DEPTH")
        if isinstance(node,ast.Constant) and type(node.value).__name__ in SCALARS:
            return type(node.value).__name__
        if isinstance(node,ast.Name) and node.id in env:
            return env[node.id]
        if isinstance(node,ast.UnaryOp) and isinstance(node.op,(ast.UAdd,ast.USub)):
            value=inferred(node.operand,env,depth+1)
            if value in NUMERIC:
                return "float" if value=="float" else "int"
        if isinstance(node,ast.BinOp):
            left=inferred(node.left,env,depth+1)
            right=inferred(node.right,env,depth+1)
            if isinstance(node.op,ast.Add) and left==right and left in ("str","bytes"):
                return left
            if left in NUMERIC and right in NUMERIC and isinstance(node.op,(ast.Add,ast.Sub,ast.Mult,ast.Div)):
                return "float" if "float" in (left,right) or isinstance(node.op,ast.Div) else "int"
        raise Unsupported("EXPRESSION_NOT_CLOSED_SCALAR")
    def record(node,declared,actual,role):
        if len(checks)>=MAX_CHECKS:
            raise Unsupported("CHECK_BUDGET")
        # PEP 484 numeric widening: bool is a subtype of int, integers are
        # accepted at float annotations; no dynamic coercion is attempted.
        compatible=declared==actual or declared=="int" and actual=="bool" or declared=="float" and actual in ("int","bool")
        checks.append(dict(role=role,declared=declared,inferred=actual,status="MATCH" if compatible else "MISMATCH",**span(node)))
    def assignment(node,env):
        if not isinstance(node,ast.AnnAssign) or not isinstance(node.target,ast.Name) or node.simple!=1 or node.value is None:
            raise Unsupported("STATEMENT_NOT_CLOSED_ANNOTATION")
        name=node.target.id
        binding(name,env)
        declared=annotation(node.annotation)
        actual=inferred(node.value,env)
        record(node.value,declared,actual,"ASSIGNMENT")
        env[name]=declared
    def function(node):
        if node.decorator_list or getattr(node,"type_params",[]) or node.args.posonlyargs or node.args.kwonlyargs or node.args.vararg or node.args.kwarg or node.args.defaults or node.args.kw_defaults:
            raise Unsupported("FUNCTION_SIGNATURE_NOT_CLOSED")
        env={}
        for arg in node.args.args:
            binding(arg.arg,env)
            env[arg.arg]=annotation(arg.annotation)
        declared=annotation(node.returns)
        if not node.body or not isinstance(node.body[-1],ast.Return) or node.body[-1].value is None:
            raise Unsupported("TERMINAL_RETURN_REQUIRED")
        for statement in node.body[:-1]:
            assignment(statement,env)
        value=node.body[-1].value
        record(value,declared,inferred(value,env),"RETURN")
    try:
        env={}
        functions=set()
        for node in tree.body:
            if isinstance(node,ast.FunctionDef):
                if node.name in functions or node.name in SCALARS or node.name in env:
                    raise Unsupported("REDECLARED_OR_SHADOWED_NAME")
                functions.add(node.name)
                function(node)
            else:
                if isinstance(node,ast.AnnAssign) and isinstance(node.target,ast.Name) and node.target.id in functions:
                    raise Unsupported("REDECLARED_OR_SHADOWED_NAME")
                assignment(node,env)
        if not checks:
            raise Unsupported("NO_CHECKABLE_ANNOTATIONS")
    except (Unsupported,RecursionError,MemoryError,IndexError) as exc:
        return dict(report,status="UNSUPPORTED",reason=str(exc) if isinstance(exc,Unsupported) else "ANALYSIS_BUDGET")
    return dict(report,status="TYPE_MISMATCH" if any(row["status"]=="MISMATCH" for row in checks) else "CHECKED",checks=checks,
                limitations=["Closed scalar annotation assignment and terminal-return checks only","No imports, calls, control flow, shadowed builtins, generics, class semantics or runtime evaluation"])

def main():
    if sys.implementation.name!="cpython" or sys.version_info[:3]!=VERSION:
        result=dict(base(),status="BLOCKED",reason="TOOLCHAIN_VERSION_MISMATCH")
    else:
        try:
            content=sys.stdin.buffer.read(MAX_REQUEST+1)
            if len(content)>MAX_REQUEST:
                raise ValueError("budget")
            result=analyze(json.loads(content.decode("utf-8")))
        except (ValueError,UnicodeError,RecursionError,MemoryError):
            result=dict(base(),status="BLOCKED",reason="INVALID_SOURCE_REQUEST")
    encoded=json.dumps(result,ensure_ascii=True,separators=(",",":")).encode()
    if len(encoded)>MAX_OUTPUT:
        encoded=json.dumps(dict(base(),status="UNSUPPORTED",reason="OUTPUT_BUDGET")).encode()
    sys.stdout.buffer.write(encoded+b"\n")

if __name__=="__main__":
    main()
