"""Bounded CPython AST/symbol-table inspection, never evaluate submitted code."""
import ast, base64, hashlib, json, re, symtable, sys
from pathlib import Path
SHA=re.compile(r"^[a-f0-9]{64}$")
ID=re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
FLAGS={"executed":False,"executedCustomerSource":False,"productionReady":False,"deploymentAuthorized":False,"proof":"NOT_A_PROOF"}
def digest(b):return hashlib.sha256(b).hexdigest()
def block(reason):return {"status":"BLOCKED","reason":reason,"flows":[],**FLAGS}
def analyze(req):
 try:
  if not isinstance(req,dict) or set(req)!={"path","sourceBase64","sourceSha256","revisionSha256","policy"}:return block("INVALID_SOURCE_REQUEST")
  path=req["path"]
  if not isinstance(path,str) or not re.fullmatch(r"(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\.py",path) or not all(isinstance(req[k],str) and SHA.fullmatch(req[k]) for k in ("sourceSha256","revisionSha256")):return block("INVALID_SOURCE_REQUEST")
  if not isinstance(req["sourceBase64"],str) or len(req["sourceBase64"])>48000:return block("SOURCE_BUDGET")
  raw=base64.b64decode(req["sourceBase64"],validate=True);source=raw.decode("utf-8")
  if len(raw)>32768 or digest(raw)!=req["sourceSha256"] or b"\r" in raw:return block("SOURCE_IDENTITY_MISMATCH")
  p=req["policy"]
  if not isinstance(p,dict) or set(p)!={"entryFunction","sensitiveParameters","sinks"} or not isinstance(p["entryFunction"],str) or not ID.fullmatch(p["entryFunction"]) or not isinstance(p["sensitiveParameters"],list) or not 1<=len(p["sensitiveParameters"])<=16 or any(type(n) is not int or not 0<=n<=15 for n in p["sensitiveParameters"]) or len(set(p["sensitiveParameters"]))!=len(p["sensitiveParameters"]) or not isinstance(p["sinks"],list) or not 1<=len(p["sinks"])<=16:return block("UNREGISTERED_POLICY")
  sinks={}
  for s in p["sinks"]:
   if not isinstance(s,dict) or set(s)!={"function","authorized"} or not isinstance(s["function"],str) or not ID.fullmatch(s["function"]) or s["function"] in sinks or s["function"]==p["entryFunction"] or not (type(s["authorized"]) is bool or s["authorized"]=="UNKNOWN"):return block("UNREGISTERED_POLICY")
   sinks[s["function"]]=s["authorized"]
  try:
   tree=ast.parse(source,filename=path);symbol_tree=symtable.symtable(source,path,"exec")
  except (SyntaxError,ValueError):return {"status":"COMPILER_REJECTED","flows":[],**FLAGS}
  if sum(1 for _ in ast.walk(tree))>2048 or not tree.body or any(not isinstance(n,ast.FunctionDef) for n in tree.body):return block("OUTSIDE_CLOSED_SOURCE")
  functions={};tables={}
  for t in symbol_tree.get_children():
   if t.get_name() in tables or t.get_type()!="function" or t.get_children():return block("NESTED_OR_AMBIGUOUS_FUNCTION")
   tables[t.get_name()]=t
  for fn in tree.body:
   args=fn.args
   if fn.name in functions or fn.name not in tables or fn.decorator_list or args.posonlyargs or args.kwonlyargs or args.vararg or args.kwarg or args.defaults or len(args.args)>16:return block("UNSUPPORTED_FUNCTION_PROFILE")
   functions[fn.name]=fn
  entry=functions.get(p["entryFunction"])
  if entry is None or any(i>=len(entry.args.args) for i in p["sensitiveParameters"]) or any(name not in functions or not functions[name].args.args for name in sinks):return block("ENTRY_OR_SINK_NOT_DECLARED")
  lines=raw.splitlines(keepends=True);starts=[0]
  for line in lines:starts.append(starts[-1]+len(line))
  def span(n):
   return {"path":path,"startByte":starts[n.lineno-1]+n.col_offset,"endByte":starts[n.end_lineno-1]+n.end_col_offset}
  def val(label,trail=None):return (label,trail or [])
  def add(v,n):return (v[0],(v[1]+[span(n)])[-32:])
  def join(a,b):return val("SENSITIVE" if "SENSITIVE" in (a[0],b[0]) else "UNRESOLVED" if "UNRESOLVED" in (a[0],b[0]) else "PUBLIC",a[1]+b[1])
  flows=[];unresolved=[];steps=0
  def unknown(n,reason):
   if len(unresolved)>=64:raise ValueError("budget")
   unresolved.append({"reason":reason,"range":span(n)});return val("UNRESOLVED",[span(n)])
  def run(fn,args,active):
   if fn.name in active or len(active)>=8:return unknown(fn,"RECURSION_OR_DEPTH_LIMIT")
   if len(args)!=len(fn.args.args):return unknown(fn,"ARGUMENT_COUNT_UNRESOLVED")
   table=tables[fn.name];values={}
   for i,a in enumerate(fn.args.args):
    if not table.lookup(a.arg).is_parameter():return unknown(a,"PARAMETER_NOT_BOUND")
    values[a.arg]=add(args[i],a)
   def expr(n):
    nonlocal steps
    steps+=1
    if steps>8192:raise ValueError("budget")
    if isinstance(n,ast.Constant) and type(n.value) in (str,int,float,bool,type(None)):return val("PUBLIC",[span(n)])
    if isinstance(n,ast.Name):
     try:symbol=table.lookup(n.id)
     except KeyError:return unknown(n,"UNBOUND_VALUE")
     if not symbol.is_local() or n.id not in values:return unknown(n,"UNBOUND_OR_EXTERNAL_VALUE")
     return add(values[n.id],n)
    if isinstance(n,ast.BinOp) and isinstance(n.op,ast.Add):return add(join(expr(n.left),expr(n.right)),n)
    if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and not n.keywords:
     name=n.func.id;target=functions.get(name)
     try:bound=table.lookup(name)
     except KeyError:return unknown(n,"CALL_TARGET_UNRESOLVED")
     if target is None or not bound.is_global() or bound.is_local():return unknown(n,"CALL_TARGET_UNRESOLVED")
     params=[expr(v) for v in n.args]
     if len(params)!=len(target.args.args):return unknown(n,"ARGUMENT_COUNT_UNRESOLVED")
     if name in sinks:
      if len(flows)+len(params)>128:raise ValueError("budget")
      authorized=sinks[name]
      for i,v in enumerate(params):
       label=v[0];classification="UNRESOLVED" if label=="UNRESOLVED" else "PUBLIC" if label=="PUBLIC" else "AUTHORIZED" if authorized is True else "LEAK" if authorized is False else "UNRESOLVED"
       flows.append({"sink":name,"argumentIndex":i,"origin":label,"classification":classification,"authorization":authorized,"callRange":span(n),"argumentRange":span(n.args[i]),"sinkDeclarationRange":span(target),"trail":v[1]})
      return val("UNRESOLVED",[span(n)])
     return add(run(target,params,active+[fn.name]),n)
    return unknown(n,"EXPRESSION_OUTSIDE_CLOSED_FLOW")
   for stmt in fn.body:
    if isinstance(stmt,ast.Assign) and len(stmt.targets)==1 and isinstance(stmt.targets[0],ast.Name):
     target=stmt.targets[0]
     if target.id in values or not table.lookup(target.id).is_local():return unknown(stmt,"MUTATION_OR_AMBIGUOUS_BINDING")
     values[target.id]=add(expr(stmt.value),target)
    elif isinstance(stmt,ast.Expr) and isinstance(stmt.value,ast.Call):expr(stmt.value)
    elif isinstance(stmt,ast.Return):return expr(stmt.value) if stmt.value is not None else val("PUBLIC")
    elif isinstance(stmt,ast.Pass):continue
    else:return unknown(stmt,"CONTROL_FLOW_OR_MUTATION_UNASSESSED")
   return val("PUBLIC")
  args=[val("SENSITIVE" if i in p["sensitiveParameters"] else "PUBLIC",[span(a)]) for i,a in enumerate(entry.args.args)]
  run(entry,args,[])
  counts={k:0 for k in ("LEAK","AUTHORIZED","PUBLIC","UNRESOLVED")}
  for f in flows:counts[f["classification"]]+=1
  status="LEAK_OBSERVED" if counts["LEAK"] else "PARTIAL_FLOW" if unresolved or counts["UNRESOLVED"] or not flows else "SCOPED_FLOW_RECORDED"
  return {"status":status,"scope":{"path":path,"sourceSha256":req["sourceSha256"],"revisionSha256":req["revisionSha256"],"policySha256":digest(json.dumps(p,sort_keys=True,separators=(",",":")).encode()),"analyzerSha256":digest(Path(__file__).read_bytes()),"languageVersion":".".join(map(str,sys.version_info[:3]))},"flows":flows,"counts":counts,"unresolved":unresolved,**FLAGS}
 except (ValueError,TypeError,KeyError,UnicodeError,RecursionError,OverflowError,MemoryError):return block("FLOW_ANALYSIS_UNCONFIRMED")
def main():
 if sys.implementation.name!="cpython" or sys.version_info[:3]!=(3,12,8):
  result=block("TOOLCHAIN_VERSION_MISMATCH")
 else:
  try:
   data=sys.stdin.buffer.read(100001);result=analyze(json.loads(data.decode("utf-8"))) if len(data)<=100000 else block("SOURCE_BUDGET")
  except (ValueError,UnicodeError):result=block("INVALID_SOURCE_REQUEST")
 encoded=json.dumps(result,separators=(",",":")).encode()
 print(encoded.decode() if len(encoded)<=200000 else json.dumps(block("OUTPUT_BUDGET")))
if __name__=="__main__":main()
