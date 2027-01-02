import {createHash} from 'node:crypto';
import {lstat,mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname,join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
import {registerSpecializedRuntime} from './registered-specialized-runtime.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const keys=new Set(['path','source','sourceSha256','revisionSha256','expectedToolchainSha256','signal']);
const types=new Set(['i32','i64']);
const identifiers=/^[A-Za-z_][A-Za-z0-9_]*$/;
const reserved=new Set(['export','noinline','fn','const','return','i32','i64']);
export async function registerZigClosedToolchain({signal,zigPath}={}){
 const enrolled=await registerSpecializedRuntime('zig',{signal,zigPath});
 const tool=enrolled.components.find(c=>c.role==='launcher');
 const root=dirname(tool.path),headers=[];
 for(const relative of ['lib/std/std.zig','lib/std/builtin.zig','lib/compiler_rt.zig']){
  const p=join(root,relative),s=await lstat(p);if(!s.isFile()||s.size>2*1024*1024)throw Error('Library artifact budget');
  headers.push({relative,sha256:hash(await readFile(p))});
 }
 const identity={schemaVersion:1,tool,enrolledToolchainSha256:enrolled.toolchainSha256,version:enrolled.version,headers};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
// Strict source grammar admits only explicitly typed scalar functions,
// immutable locals, arithmetic and calls to other declared functions.
// No @builtins, compile-time operations, imports, loops, pointers or external input.
function admit(source){
 if(!/^[A-Za-z0-9_\s(){}:;,=+\-*/%]+$/.test(source)||/\/\/|\/\*/.test(source))return null;
 const tokens=[...source.matchAll(/[A-Za-z_][A-Za-z0-9_]*|\d+|[^\s]/g)].map(m=>({text:m[0],offset:m.index}));
 if(!tokens.length||tokens.length>2048)return null;
 let at=0,depth=0;const functions=[];
 const peek=()=>tokens[at]?.text;
 const take=s=>{if(peek()!==s)throw Error('Source grammar');return tokens[at++];};
 const name=()=>{const t=tokens[at++];if(!t||!identifiers.test(t.text)||reserved.has(t.text))throw Error('Identifier');return t;};
 const scalar=()=>{const t=tokens[at++];if(!types.has(t?.text))throw Error('Scalar');return t.text;};
 const line=offset=>source.slice(0,offset).split('\n').length;
 function factor(fn){
  if(++depth>32)throw Error('Depth');
  try{
   if(peek()==='('){take('(');expression(fn);take(')');return;}
   if(peek()==='-'){take('-');factor(fn);return;}
   if(/^\d+$/.test(peek()??'')){if(tokens[at++].text.length>18)throw Error('Numeric budget');return;}
   const n=name();
   if(peek()==='('){
    take('(');let count=0;
    if(peek()!==')'){expression(fn);count++;while(peek()===','){take(',');expression(fn);count++;if(count>16)throw Error('Arity');}}
    take(')');fn.calls.push({name:n.text,count});
   }else if(![...fn.parameters,...fn.locals].some(v=>v.name===n.text))throw Error('Unbound value');
  }finally{depth--;}
 }
 function expression(fn){factor(fn);while(['+','-','*','/','%'].includes(peek())){at++;factor(fn);}}
 try{
  while(at<tokens.length){
   const modifier=peek();if(!['export','noinline'].includes(modifier))return null;at++;
   const start=take('fn'),n=name(),f={name:n.text,modifier,line:line(start.offset),parameters:[],locals:[],calls:[]};
   if(functions.some(x=>x.name===f.name)||functions.length>=32)return null;
   take('(');
   if(peek()!==')'){
    do{if(f.parameters.length)take(',');const p=name();take(':');const t=scalar();if(f.parameters.some(v=>v.name===p.text)||f.parameters.length>=16)throw Error('Parameter');f.parameters.push({name:p.text,type:t});}while(peek()===',');
   }
   take(')');f.returnType=scalar();take('{');
   while(peek()==='const'){
    take('const');const local=name();take(':');const t=scalar();take('=');expression(f);take(';');
    if([...f.parameters,...f.locals].some(v=>v.name===local.text)||f.locals.length>=32)throw Error('Local');
    f.locals.push({name:local.text,type:t});
   }
   take('return');expression(f);take(';');take('}');functions.push(f);
  }
  if(!functions.some(f=>f.modifier==='export'))return null;
  if(functions.some(f=>f.calls.some(c=>!functions.some(t=>t.name===c.name&&t.parameters.length===c.count)||c.name===f.name)))return null;
  // Forbid recursive call cycles at admission, not during compile.
  const visiting=new Set(),done=new Set();
  function acyclic(f){if(visiting.has(f.name))return false;if(done.has(f.name))return true;visiting.add(f.name);for(const c of f.calls)if(!acyclic(functions.find(x=>x.name===c.name)))return false;visiting.delete(f.name);done.add(f.name);return true;}
  if(!functions.every(acyclic))return null;
  return functions;
 }catch{return null;}
}
function parseIr(raw,admitted,source,cwd){
 const fnSource=new Map(admitted.map(f=>[f.name,f])),lines=raw.split('\n'),metadata=new Map(),functions=[],locals=[],calls=[];
 for(const line of lines){const m=/^!(\d+) = (.+)$/.exec(line);if(m)metadata.set(m[1],m[2]);}
 const triple=/^target triple = "([^"]+)"$/m.exec(raw)?.[1];
 if(!triple||!triple.startsWith("x86_64-unknown-linux"))throw Error("Unexpected native target");
 const fileMeta=[...metadata.values()].filter(v=>v.startsWith('!DIFile(filename: "fixture.zig", directory: "'+cwd+'")'));
 if(fileMeta.length!==1)throw Error('Source debug inventory');
 const sourceRows=source.split('\n');
 const debugScopes=new Map();let current=null;
 const validType=t=>types.has(t);
 const params=text=>text.trim()?text.split(', ').map(p=>{const m=/^(i32|i64)(?:\s|$)/.exec(p);if(!m)throw Error('Unsupported ABI');return m[1];}):[];
 let incomplete=false;
 for(const line of lines){
  if(line.startsWith('define ')){
   const m=/\b(i32|i64) @([A-Za-z_][A-Za-z0-9_.]*)\(([^()]*)\).* !dbg !(\d+) \{$/.exec(line);
   if(!m)throw Error('Unknown LLVM definition');
   const name=m[2].split('.').at(-1),f=fnSource.get(name),parameters=params(m[3]);
   if(!f||functions.some(x=>x.name===name)||f.returnType!==m[1]||JSON.stringify(parameters)!==JSON.stringify(f.parameters.map(p=>p.type)))throw Error('Function ABI mismatch');
   const debug=metadata.get(m[4]),d=/^distinct !DISubprogram\(name: "([^"]+)", linkageName: "fixture\.[^"]+", scope: !(\d+), file: !(\d+), line: (\d+),/.exec(debug??'');
   if(!d||d[1]!==name||Number(d[4])!==f.line||!metadata.get(d[3])?.startsWith('!DIFile(filename: "fixture.zig", directory: "'+cwd+'")'))throw Error('Unbound compiler declaration');
   current={name,returnType:m[1],parameterTypes:parameters,line:Number(d[4]),debugId:m[4]};functions.push(current);debugScopes.set(m[4],name);continue;
  }
  if(line==='}'){current=null;continue;}
  if(current&&/\bcall\b/.test(line)){
   const m=/\bcall (?:fastcc )?(i32|i64) @([A-Za-z_][A-Za-z0-9_.]*)\(([^()]*)\).* !dbg !(\d+)/.exec(line);
   if(!m)throw Error('Unresolved LLVM call');
   const target=m[2].split('.').at(-1),f=fnSource.get(target),p=params(m[3]);
   if(!f||f.returnType!==m[1]||JSON.stringify(f.parameters.map(x=>x.type))!==JSON.stringify(p)||
      !fnSource.get(current.name).calls.some(c=>c.name===target))throw Error('Unbound LLVM call');
   const loc=/^!DILocation\(line: (\d+), column: (\d+), scope: !(\d+)\)/.exec(metadata.get(m[4])??'');
   if(!loc||loc[3]!==current.debugId)throw Error('Unbound call location');
   const ln=Number(loc[1]),col=Number(loc[2]);if(ln<1||ln>sourceRows.length||col<1||col>sourceRows[ln-1].length)throw Error('Invalid call location');
   calls.push({caller:current.name,target,returnType:m[1],parameterTypes:p,line:ln,column:col});
  }
 }
 for(const value of metadata.values()){
  const loc=/^!DILocalVariable\(name: "([A-Za-z_][A-Za-z0-9_]*)", (?:arg: (\d+), )?scope: !(\d+), file: !(\d+), line: (\d+), type: !(\d+)\)/.exec(value);
  if(!loc||!debugScopes.has(loc[3]))continue;
  const functionName=debugScopes.get(loc[3]),sourceFn=fnSource.get(functionName),decl=(loc[2]?sourceFn.parameters:sourceFn.locals).find(x=>x.name===loc[1]);
  const typ=/^!DIBasicType\(name: "(i32|i64)", size: (32|64), encoding: DW_ATE_signed\)/.exec(metadata.get(loc[6])??'');
  if(!decl||!typ||typ[1]!==decl.type||!validType(typ[1])||Number(typ[2])!==Number(typ[1].slice(1))||
    !metadata.get(loc[4])?.startsWith('!DIFile(filename: "fixture.zig", directory: "'+cwd+'")'))throw Error('Unbound local debug evidence');
  const ln=Number(loc[5]);if(ln<1||ln>sourceRows.length)throw Error('Invalid declaration line');
  if(!loc[2])locals.push({function:functionName,name:loc[1],type:typ[1],line:ln});
 }
 if(!functions.length)throw Error('No compiler definitions');
 for(const f of admitted){
  if(!functions.some(x=>x.name===f.name)||f.calls.some(c=>!calls.some(x=>x.caller===f.name&&x.target===c.name))||f.locals.some(l=>!locals.some(x=>x.function===f.name&&x.name===l.name)))incomplete=true;
 }
 return {status:incomplete?'IR_PARTIAL':'IR_OBSERVED',targetTriple:triple,functions:functions.map(({debugId,...f})=>f),locals,calls};
}
function diagnostics(output,path,source){
 const rows=source.split('\n'),result=[];
 for(const line of output.split('\n')){
  const m=/^fixture\.zig:(\d+):(\d+): error: (.+)$/.exec(line);
  if(!m)continue;
  const ln=Number(m[1]),col=Number(m[2]);if(ln<1||ln>rows.length||col<1||col>rows[ln-1].length+1||m[3].length>1024)throw Error('Diagnostic location');
  result.push({path,line:ln,column:col,message:m[3]});
 }
 if(!result.length||result.length>64)throw Error('Unconfirmed compiler rejection');
 return result;
}
export async function observeClosedZigIr(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||input.path!=='fixture.zig'||typeof input.source!=='string'||input.source.length<1||input.source.length>8192||
    !/^[\x0a\x20-\x7e]*$/.test(input.source)||typeof input.sourceSha256!=='string'||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input,admitted=admit(source);
 if(!admitted)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerZigClosedToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const args=['build-obj',path,'-target','x86_64-linux-gnu','-O','ReleaseFast','-fno-emit-bin','-femit-llvm-ir=fixture.ll','--cache-dir','cache','--global-cache-dir','global-cache'];
 const scope={revisionSha256,path,sourceSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify(args))};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-zig-closed-ir-'));
 try{
  await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const r=await runBoundedProcess({binary:tool.tool.path,args,cwd,signal,timeoutMs:20000,outputLimit:65536});
  if(signal?.aborted)return blocked('CANCELLED');
  if(hash(await readFile(join(cwd,path)))!==sourceSha256||(await registerZigClosedToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  if(r.status==='COMMAND_FAILED'&&r.exitCode===1&&r.terminationConfirmed&&!r.outputTruncated)return {status:'COMPILER_REJECTED',scope,diagnostics:diagnostics(r.output,path,source),...flags};
  if(!good(r))return blocked('COMPILER_UNCONFIRMED');
  const artifact=join(cwd,'fixture.ll'),stat=await lstat(artifact);if(!stat.isFile()||stat.size<1||stat.size>262144)return blocked('IR_BUDGET');
  const raw=await readFile(artifact,'utf8'),observation=parseIr(raw,admitted,source,cwd);
  return {status:observation.status,scope,observation,normalizedIrSha256:hash(raw.replaceAll(cwd,'<submitted>').replace(/(<submitted>\/global-cache\/b\/)[a-f0-9]{32}(?=")/g,'$1<generated-cache>')),observationSha256:hash(JSON.stringify(observation)),...flags,
   limitations:['Actual LLVM scalar ABI, direct call and debug local observations; optimized-away portions remain partial, no source AST span or runtime proof','Explicit closed grammar forbids imports and compile-time constructs; no object or customer execution']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
