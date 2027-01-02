import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags}),good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const keys=new Set(['source','path','sourceSha256','revisionSha256','expectedToolchainSha256','signal']);
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Absolute enrolled artifact required');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>128*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const bytes of createReadStream(resolved)){size+=bytes.length;if(size>128*1024*1024)throw Error('Artifact budget');h.update(bytes);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','ctimeMs','mtimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
export async function registerOcamlClosedToolchain({signal}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Native tool unavailable');
 const compiler=await pin(process.env.TESTLAB_OCAML_BIN??'/usr/bin/ocamlc');
 const query=async args=>{const r=await runBoundedProcess({binary:compiler.path,args,signal,timeoutMs:5000,outputLimit:8192});if(!good(r))throw Error('Native tool query');return r.output.trim();};
 const version=await query(['-version']);
 if(!/^(?:4\.1[234]|5\.[0-4])\.\d+$/.test(version))throw Error('Native compiler version');
 const library=await realpath(process.env.TESTLAB_OCAML_STDLIB??await query(['-where']));
 const stdlib=await pin(join(library,'stdlib.cmi'));
 const identity={schemaVersion:1,compiler,stdlib,library,version};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
function admit(source){
 const rows=source.split('\n'),starts=[0];for(let i=0;i<rows.length-1;i++)starts.push(starts[i]+rows[i].length+1);
 if(rows.at(-1)==='')rows.pop();
 if(!rows.length||rows.length>128||rows.some(r=>r.length>160||!r.trim()))return null;
 const declared=[],references=[],functions=new Map(),operators=[];
 const range=(line,a,b)=>({path:'fixture.ml',startByte:starts[line]+a,endByte:starts[line]+b});
 const add=(kind,name,line,a,b,extra={})=>{
  if(declared.length>=128||['let','in','int','true','false','rec','fun'].includes(name))throw Error('Declaration budget or reserved name');
  const r=range(line,a,b),d={id:'fixture.ml:'+r.startByte+':'+r.endByte,kind,name,range:r,...extra};declared.push(d);return d;
 };
 const atom=(raw,offset,line,scope)=>{
  if(/^(?:\d{1,6}|"bad")$/.test(raw))return;
  const target=scope.get(raw);if(!target||target.kind==='FUNCTION')throw Error('Unknown scalar');
  references.push({targetId:target.id,kind:'VALUE',range:range(line,offset,offset+raw.length),name:raw});
 };
 const expr=(raw,offset,line,scope)=>{
  const binary=/^([a-z][a-z0-9_]*|\d{1,6}|"bad") ([+-]) ([a-z][a-z0-9_]*|\d{1,6}|"bad")$/d.exec(raw);
  if(binary){for(const group of [1,3])atom(binary[group],offset+binary.indices[group][0],line,scope);operators.push({name:binary[2],range:range(line,offset+binary.indices[2][0],offset+binary.indices[2][1])});return;}
  const call=/^([a-z][a-z0-9_]*)((?: (?:[a-z][a-z0-9_]*|\d{1,6}|"bad"))+)$/d.exec(raw);
  if(call){const f=functions.get(call[1]),parts=[...call[2].matchAll(/[^ ]+/g)];if(!f||f.arity!==parts.length)throw Error('Unknown call or arity');
   references.push({targetId:f.id,kind:'CALL',name:f.name,range:range(line,offset,offset+f.name.length)});
   for(const a of parts)atom(a[0],offset+call.indices[2][0]+a.index,line,scope);return;}
  atom(raw,offset,line,scope);
 };
 try{
  for(let i=0;i<rows.length;){
   const m=/^let ([a-z][a-z0-9_]*)((?: \([a-z][a-z0-9_]* : int\)){1,4}) =(?: (.+))?$/d.exec(rows[i]);
   if(!m||functions.has(m[1]))return null;
   const params=[...m[2].matchAll(/\(([a-z][a-z0-9_]*) : int\)/dg)],f=add('FUNCTION',m[1],i,...m.indices[1],{arity:params.length});
   const scope=new Map();
   for(const p of params){
    if(scope.has(p[1])||functions.has(p[1])||p[1]===f.name)return null;
    const a=m.indices[2][0]+p.indices[1][0],b=m.indices[2][0]+p.indices[1][1];
    scope.set(p[1],add('PARAMETER',p[1],i,a,b,{declaredType:'int'}));
   }
   if(m[3]){expr(m[3],m.indices[3][0],i,scope);i++;}
   else{
    i++;
    for(;i<rows.length;){
     const local=/^  let ([a-z][a-z0-9_]*) = (.+) in$/d.exec(rows[i]);if(!local)break;
     if(scope.has(local[1])||functions.has(local[1])||local[1]===f.name)return null;
     expr(local[2],local.indices[2][0],i,scope);
     scope.set(local[1],add('LOCAL',local[1],i,...local.indices[1]));i++;
    }
    const last=/^  (.+)$/d.exec(rows[i]??'');if(!last)return null;
    expr(last[1],last.indices[1][0],i,scope);i++;
   }
   functions.set(f.name,f);
  }
  if(!functions.size||references.length>256||operators.length>128)return null;
  return {rows,starts,declared,references,functions,operators};
 }catch{return null;}
}
function observe(raw,a,source){
 const nativeDecl=new Map(),nativeRef=[],nativeOps=[],signatures=new Map(),stack=[];
 const span=m=>{
  const first=Number(m[2]),base=Number(m[3]),col=Number(m[4]),last=Number(m[5]),endBase=Number(m[6]),endCol=Number(m[7]);
  if(first<1||last<first||last>a.rows.length||base!==a.starts[first-1]||endBase!==a.starts[last-1]||col<0||endCol<0||col>a.rows[first-1].length||endCol>a.rows[last-1].length||base+col>endBase+endCol)throw Error('Native range invalid');
  return {path:'fixture.ml',startByte:base+col,endByte:endBase+endCol};
 };
 const nearest=kind=>[...stack].reverse().find(x=>x.kind===kind)?.range;
 const same=(x,y)=>x?.startByte===y?.startByte&&x?.endByte===y?.endByte;
 for(const line of raw.split('\n')){
  const val=/^val ([a-z][a-z0-9_]*) : (int(?: -> int)+)$/.exec(line);
  if(val){if(signatures.has(val[1]))throw Error('Duplicate native signature');signatures.set(val[1],val[2]);continue;}
  const indent=line.length-line.trimStart().length;
  while(stack.length&&stack.at(-1).indent>=indent)stack.pop();
  const loc=/^\s*(pattern|expression) \(fixture\.ml\[(\d+),(\d+)\+(\d+)\]\.\.fixture\.ml\[(\d+),(\d+)\+(\d+)\]\)(?: ghost)?\s*$/.exec(line);
  if(loc){stack.push({kind:loc[1],indent,range:span(loc)});continue;}
  const decl=/^\s*Tpat_(?:var|alias) "([a-z][a-z0-9_]*)\/(\d+)"\s*$/.exec(line);
  if(decl){
   const r=nearest('pattern'),expected=a.declared.find(d=>d.name===decl[1]&&same(d.range,r));
   if(!expected||nativeDecl.has(decl[1]+'/'+decl[2])||[...nativeDecl.values()].some(d=>d.id===expected.id)||source.slice(r.startByte,r.endByte)!==decl[1])throw Error('Native declaration mismatch');
   nativeDecl.set(decl[1]+'/'+decl[2],expected);continue;
  }
  const ref=/^\s*Texp_ident "([^"]+)"\s*$/.exec(line);
  if(ref){
   const r=nearest('expression');if(!r)throw Error('Native reference range missing');
   const op=/^Stdlib!?\.([+-])$/.exec(ref[1]);
   if(op){const expected=a.operators.find(x=>x.name===op[1]&&same(x.range,r));if(!expected||nativeOps.some(x=>same(x.range,r)))throw Error('Operator mismatch');nativeOps.push(expected);continue;}
   const target=nativeDecl.get(ref[1]),expected=a.references.find(e=>e.targetId===target?.id&&same(e.range,r));
   if(!expected||nativeRef.some(x=>same(x.range,r))||source.slice(r.startByte,r.endByte)!==expected.name)throw Error('Native binding mismatch');
   nativeRef.push(expected);
  }
 }
 if(nativeDecl.size!==a.declared.length||nativeRef.length!==a.references.length||nativeOps.length!==a.operators.length||signatures.size!==a.functions.size)throw Error('Incomplete native observations');
 const declarations=a.declared.map(d=>{
  if(d.kind!=='FUNCTION')return d;
  const signature=signatures.get(d.name);if(signature!==Array(d.arity+1).fill('int').join(' -> '))throw Error('Unsupported native signature');
  return {...d,nativeSignature:signature};
 });
 return {declarations, references:nativeRef.sort((x,y)=>x.range.startByte-y.range.startByte),operators:nativeOps.sort((x,y)=>x.range.startByte-y.range.startByte)};
}
function diagnose(raw,source){
 const rows=source.split('\n'),diagnostics=[];
 for(const m of raw.matchAll(/File "fixture\.ml", line (\d+), characters (\d+)-(\d+):\s*([\s\S]*?)(?=\nFile "|$)/g)){
  const line=Number(m[1]),startColumn=Number(m[2]),endColumn=Number(m[3]),message=m[4].trim();
  if(line<1||line>rows.length||startColumn<0||endColumn<=startColumn||endColumn>rows[line-1].length||!message.includes('Error:')||message.length>2048)continue;
  diagnostics.push({path:'fixture.ml',line,startColumn,endColumn,message});
 }
 if(!diagnostics.length||diagnostics.length>32)throw Error('Rejection unconfirmed');return diagnostics;
}
export async function observeClosedOcamlTypedtree(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||input.path!=='fixture.ml'||typeof input.source!=='string'||input.source.length<1||input.source.length>4096||!/^([\x0a\x20-\x7e])*$/.test(input.source)||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input,a=admit(source);
 if(!a)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerOcamlClosedToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const args=['-nostdlib','-I',tool.library,'-dtypedtree','-i',path],scope={path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify(args))};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-ocaml-closed-'));
 try{
  await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const r=await runBoundedProcess({binary:tool.compiler.path,args,cwd,signal,timeoutMs:15000,outputLimit:524288});
  if(signal?.aborted)return blocked('CANCELLED');
  if(hash(await readFile(join(cwd,path)))!==sourceSha256||(await registerOcamlClosedToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  if(r.status==='COMMAND_FAILED'&&r.exitCode!==null&&r.exitCode!==0&&r.terminationConfirmed&&!r.outputTruncated)return {status:'COMPILER_REJECTED',scope,diagnostics:diagnose(r.output,source),...flags};
  if(!good(r))return blocked('ANALYSIS_UNCONFIRMED');
  const observation=observe(r.output,a,source);
  return {status:'TYPED_BINDINGS_OBSERVED',scope,observation,observationSha256:hash(JSON.stringify(observation)),...flags,limitations:['Actual native OCaml typedtree stamped symbols and native top-level inferred integer function signatures, exact source ranges; local types not independently extracted','No recursive functions, arbitrary modules, execution, build, or universal language proof']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
