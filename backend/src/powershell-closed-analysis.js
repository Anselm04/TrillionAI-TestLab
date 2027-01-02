import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const keys=new Set(['source','path','sourceSha256','revisionSha256','expectedToolchainSha256','signal']);
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags}),good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const helper=fileURLToPath(new URL('../tools/powershell-closed-analysis.ps1',import.meta.url));
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Unenrolled artifact');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>256*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const bytes of createReadStream(resolved)){size+=bytes.length;if(size>256*1024*1024)throw Error('Artifact budget');h.update(bytes);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','ctimeMs','mtimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
const run=(binary,args,cwd,signal,outputLimit=262144)=>runBoundedProcess({binary:'/usr/bin/env',args:['HOME='+cwd,'XDG_CACHE_HOME='+join(cwd,'cache'),'XDG_CONFIG_HOME='+join(cwd,'config'),'XDG_DATA_HOME='+join(cwd,'data'),'POWERSHELL_TELEMETRY_OPTOUT=1',binary,'-NoLogo','-NoProfile','-NonInteractive',...args],cwd,signal,timeoutMs:20000,outputLimit});
export async function registerPowerShellClosedToolchain({signal}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Native unavailable');
 const launcher=await pin(process.env.TESTLAB_PWSH_BIN??'/usr/bin/pwsh'),worker=await pin(helper);
 const cwd=await mkdtemp(join(tmpdir(),'testlab-pwsh-enrol-'));
 try{
  const q=await run(launcher.path,['-Command','$PSVersionTable.PSVersion.ToString();$PSHOME;[System.Management.Automation.Language.Parser].Assembly.Location'],cwd,signal,8192);
  if(!good(q))throw Error('Native query failed');
  const [version,home,assembly]=q.output.trim().split('\n');
  if(!/^7\.[456]\.\d+$/.test(version)||!isAbsolute(home)||!isAbsolute(assembly))throw Error('Native version');
  const artifacts=await Promise.all([assembly,join(home,'libcoreclr.so')].map(pin));
  const identity={schemaVersion:1,launcher,worker,artifacts,version};
  return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
 }finally{await rm(cwd,{recursive:true,force:true});}
}
function admit(source){
 const rows=source.split('\n'),starts=[0];for(let i=0;i<rows.length-1;i++)starts.push(starts[i]+rows[i].length+1);
 if(rows.at(-1)==='')rows.pop();if(rows.length<4||rows.length>80||rows.some(r=>r.length>180||!r.trim()))return null;
 const declared=[],refs=[],binaries=[],functions=new Map();let parserProbe=false;
 const range=(line,a,b)=>({path:'fixture.ps1',startByte:starts[line]+a,endByte:starts[line]+b});
 const add=(kind,name,line,a,b,owner,extra={})=>{
  if(declared.length>=128||['args','input','this','pscmdlet','psboundparameters','myinvocation','psscriptroot','pscommandpath','error','home','profile'].includes(name.toLowerCase()))throw Error('Reserved variable');
  const r=range(line,a,b),d={id:'fixture.ps1:'+r.startByte+':'+r.endByte,kind,name,owner,range:r,...extra};declared.push(d);return d;
 };
 const variable=(raw,offset,line,scope,owner)=>{
  if(/^\d{1,6}$/.test(raw))return;
  if(!/^\$[a-z][a-z0-9]*$/.test(raw))throw Error('Outside variable');
  const name=raw.slice(1);
  refs.push({kind:'REFERENCE',name,owner,targetId:scope.get(name)?.id??null,range:range(line,offset,offset+raw.length)});
 };
 const arithmetic=(raw,offset,line,scope,owner)=>{
  const m=/^(\$[a-z][a-z0-9]*|\d{1,6}) ([+-]) (\$[a-z][a-z0-9]*|\d{1,6})$/d.exec(raw);
  if(!m){
   if(/^\$[a-z][a-z0-9]* [+-]$/.test(raw)){parserProbe=true;return;}
   throw Error('Expression shape');
  }
  for(const g of [1,3])variable(m[g],offset+m.indices[g][0],line,scope,owner);
  binaries.push({kind:'BINARY',name:m[2]==='+'?'Plus':'Minus',owner,range:range(line,offset,offset+raw.length)});
 };
 try{
  for(let i=0;i<rows.length;){
   const top=/^function ([A-Z][a-zA-Z0-9]*-[A-Z][a-zA-Z0-9]*) \{$/d.exec(rows[i]);
   const param=/^    param\((\[int\]\$[a-z][a-z0-9]*(?:, \[int\]\$[a-z][a-z0-9]*){0,3})\)$/d.exec(rows[i+1]??'');
   if(!top||!param||functions.has(top[1].toLowerCase()))return null;
   const owner=top[1],pnames=[...param[1].matchAll(/\[int\](\$[a-z][a-z0-9]*)/dg)],f=add('FUNCTION',owner,i,...top.indices[1],owner,{arity:pnames.length,bodyStart:starts[i]});
   const scope=new Map();
   for(const p of pnames){const n=p[1].slice(1),offset=param.indices[1][0]+p.indices[1][0];if(scope.has(n))return null;scope.set(n,add('PARAMETER',n,i+1,offset,offset+p[1].length,owner,{declaredType:'System.Int32'}));}
   i+=2;
   const local=/^    \[int\](\$[a-z][a-z0-9]*) = ([A-Z][a-zA-Z0-9]*-[A-Z][a-zA-Z0-9]*)((?: \$[a-z][a-z0-9]*){1,4})$/d.exec(rows[i]??'');
   if(local){
    const name=local[1].slice(1),candidate=functions.get(local[2].toLowerCase()),args=[...local[3].matchAll(/\$[a-z][a-z0-9]*/g)];
    if(scope.has(name)||!candidate||candidate.arity!==args.length)return null;
    refs.push({kind:'CALL',name:local[2],owner,arity:candidate.arity,staticCandidateId:candidate.id,range:range(i,...local.indices[2])});
    for(const x of args)variable(x[0],local.indices[3][0]+x.index,i,scope,owner);
    scope.set(name,add('LOCAL',name,i,...local.indices[1],owner,{declaredType:'System.Int32'}));i++;
   }
   const ret=/^    return (.+)$/d.exec(rows[i]??'');if(!ret||rows[i+1]!=='}')return null;
   arithmetic(ret[1],ret.indices[1][0],i,scope,owner);
   f.bodyEnd=starts[i+1]+1;
   functions.set(owner.toLowerCase(),f);i+=2;
  }
  return functions.size?{rows,declared,refs,binaries,functions,parserProbe}:null;
 }catch{return null;}
}
function interpret(raw,a,source){
 const j=JSON.parse(raw);
 if(j.status==='PARSER_REJECTED'){
  if(!a.parserProbe||!Array.isArray(j.diagnostics)||!j.diagnostics.length||j.diagnostics.length>32||j.diagnostics.some(d=>!Number.isInteger(d.start)||!Number.isInteger(d.end)||d.start<0||d.end<d.start||d.end>source.length||typeof d.message!=='string'||d.message.length>2048))throw Error('Unconfirmed native parse rejection');
  return {status:'PARSER_REJECTED',diagnostics:j.diagnostics.map(d=>({...d,path:'fixture.ps1'}))};
 }
 if(j.status!=='OBSERVED'||j.runtimePermission!=='None'||!Array.isArray(j.records)||j.records.length>512||a.parserProbe)throw Error('Native report');
 const declarations=[],references=[],expressions=[],slots=new Map(),seen=new Set(),unknown=[];
 const same=(r,x)=>r.startByte===x.start&&r.endByte===x.end;
 for(const x of j.records){
  if(!Number.isInteger(x.start)||!Number.isInteger(x.end)||x.start<0||x.end<=x.start||x.end>source.length)throw Error('Native range');
  const key=x.kind+':'+x.start+':'+x.end;if(seen.has(key))throw Error('Duplicate native record');seen.add(key);
  if(x.kind==='FUNCTION'){
   const f=a.functions.get(x.owner?.toLowerCase());if(!f||x.name!==f.name||x.start!==f.bodyStart||x.end!==f.bodyEnd)throw Error('Native function mismatch');
   const {bodyStart,bodyEnd,...d}=f;declarations.push(d);continue;
  }
  if(x.kind==='PARAMETER'||x.kind==='LOCAL'){
   const d=a.declared.find(d=>d.kind===x.kind&&d.owner===x.owner&&d.name===x.name&&same(d.range,x));
   if(!d||source.slice(x.start,x.end)!=='$'+d.name||x.declaredType!==d.declaredType||!Number.isInteger(x.mapSlot)||x.mapSlot<0||(x.kind==='LOCAL'&&x.slot!==x.mapSlot)||(x.kind==='PARAMETER'&&x.slot!==-1&&x.slot!==x.mapSlot))throw Error('Native binding declaration mismatch');
   const k=d.owner+':'+x.mapSlot;if(slots.has(k))throw Error('Duplicate native scope slot');slots.set(k,d.id);declarations.push({...d,nativeScopeSlot:x.mapSlot});continue;
  }
  if(x.kind==='REFERENCE'){
   const r=a.refs.find(r=>r.kind==='REFERENCE'&&r.owner===x.owner&&r.name===x.name&&same(r.range,x));
   if(!r||source.slice(x.start,x.end)!=='$'+r.name||!Array.isArray(x.inferred))throw Error('Native reference mismatch');
   if(r.targetId===null){
    if(x.slot!==-2||x.mapSlot!==-2||x.inferred.length!==0)throw Error('Native unresolved variable mismatch');
    unknown.push({path:'fixture.ps1',name:r.name,range:r.range,kind:'UNRESOLVED_NATIVE_SCOPE'});continue;
   }
   if(x.slot!==x.mapSlot||slots.get(r.owner+':'+x.slot)!==r.targetId||x.inferred.length!==1||x.inferred[0]!=='System.Int32')throw Error('Native slot/type mismatch');
   references.push({...r,nativeScopeSlot:x.slot,nativeInferredType:x.inferred[0]});continue;
  }
  if(x.kind==='CALL'){
   const r=a.refs.find(r=>r.kind==='CALL'&&r.owner===x.owner&&r.name===x.name&&same(r.range,x));if(!r||x.arity!==r.arity||source.slice(x.start,x.end)!==r.name)throw Error('Native static call mismatch');references.push(r);continue;
  }
  if(x.kind==='BINARY'){
   const b=a.binaries.find(b=>b.owner===x.owner&&b.name===x.name&&same(b.range,x));if(!b||!Array.isArray(x.inferred))throw Error('Native expression');
   if(x.inferred.length===1&&x.inferred[0]==='System.Int32')expressions.push({...b,nativeInferredType:x.inferred[0]});
   else if(!(x.inferred.length===0&&a.refs.some(r=>r.targetId===null&&r.range.startByte>=b.range.startByte&&r.range.endByte<=b.range.endByte)))throw Error('Native expression type mismatch');
   continue;
  }
  throw Error('Unexpected native AST record');
 }
 if(declarations.length!==a.declared.length||references.length+unknown.length!==a.refs.length||seen.size!==a.declared.length+a.refs.length+a.binaries.length)throw Error('Incomplete native evidence');
 if(unknown.length)return {status:'UNRESOLVED_VARIABLE_OBSERVED',diagnostics:unknown};
 return {status:'TYPED_BINDINGS_OBSERVED',observation:{declarations,references:references.sort((x,y)=>x.range.startByte-y.range.startByte),expressions}};
}
export async function observeClosedPowerShellAnalysis(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||input.path!=='fixture.ps1'||typeof input.source!=='string'||input.source.length<1||input.source.length>4096||!/^([\x0a\x20-\x7e])*$/.test(input.source)||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input,a=admit(source);
 if(!a)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerPowerShellClosedToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const scope={path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash('native-powershell-ast-variable-analysis-type-inference-none-v1')};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-pwsh-closed-'));
 try{
  await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const r=await run(tool.launcher.path,['-File',tool.worker.path],cwd,signal);
  if(signal?.aborted)return blocked('CANCELLED');
  if(!good(r)||hash(await readFile(join(cwd,path)))!==sourceSha256||(await registerPowerShellClosedToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('NATIVE_UNCONFIRMED');
  const report=interpret(r.output,a,source);
  if(report.status!=='TYPED_BINDINGS_OBSERVED')return {...report,scope,...flags};
  return {...report,scope,observationSha256:hash(JSON.stringify(report.observation)),...flags,limitations:['Actual PowerShell native parser, compiler scope slots, integer static parameter/local annotations and AST type inference with RuntimePermissions.None; static named call candidate only','No supplied script execution, dynamic command resolution, external modules, or universal type guarantee']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
