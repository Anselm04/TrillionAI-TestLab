import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname,isAbsolute,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const keys=new Set(['source','path','sourceSha256','revisionSha256','expectedToolchainSha256','signal']);
const flags={executedCustomerSource:false,invokedCustomerFunctions:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags}),good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const helper=fileURLToPath(new URL('../tools/julia-closed-ir.jl',import.meta.url));
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Unenrolled artifact');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>512*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const bytes of createReadStream(resolved)){size+=bytes.length;if(size>512*1024*1024)throw Error('Artifact budget');h.update(bytes);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','ctimeMs','mtimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');return {path:resolved,sha256:h.digest('hex')};
}
const run=(binary,args,cwd,signal,outputLimit=262144)=>runBoundedProcess({binary:'/usr/bin/env',args:['HOME='+cwd,'JULIA_DEPOT_PATH='+join(cwd,'depot'),'JULIA_LOAD_PATH=@stdlib','JULIA_PKG_OFFLINE=true',binary,'--startup-file=no','--history-file=no','--threads=1',...args],cwd,signal,timeoutMs:30000,outputLimit});
export async function registerJuliaClosedToolchain({signal}={}){
 if(process.platform!=='linux'||process.arch!=='x64'||signal?.aborted)throw Error('Native unavailable');
 const launcher=await pin(process.env.TESTLAB_JULIA_BIN??'/usr/bin/julia'),worker=await pin(helper),root=dirname(dirname(launcher.path));
 const cwd=await mkdtemp(join(tmpdir(),'testlab-julia-enrol-'));
 try{
  const q=await run(launcher.path,['--version'],cwd,signal,8192);if(!good(q)||q.output.trim()!=='julia version 1.11.7')throw Error('Native Julia version');
  const artifacts=await Promise.all([join(root,'lib/libjulia.so.1.11'),join(root,'lib/julia/sys.so')].map(pin));
  const identity={schemaVersion:1,launcher,worker,artifacts,version:'1.11.7'};return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
 }finally{await rm(cwd,{recursive:true,force:true});}
}
function admit(source){
 const rows=source.split('\n'),starts=[0];for(let i=0;i<rows.length-1;i++)starts.push(starts[i]+rows[i].length+1);
 if(rows.at(-1)==='')rows.pop();if(rows.length<3||rows.length>64||rows.some(r=>r.length>180||!r.trim()))return null;
 const declarations=[],references=[],operators=[],types=[],functions=new Map();
 const range=(line,a,b)=>({path:'fixture.jl',startByte:starts[line]+a,endByte:starts[line]+b});
 const add=(kind,name,line,a,b,owner,extra={})=>{
  if(['function','end','begin','eval','include','using','import','ccall','return','if','let','global','local'].includes(name)||declarations.length>=128)throw Error('Reserved name');
  const r=range(line,a,b),d={id:'fixture.jl:'+r.startByte+':'+r.endByte,kind,name,owner,range:r,...extra};declarations.push(d);return d;
 };
 const variable=(raw,offset,line,scope,owner)=>{
  if(/^\d{1,6}$/.test(raw))return;
  if(!/^[a-z][a-z0-9]*$/.test(raw))throw Error('Outside scalar');
  references.push({kind:'VALUE',name:raw,owner,targetId:scope.get(raw)?.id??null,range:range(line,offset,offset+raw.length)});
 };
 const expr=(raw,offset,line,scope,owner)=>{
  const bin=/^([a-z][a-z0-9]*|\d{1,6}) ([+-]) ([a-z][a-z0-9]*|\d{1,6})$/d.exec(raw);
  if(bin){for(const g of [1,3])variable(bin[g],offset+bin.indices[g][0],line,scope,owner);operators.push({name:bin[2],owner,range:range(line,offset+bin.indices[2][0],offset+bin.indices[2][1])});return;}
  const call=/^([a-z][a-z0-9]*)\(([a-z][a-z0-9]*|\d{1,6})((?:, (?:[a-z][a-z0-9]*|\d{1,6}))*)\)$/d.exec(raw);
  if(call){
   const f=functions.get(call[1]),args=[...raw.slice(call[1].length+1,-1).matchAll(/[^, ]+/g)];if(!f||f.arity!==args.length)throw Error('Unknown call');
   references.push({kind:'CALL',name:f.name,owner,arity:f.arity,targetId:f.id,range:range(line,offset,offset+f.name.length)});
   for(const p of args)variable(p[0],offset+call[1].length+1+p.index,line,scope,owner);return;
  }
  variable(raw,offset,line,scope,owner);
 };
 try{
  for(let i=0;i<rows.length;){
   const m=/^function ([a-z][a-z0-9]*)\(([a-z][a-z0-9]*::Int(?:, [a-z][a-z0-9]*::Int){0,3})\)$/d.exec(rows[i]);
   if(!m||functions.has(m[1]))return null;
   const params=[...m[2].matchAll(/([a-z][a-z0-9]*)::(Int)/dg)],f=add('FUNCTION',m[1],i,...m.indices[1],m[1],{arity:params.length}),scope=new Map();
   for(const p of params){
    if(scope.has(p[1])||functions.has(p[1])||p[1]===f.name)return null;
    const a=m.indices[2][0]+p.indices[1][0],b=m.indices[2][0]+p.indices[1][1],t=m.indices[2][0]+p.indices[2][0];
    scope.set(p[1],add('PARAMETER',p[1],i,a,b,f.name,{declaredType:'Int'}));types.push({name:'Int',range:range(i,t,t+3)});
   }
   i++;
   const local=/^    ([a-z][a-z0-9]*) = (.+)$/d.exec(rows[i]??'');
   if(local){if(scope.has(local[1])||functions.has(local[1])||local[1]===f.name)return null;expr(local[2],local.indices[2][0],i,scope,f.name);scope.set(local[1],add('LOCAL',local[1],i,...local.indices[1],f.name));i++;}
   const tail=/^    (.+)$/d.exec(rows[i]??'');if(!tail||rows[i+1]!=='end')return null;expr(tail[1],tail.indices[1][0],i,scope,f.name);i+=2;
   functions.set(f.name,f);
  }
  return functions.size?{declarations,references,operators,types,functions}:null;
 }catch{return null;}
}
function interpret(raw,a,source){
 const lines=raw.trim().split('\n');if(lines.shift()!=='BEGIN'||lines.pop()!=='END')throw Error('Native report shape');
 const tokens=new Set(),nativeFunctions=new Map(),slots=new Map(),events=[],unknown=[];
 for(const line of lines){
  let m=/^TOKEN\t(Identifier|[+-])\t([A-Za-z][A-Za-z0-9]*|[+-])\t(\d+)\t(\d+)$/.exec(line);
  if(m){
   const start=Number(m[3]),end=Number(m[4]),expected=[...a.declarations,...a.references,...a.operators,...a.types].find(x=>x.name===m[2]&&x.range.startByte===start&&x.range.endByte===end);
   if(!expected||tokens.has(start)||source.slice(start,end)!==m[2])throw Error('Native token mismatch');tokens.add(start);continue;
  }
  m=/^FUNCTION\t([a-z][a-z0-9]*)\t([1-4])\t(Int64|Any|Union\{\})$/.exec(line);
  if(m){if(a.functions.get(m[1])?.arity!==Number(m[2])||nativeFunctions.has(m[1]))throw Error('Native function mismatch');nativeFunctions.set(m[1],m[3]);continue;}
  m=/^SLOT\t([a-z][a-z0-9]*)\t([a-z][a-z0-9]*)\t(\d+)\t(Int64|Any|Union\{\})$/.exec(line);
  if(m){const d=a.declarations.find(d=>d.owner===m[1]&&d.name===m[2]&&d.kind!=='FUNCTION');if(!d||slots.has(d.id))throw Error('Native slot mismatch');slots.set(d.id,{slot:Number(m[3]),type:m[4]});continue;}
  m=/^(READ|WRITE|CALL|OP)\t([a-z][a-z0-9]*)\t([a-z][a-z0-9]*|[+-])\t(\d+)$/.exec(line);
  if(m){events.push([m[1],m[2],m[3],Number(m[4])]);continue;}
  m=/^UNKNOWN\t([a-z][a-z0-9]*)\t([a-z][a-z0-9]*)$/.exec(line);
  if(m){unknown.push(m[1]+':'+m[2]);continue;}
  throw Error('Native record mismatch');
 }
 if(tokens.size!==a.declarations.length+a.references.length+a.types.length+a.operators.length||nativeFunctions.size!==a.functions.size)throw Error('Incomplete native tokens');
 const missing=a.references.filter(x=>x.targetId===null);
 const same=(x,y)=>JSON.stringify(x.sort())===JSON.stringify(y.sort());
 if(!same([...new Set(missing.map(x=>x.owner+':'+x.name))],[...new Set(unknown)]))throw Error('Native undefined global comparison');
 if(missing.length)return {status:'UNRESOLVED_GLOBAL_OBSERVED',diagnostics:missing.map(x=>({kind:'UNRESOLVED_GLOBAL',name:x.name,range:x.range}))};
 if([...nativeFunctions.values()].some(t=>t!=='Int64')||slots.size!==a.declarations.filter(d=>d.kind!=='FUNCTION').length||[...slots.values()].some(s=>s.type!=='Int64'))throw Error('Native type mismatch');
 const expected=[];
 for(const d of a.declarations.filter(x=>x.kind==='LOCAL'))expected.push(['WRITE',d.owner,d.name,slots.get(d.id).slot]);
 for(const r of a.references)expected.push(r.kind==='CALL'?['CALL',r.owner,r.name,r.arity]:['READ',r.owner,r.name,slots.get(r.targetId).slot]);
 for(const op of a.operators)expected.push(['OP',op.owner,op.name,2]);
 if(!same(events.map(x=>JSON.stringify(x)),expected.map(x=>JSON.stringify(x))))throw Error('Native IR slot/call evidence mismatch');
 const declarations=a.declarations.map(d=>d.kind==='FUNCTION'?{...d,nativeReturnType:nativeFunctions.get(d.name)}:{...d,nativeSlot:slots.get(d.id).slot,nativeType:slots.get(d.id).type});
 const references=a.references.map(r=>r.kind==='CALL'?r:{...r,nativeSlot:slots.get(r.targetId).slot,nativeType:slots.get(r.targetId).type});
 return {status:'TYPED_BINDINGS_OBSERVED',observation:{declarations,references,operators:a.operators}};
}
export async function observeClosedJuliaIr(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||input.path!=='fixture.jl'||typeof input.source!=='string'||input.source.length<1||input.source.length>4096||!/^([\x0a\x20-\x7e])*$/.test(input.source)||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input,a=admit(source);
 if(!a)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerJuliaClosedToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const scope={path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash('native-juliasyntax-and-unoptimized-typed-ir-v1')};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-julia-closed-'));
 try{
  await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const r=await run(tool.launcher.path,[tool.worker.path],cwd,signal);
  if(signal?.aborted)return blocked('CANCELLED');
  if(!good(r)||hash(await readFile(join(cwd,path)))!==sourceSha256||(await registerJuliaClosedToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('NATIVE_UNCONFIRMED');
  const report=interpret(r.output,a,source);
  if(report.status!=='TYPED_BINDINGS_OBSERVED')return {...report,scope,...flags};
  return {...report,scope,observationSha256:hash(JSON.stringify(report.observation)),...flags,limitations:['Actual JuliaSyntax source tokens and actual native unoptimized typed IR slots, local calls and return types','Admitted function definitions only compiled/inferred in disposable module; no admitted function invocation, external packages or general proof']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
