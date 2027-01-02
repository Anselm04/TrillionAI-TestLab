import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,readdir,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const keys=new Set(['source','path','sourceSha256','revisionSha256','expectedToolchainSha256','signal']);
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags}),good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Unenrolled artifact');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>256*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const bytes of createReadStream(resolved)){size+=bytes.length;if(size>256*1024*1024)throw Error('Artifact budget');h.update(bytes);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','ctimeMs','mtimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
export async function registerHaskellClosedToolchain({signal}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Native unavailable');
 const launcher=await pin(process.env.TESTLAB_GHC_BIN??'/usr/bin/ghc');
 const explicit=process.env.TESTLAB_GHC_LIBDIR;
 const query=async args=>{const r=await runBoundedProcess({binary:launcher.path,args:[...(explicit?['-B'+explicit]:[]),...args],signal,timeoutMs:5000,outputLimit:8192});if(!good(r))throw Error('Tool query');return r.output.trim();};
 const version=await query(['--numeric-version']);
 if(!/^9\.(?:2|4|6|8)\.\d+$/.test(version))throw Error('Native version');
 const library=await realpath(explicit??await query(['--print-libdir']));
 const native=await pin(join(library,'../bin/ghc')),settings=await pin(join(library,'settings')),packageDb=await realpath(join(library,'package.conf.d'));
 const files=(await readdir(packageDb)).filter(x=>x==='package.cache'||/^base-[0-9.]+\.conf$/.test(x)||/^ghc-prim-[0-9.]+\.conf$/.test(x)).sort();
 if(files.length!==3)throw Error('Package database inventory');
 const packageArtifacts=await Promise.all(files.map(x=>pin(join(packageDb,x))));
 const identity={schemaVersion:1,launcher,native,settings,library,packageArtifacts,version};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
function admit(source){
 const rows=source.split('\n'),starts=[0];for(let i=0;i<rows.length-1;i++)starts.push(starts[i]+rows[i].length+1);
 if(rows.at(-1)==='')rows.pop();if(rows[0]!=='module Fixture where'||rows.length<3||rows.length>65||rows.some(r=>r.length>180||!r.trim()))return null;
 const declared=[],references=[],functions=new Map(),operators=[],types=[],signatureNames=[];
 const range=(line,a,b)=>({path:'Fixture.hs',startByte:starts[line]+a,endByte:starts[line]+b});
 const add=(kind,name,line,a,b,extra={})=>{
  if(['let','in','where','module','case','of','do','if','then','else'].includes(name)||declared.length>=128)throw Error('Reserved or declaration budget');
  const r=range(line,a,b),d={id:'Fixture.hs:'+r.startByte+':'+r.endByte,kind,name,range:r,...extra};declared.push(d);return d;
 };
 const atom=(raw,offset,line,scope)=>{
  if(/^(?:\d{1,6}|"bad")$/.test(raw))return;
  const d=scope.get(raw);if(!d||d.kind==='FUNCTION')throw Error('Unknown scalar');
  references.push({targetId:d.id,name:raw,kind:'VALUE',range:range(line,offset,offset+raw.length)});
 };
 const expr=(raw,offset,line,scope)=>{
  const bin=/^([a-z][a-z0-9]*|\d{1,6}|"bad") ([+-]) ([a-z][a-z0-9]*|\d{1,6}|"bad")$/d.exec(raw);
  if(bin){for(const g of [1,3])atom(bin[g],offset+bin.indices[g][0],line,scope);operators.push({name:bin[2],range:range(line,offset+bin.indices[2][0],offset+bin.indices[2][1])});return;}
  const call=/^([a-z][a-z0-9]*)((?: (?:[a-z][a-z0-9]*|\d{1,6}|"bad"))+)$/d.exec(raw);
  if(call){
   const f=functions.get(call[1]),parts=[...call[2].matchAll(/[^ ]+/g)];if(!f||f.arity!==parts.length)throw Error('Unknown call or arity');
   references.push({targetId:f.id,name:f.name,kind:'CALL',range:range(line,offset,offset+f.name.length)});
   for(const p of parts)atom(p[0],offset+call.indices[2][0]+p.index,line,scope);return;
  }
  atom(raw,offset,line,scope);
 };
 try{
  for(let i=1;i<rows.length;i+=2){
   const sig=/^([a-z][a-z0-9]*) :: (Int(?: -> Int){1,4})$/d.exec(rows[i]);
   const def=/^([a-z][a-z0-9]*)((?: [a-z][a-z0-9]*){1,4}) = (.+)$/d.exec(rows[i+1]??'');
   if(!sig||!def||sig[1]!==def[1]||functions.has(sig[1]))return null;
   const params=[...def[2].matchAll(/[a-z][a-z0-9]*/g)],arity=params.length;
   if(sig[2]!==Array(arity+1).fill('Int').join(' -> '))return null;
   const f=add('FUNCTION',def[1],i+1,...def.indices[1],{arity});
   signatureNames.push({targetId:f.id,name:f.name,range:range(i,...sig.indices[1])});
   for(const m of sig[2].matchAll(/Int/g)){const a=sig.indices[2][0]+m.index;types.push({name:'Int',range:range(i,a,a+3)});}
   const scope=new Map();
   for(const p of params){if(scope.has(p[0])||functions.has(p[0])||p[0]===f.name)return null;const a=def.indices[2][0]+p.index;scope.set(p[0],add('PARAMETER',p[0],i+1,a,a+p[0].length));}
   const body=def[3],offset=def.indices[3][0],local=/^let ([a-z][a-z0-9]*) = (.+) in (.+)$/d.exec(body);
   if(local){
    if(scope.has(local[1])||functions.has(local[1])||local[1]===f.name)return null;
    expr(local[2],offset+local.indices[2][0],i+1,scope);
    const [a,b]=local.indices[1];scope.set(local[1],add('LOCAL',local[1],i+1,offset+a,offset+b));
    expr(local[3],offset+local.indices[3][0],i+1,scope);
   }else expr(body,offset,i+1,scope);
   functions.set(f.name,f);
  }
  if(!functions.size||references.length>256||operators.length>128)return null;
  return {rows,starts,declared,references,operators,types,signatureNames,functions};
 }catch{return null;}
}
function observe(raw,a,source){
 if(!raw.includes('TYPE SIGNATURES')||!raw.includes('Renamer'))throw Error('Native dumps missing');
 const signatures=new Map();
 for(const m of raw.matchAll(/^  ([a-z][a-z0-9]*) :: (Int(?: -> Int)+)$/gm)){
  if(signatures.has(m[1]))throw Error('Duplicate native signature');signatures.set(m[1],m[2]);
 }
 if(signatures.size!==a.functions.size)throw Error('Native signature count');
 const entries=new Map();
 for(const m of raw.matchAll(/\{ Fixture\.hs:(\d+):(\d+)(?:-(\d+))? \}\)\s*\n\s*\{Name: ([^}\s]+)\}/g)){
  const l=Number(m[1]),start=Number(m[2]),end=Number(m[3]??m[2]);
  if(l<1||l>a.rows.length||start<1||end<start||end>a.rows[l-1].length)throw Error('Native position');
  const x=a.starts[l-1]+start-1,y=a.starts[l-1]+end,k=x+':'+y;
  if(entries.has(k)&&entries.get(k)!==m[4])throw Error('Native conflicting symbol');
  entries.set(k,m[4]);
 }
 const entry=r=>entries.get(r.startByte+':'+r.endByte),native=new Map(),used=new Set();
 const use=(r,name)=>{if(source.slice(r.startByte,r.endByte)!==name)throw Error('Source token mismatch');used.add(r.startByte+':'+r.endByte);};
 for(const d of a.declared){
  const n=entry(d.range);
  if(!n||(d.kind==='FUNCTION'?n!=='Fixture.'+d.name:!new RegExp('^'+d.name+'_[a-zA-Z0-9]+$').test(n))||[...native.values()].includes(n))throw Error('Native declaration mismatch');
  native.set(d.id,n);use(d.range,d.name);
 }
 for(const r of [...a.references,...a.signatureNames]){
  if(entry(r.range)!==native.get(r.targetId))throw Error('Native binding mismatch');use(r.range,r.name);
 }
 for(const o of a.operators){if(entry(o.range)!=='GHC.Num.'+o.name)throw Error('Native operator mismatch');use(o.range,o.name);}
 for(const t of a.types){if(entry(t.range)!=='GHC.Types.Int')throw Error('Native type identity mismatch');use(t.range,t.name);}
 if(used.size!==entries.size)throw Error('Extra native symbols');
 const declarations=a.declared.map(d=>{
  if(d.kind!=='FUNCTION')return d;
  const signature=signatures.get(d.name);if(signature!==Array(d.arity+1).fill('Int').join(' -> '))throw Error('Native signature mismatch');
  return {...d,nativeSignature:signature};
 });
 return {declarations,references:a.references,operators:a.operators,signatureReferences:a.signatureNames};
}
function diagnostics(raw,a){
 const results=[];
 for(const m of raw.matchAll(/^Fixture\.hs:(\d+):(\d+): error:\s*([\s\S]*?)(?=\nFixture\.hs:|$)/gm)){
  const line=Number(m[1]),column=Number(m[2]),message=m[3].trim();
  if(line<1||line>a.rows.length||column<1||column>a.rows[line-1].length||message.length>4096)continue;
  results.push({path:'Fixture.hs',line,column,message});
 }
 if(!results.length||results.length>32)throw Error('Native rejection unconfirmed');return results;
}
export async function observeClosedHaskellRenamer(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||input.path!=='Fixture.hs'||typeof input.source!=='string'||input.source.length<1||input.source.length>4096||!/^([\x0a\x20-\x7e])*$/.test(input.source)||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input,a=admit(source);
 if(!a)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerHaskellClosedToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const args=['-B'+tool.library,'-fno-code','-fforce-recomp','-v0','-fdiagnostics-color=never','-hide-all-packages','-package','base','-no-user-package-db','-ddump-rn-ast','-ddump-tc',path],scope={path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify(args))};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-haskell-closed-'));
 try{
  await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const r=await runBoundedProcess({binary:tool.launcher.path,args,cwd,signal,timeoutMs:20000,outputLimit:524288});
  if(signal?.aborted)return blocked('CANCELLED');
  if(hash(await readFile(join(cwd,path)))!==sourceSha256||(await registerHaskellClosedToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  if(r.status==='COMMAND_FAILED'&&r.exitCode!==null&&r.exitCode!==0&&r.terminationConfirmed&&!r.outputTruncated)return {status:'COMPILER_REJECTED',scope,diagnostics:diagnostics(r.output,a),...flags};
  if(!good(r))return blocked('ANALYSIS_UNCONFIRMED');
  const observation=observe(r.output,a,source);
  return {status:'TYPED_BINDINGS_OBSERVED',scope,observation,observationSha256:hash(JSON.stringify(observation)),...flags,limitations:['Actual native GHC renamer stamped names and typechecker signatures; exact source-bound declarations and references in a closed integer subset','No arbitrary Haskell builds, imported modules, metaprogramming, recursion, execution or universal proof']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
