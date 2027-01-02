import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdir,mkdtemp,readFile,readdir,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname,isAbsolute,join,basename} from 'node:path';
import {fileURLToPath} from 'node:url';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const helper=fileURLToPath(new URL('../tools/FSharpClosedProbe.fsx',import.meta.url));
const sdk='8.0.408',referencePack='8.0.15',globalJson=JSON.stringify({sdk:{version:sdk,rollForward:'disable'}});
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const keys=new Set(['files','revisionSha256','expectedToolchainSha256','signal']);
const pathPattern=/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.fs$/;
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Expected enrolled artifact');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>128*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const chunk of createReadStream(resolved)){size+=chunk.length;if(size>128*1024*1024)throw Error('Artifact budget');h.update(chunk);}
 const after=await lstat(resolved);
 if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
const run=(binary,args,cwd,signal,timeoutMs=45000)=>runBoundedProcess({binary:'/usr/bin/env',args:[
 'DOTNET_CLI_TELEMETRY_OPTOUT=1','DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1','DOTNET_NOLOGO=1','DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true',
 'DOTNET_MULTILEVEL_LOOKUP=0','DOTNET_ROOT='+dirname(binary),'DOTNET_CLI_HOME='+cwd,'HOME='+cwd,'NUGET_PACKAGES='+join(cwd,'packages'),binary,...args
],cwd,signal,timeoutMs,outputLimit:262144});
export async function registerFSharpClosedToolchain({signal}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Unavailable toolchain');
 const binary=await pin(process.env.TESTLAB_DOTNET_BIN),root=dirname(binary.path),fsDir=join(root,'sdk',sdk,'FSharp'),refs=join(root,'packs','Microsoft.NETCore.App.Ref',referencePack,'ref','net8.0');
 const service=await pin(join(fsDir,'FSharp.Compiler.Service.dll')),core=await pin(join(fsDir,'FSharp.Core.dll')),fsi=await pin(join(fsDir,'fsi.dll'));
 async function manifest(dir,limit){
  const names=(await readdir(dir)).filter(n=>n.endsWith('.dll')).sort();
  if(!names.length||names.length>limit)throw Error('Reference inventory budget');
  const entries=[];for(const name of names)entries.push({name,sha256:(await pin(join(dir,name))).sha256});return hash(JSON.stringify(entries));
 }
 const sdkManifestSha256=await manifest(fsDir,64),referenceManifestSha256=await manifest(refs,256),helperPin=await pin(helper);
 const cwd=await mkdtemp(join(tmpdir(),'testlab-fsharp-register-'));
 try{
  await writeFile(join(cwd,'global.json'),globalJson,{mode:0o600,flag:'wx'});
  const v=await run(binary.path,['--version'],cwd,signal,10000);
  if(!good(v)||v.output.trim()!==sdk)throw Error('SDK version mismatch');
  const identity={schemaVersion:1,compiler:'FSharp Compiler Service',sdk,referencePack,binary,service,core,fsi,refs,sdkManifestSha256,referenceManifestSha256,helper:helperPin};
  return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
 }finally{await rm(cwd,{recursive:true,force:true});}
}
function admitted(input){
 if(!Array.isArray(input)||!input.length||input.length>8)return null;
 let total=0;const seen=new Set(),files=[];
 for(const f of input){
  if(!f||Object.keys(f).length!==2||typeof f.path!=='string'||!pathPattern.test(f.path)||f.path.length>200||seen.has(f.path.toLowerCase())||
     typeof f.source!=='string'||f.source.length<1||f.source.length>8192||!/^[A-Za-z0-9_\s().:;=+\-*/%<>!&|]*$/.test(f.source)||
     !new RegExp('^module Fixture\\.'+basename(f.path,'.fs')+'\\s*(?:\\r?\\n)').test(f.source)||
     /\b(?:type|match|mutable|new|use|yield|async|task|exception|namespace|extern|inherit|interface|member|do|fun|function|rec|open)\b/.test(f.source)||/\(\*/.test(f.source))return null;
  total+=f.source.length;if(total>32768)return null;
  let depth=0;for(const c of f.source){if(c==='('){if(++depth>64)return null;}else if(c===')')depth=Math.max(0,depth-1);}
  seen.add(f.path.toLowerCase());files.push({path:f.path,source:f.source});
 }
 // F# source order is semantically significant; preserve it in manifest.
 return files;
}
const type=s=>typeof s==='string'&&/^(?:int|int64|bool|unit)(?: -> (?:int|int64|bool|unit)){0,7}$/.test(s);
const id=r=>r.path+':'+r.startByte+':'+r.endByte;
function parseReport(output,files){
 const source=new Map(files.map(f=>[f.path,f.source])),lines=output.trimEnd().split('\n'),status=lines.shift();
 if(status==='UNSUPPORTED'&&!lines.length)return {status:'UNSUPPORTED_SOURCE'};
 if(!['SEMANTICS','REJECTED'].includes(status)||!lines.length||lines.length>1024)throw Error('Invalid compiler report');
 const range=(path,a,b,c,d,empty=false)=>{
  const text=source.get(path);if(text===undefined||[a,b,c,d].some(n=>!/^\d{1,6}$/.test(n)))throw Error('Invalid span');
  const rows=text.split('\n'),starts=[0];for(let i=0;i<rows.length-1;i++)starts.push(starts[i]+rows[i].length+1);
  const [sl,sc,el,ec]=[a,b,c,d].map(Number);
  if(sl<1||el<sl||el>rows.length||sc>rows[sl-1].length||ec>rows[el-1].length)throw Error('Invalid span');
  const startByte=starts[sl-1]+sc,endByte=starts[el-1]+ec;
  if(endByte<startByte||(!empty&&endByte===startByte)||endByte>text.length)throw Error('Invalid span');
  return {path,startByte,endByte};
 };
 if(status==='REJECTED'){
  if(lines.length>64)throw Error('Diagnostic budget');
  const diagnostics=lines.map(line=>{
   const [kind,p,a,b,c,d,code,...rest]=line.split('\t');
   if(kind!=='ERROR'||rest.length||!/^FS\d{4}$/.test(code))throw Error('Invalid diagnostic');
   return {code,range:range(p,a,b,c,d,true)};
  });
  return {status:'COMPILER_REJECTED',diagnostics};
 }
 const declarations=[],references=[],byId=new Map(),deps=new Map();
 for(const line of lines){
  const [record,p,a,b,c,d,...rest]=line.split('\t'),r=range(p,a,b,c,d);
  if(record==='DECL'&&rest.length===3){
   const [kind,name,typ]=rest;
   if(!['FUNCTION','VALUE'].includes(kind)||!type(typ)||!/^[_A-Za-z][_A-Za-z0-9]*$/.test(name)||source.get(p).slice(r.startByte,r.endByte)!==name||byId.has(id(r)))throw Error('Invalid declaration');
   const entry={id:id(r),kind,name,type:typ,range:r};declarations.push(entry);byId.set(entry.id,entry);
  }else if(record==='REF'&&rest.length===8){
   const [tp,ta,tb,tc,td,kind,name,typ]=rest,target=range(tp,ta,tb,tc,td),decl=byId.get(id(target));
   const refText=source.get(p).slice(r.startByte,r.endByte);
   if(!decl||decl.type!==typ||decl.name!==name||kind!==(decl.kind==='FUNCTION'?'FUNCTION_REFERENCE':'VALUE_REFERENCE')||
      (kind==='VALUE_REFERENCE'?refText!==name:!(refText===name||refText.endsWith('.'+name))))throw Error('Unbound reference');
   references.push({declarationId:decl.id,kind,type:typ,range:r});
   if(p!==tp)deps.set(p+'\0'+tp,{from:p,to:tp});
  }else throw Error('Unknown compiler report');
 }
 if(!declarations.length||declarations.length>512||references.length>512)throw Error('Observation budget');
 const order=(a,b)=>a.range.path.localeCompare(b.range.path)||a.range.startByte-b.range.startByte;
 return {status:'SEMANTICS_OBSERVED',declarations:declarations.sort(order),references:references.sort(order),dependencies:[...deps.values()].sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)))};
}
export async function observeClosedFSharpSemantics(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {revisionSha256,expectedToolchainSha256,signal}=input,files=admitted(input.files);
 if(!files)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerFSharpClosedToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const manifest=files.map(f=>({path:f.path,bytes:f.source.length,sourceSha256:hash(f.source)})),scope={revisionSha256,manifest,manifestSha256:hash(JSON.stringify(manifest)),toolchainSha256:expectedToolchainSha256,
  configurationSha256:hash(JSON.stringify({mode:'ParseAndCheckProject',ordered:true,noframework:true,references:'pinned',emit:false}))};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-fsharp-closed-'));
 try{
  const source=await readFile(helper,'utf8');if(hash(source)!==tool.helper.sha256||tool.service.path.includes('"'))return blocked('HELPER_CHANGED');
  const probe='#r @"'+tool.service.path+'"\n'+source;
  const request=JSON.stringify([tool.refs,tool.core.path,...files.map(f=>f.path)]);
  await Promise.all([writeFile(join(cwd,'global.json'),globalJson,{mode:0o600,flag:'wx'}),writeFile(join(cwd,'Probe.fsx'),probe,{mode:0o600,flag:'wx'}),writeFile(join(cwd,'request.json'),request,{mode:0o600,flag:'wx'})]);
  for(const f of files){const p=join(cwd,f.path);await mkdir(dirname(p),{recursive:true,mode:0o700});await writeFile(p,f.source,{mode:0o600,flag:'wx'});}
  const r=await run(tool.binary.path,['fsi','--nologo','--exec','Probe.fsx'],cwd,signal);
  if(signal?.aborted)return blocked('CANCELLED');
  if(!good(r))return blocked('OBSERVATION_UNCONFIRMED');
  for(const f of files)if(hash(await readFile(join(cwd,f.path)))!==hash(f.source))return blocked('EVIDENCE_CHANGED');
  if(hash(await readFile(join(cwd,'request.json')))!==hash(request)||hash(await readFile(join(cwd,'Probe.fsx')))!==hash(probe)||
     (await registerFSharpClosedToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  const observation=parseReport(r.output,files);
  if(observation.status==='UNSUPPORTED_SOURCE')return blocked('UNSUPPORTED_SOURCE');
  return {status:observation.status,scope,observation,observationSha256:hash(JSON.stringify(observation)),...flags,
    limitations:['Actual FCS ParseAndCheckProject ordered closed submitted scalar files; direct function references not runtime invocation proof','Trusted FSI probe only; no submitted code generation/execution or external packages']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
