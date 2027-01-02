import {createHash} from 'node:crypto';
import {lstat,mkdtemp,mkdir,readFile,readdir,realpath,rm,writeFile} from 'node:fs/promises';
import {createReadStream} from 'node:fs';
import {tmpdir} from 'node:os';
import {dirname,isAbsolute,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {runBoundedProcess} from './bounded-process.js';
import {analyzeNormalizedIntegerEvidence,proveNormalizedLoopProgress} from './normalized-integer-interval-evidence.js';
import {verifyClosedIntegerInterval} from './closed-interval-symbolic.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const helper=fileURLToPath(new URL('../tools/CSharpIntegerIntervalProbe.cs',import.meta.url));
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,terminationProved:false,proof:'ABSTRACT_OVERAPPROXIMATION_ONLY'};
const block=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const sdk='8.0.408',pack='8.0.15';
const runtimeConfig=JSON.stringify({runtimeOptions:{tfm:'net8.0',framework:{name:'Microsoft.NETCore.App',version:pack},rollForward:'Disable'}});
const run=(binary,args,cwd,signal,timeoutMs=60000,outputLimit=128000)=>runBoundedProcess({binary:'/usr/bin/env',args:['DOTNET_CLI_TELEMETRY_OPTOUT=1','DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1','DOTNET_NOLOGO=1','DOTNET_MULTILEVEL_LOOKUP=0','DOTNET_ROOT='+dirname(binary),'DOTNET_CLI_HOME='+cwd,'HOME='+cwd,'TMPDIR='+cwd,'TMP='+cwd,'TEMP='+cwd,'XDG_CACHE_HOME='+join(cwd,'cache'),binary,...args],cwd,signal,timeoutMs,outputLimit});
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Enrolled absolute runtime path required');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>128*1024*1024)throw Error('C# artifact budget');
 const h=createHash('sha256');let size=0;for await(const b of createReadStream(resolved)){size+=b.length;if(size>128*1024*1024)throw Error('C# artifact budget');h.update(b);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('C# artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
async function inventory(dir,pattern,max){
 const names=(await readdir(dir)).filter(n=>pattern.test(n)).sort();
 if(!names.length||names.length>max)throw Error('C# runtime inventory budget');
 const pins=[];for(const n of names){const p=await pin(join(dir,n));if(!p.path.startsWith(dir+'/'))throw Error('Escaped enrolled runtime inventory');pins.push({name:n,...p});}
 return pins;
}
const compileArgs=(native,config,output,program)=>['exec','--runtimeconfig',config,'--depsfile',native.cscDeps.path,native.csc.path,'-nologo','-target:exe','-out:'+output,'-nostdlib+','-deterministic+','-nullable:enable','-langversion:12','-reference:'+native.common.path,'-reference:'+native.csharp.path,...native.references.map(r=>'-reference:'+r.path),program];
// Compile only the repository-owned helper directly with pinned Roslyn.
// Avoid MSBuild/NuGet's cross-account caches, migration mutex and build
// servers entirely. The submitted source enters only the trusted parser.
export async function registerCSharpIntervalToolchain({signal,dotnetPath=process.env.TESTLAB_DOTNET_BIN}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('C# toolchain unavailable');
 const binary=await pin(dotnetPath),root=dirname(binary.path),compiler=join(root,'sdk',sdk,'Roslyn','bincore'),ref=join(root,'packs','Microsoft.NETCore.App.Ref',pack,'ref','net8.0'),runtime=join(root,'shared','Microsoft.NETCore.App',pack);
 if(!binary.path.endsWith('/dotnet'))throw Error('Enrolled .NET runtime required');
 const [common,csharp,csc,cscDeps,references,runtimeFiles]=await Promise.all([pin(join(compiler,'Microsoft.CodeAnalysis.dll')),pin(join(compiler,'Microsoft.CodeAnalysis.CSharp.dll')),pin(join(compiler,'csc.dll')),pin(join(compiler,'csc.deps.json')),inventory(ref,/^[A-Za-z0-9_.-]+\.dll$/,192),inventory(runtime,/^[A-Za-z0-9_.-]+\.(?:dll|so|json)$/,220)]);
 const hostRoot=join(root,'host','fxr'),hostNames=(await readdir(hostRoot)).filter(n=>/^\d+\.\d+\.\d+$/.test(n)).sort();
 if(!hostNames.includes(pack)||hostNames.length>16)throw Error('C# host runtime inventory');
 const hostfxr=[];for(const version of hostNames){const item=await pin(join(hostRoot,version,'libhostfxr.so'));if(!item.path.startsWith(hostRoot+'/'))throw Error('Escaped C# host runtime');hostfxr.push({version,...item});}
 const reference=references.find(r=>r.name==='System.Runtime.dll');if(!reference||!runtimeFiles.some(r=>r.name==='libcoreclr.so')||!runtimeFiles.some(r=>r.name==='System.Private.CoreLib.dll'))throw Error('C# reference/runtime identity unconfirmed');
 const native={binary,common,csharp,csc,cscDeps,reference,references,runtimeFiles,hostfxr,sdk,referencePack:pack};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-csharp-direct-register-'));
 try{
  const config=join(cwd,'Runtime.runtimeconfig.json');await writeFile(config,runtimeConfig,{flag:'wx',mode:0o600});
  const version=await run(binary.path,['exec','--runtimeconfig',config,'--depsfile',cscDeps.path,csc.path,'-version'],cwd,signal,10000,4096);
  if(!good(version)||!/^4\.11\.0-3\.24554\.2\b/.test(version.output.trim()))throw Error('Pinned Roslyn version unconfirmed');
  const source=await readFile(helper);if(source.length>32768)throw Error('C# helper budget');
  const body={native,helperSha256:hash(source),configurationSha256:hash(JSON.stringify({runtimeConfig,compile:compileArgs(native,'runtime.json','Probe.dll','Program.cs'),version:version.output.trim()})),configuration:'ROSLYN8_CLOSED_LONG_DIRECT_TRUSTED_HELPER'};
  return {...body,toolchainSha256:hash(JSON.stringify(body))};
 }finally{await rm(cwd,{recursive:true,force:true});}
}
function preflight(source){
 if(/[#\\\r\0@]/.test(source))return false;
 const stripped=source.replace(/\/\*[\s\S]*?\*\//g,' ').replace(/\/\/[^\n]*/g,' ');
 return /^[A-Za-z0-9_ \t\n{}();,+*\-<>=!]*$/.test(stripped)&&!/\b(?:using|namespace|new|unsafe|fixed|stackalloc|delegate|async|await|dynamic|extern|throw|try|catch|interface|enum|record|struct|switch|for|do|break|continue)\b/.test(stripped);
}
export function analyzeCSharpIntegerIntervals(input={},options={}){return observe(input,undefined,undefined,undefined,options);}
export function verifyCSharpIntegerInterval(input={},solver,{claimedInterval,dotnetPath}={}){return observe(input,solver,'interval',claimedInterval,{dotnetPath});}
export function proveCSharpIntegerLoopProgress(input={},solver,options={}){return observe(input,solver,'progress',undefined,options);}
async function observe(input,solver,mode,claimedInterval,{dotnetPath}={}){
 if(!input||Object.keys(input).some(k=>!['source','sourceSha256','revisionSha256','path','inputs','expectedToolchainSha256','signal'].includes(k))||typeof input.source!=='string'||Buffer.byteLength(input.source)>32768||input.source.length<1||
 typeof input.path!=='string'||input.path.length>256||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.cs$/.test(input.path)||![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(v=>typeof v==='string'&&sha.test(v))||hash(input.source)!==input.sourceSha256||!input.inputs||typeof input.inputs!=='object'||Array.isArray(input.inputs)||input.signal?.aborted)return block('INVALID_INTERVAL_REQUEST');
 if(!preflight(input.source))return block('OUTSIDE_CLOSED_CSHARP_SOURCE');
 const {source,sourceSha256,revisionSha256,path,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerCSharpIntervalToolchain({signal,dotnetPath});}catch{return block('CSHARP_INTERVAL_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('CSHARP_INTERVAL_TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-csharp-interval-'));
 try{
  const build=join(cwd,'tool');await mkdir(build,{mode:0o700});const submitted=join(cwd,'submitted.cs'),helperPath=join(build,'Program.cs'),bytes=await readFile(helper),config=join(build,'Probe.runtimeconfig.json'),artifact=join(build,'Probe.dll');
  if(hash(bytes)!==tool.helperSha256)return block('CSHARP_INTERVAL_TOOLCHAIN_CHANGED');
  await writeFile(config,runtimeConfig,{mode:0o600,flag:'wx'});await writeFile(helperPath,bytes,{mode:0o600,flag:'wx'});await writeFile(submitted,source,{mode:0o600,flag:'wx'});
  for(const [name,p] of [['Microsoft.CodeAnalysis.dll',tool.native.common],['Microsoft.CodeAnalysis.CSharp.dll',tool.native.csharp]]){
   const b=await readFile(p.path);if(hash(b)!==p.sha256)return block('CSHARP_INTERVAL_TOOLCHAIN_CHANGED');await writeFile(join(build,name),b,{mode:0o600,flag:'wx'});
  }
  const binary=tool.native.binary.path;
  const compiled=await run(binary,compileArgs(tool.native,config,artifact,helperPath),build,signal,30000,131072);if(!good(compiled))return block('TRUSTED_HELPER_DIRECT_COMPILE_UNCONFIRMED');
  const artifactPin=await pin(artifact);
  const r=await run(binary,['exec','--runtimeconfig',config,artifact,submitted,tool.native.reference.path,path],build,signal,15000,131072);
  if((await pin(artifact)).sha256!==artifactPin.sha256||hash(await readFile(config))!==hash(runtimeConfig)||hash(await readFile(join(build,'Microsoft.CodeAnalysis.dll')))!==tool.native.common.sha256||hash(await readFile(join(build,'Microsoft.CodeAnalysis.CSharp.dll')))!==tool.native.csharp.sha256)return block('TRUSTED_HELPER_ARTIFACT_CHANGED');
  if(!good(r))return block('CSHARP_INTERVAL_NORMALIZATION_UNCONFIRMED');
  const n=JSON.parse(r.output);if(n.status==='BLOCKED')return block(n.reason);
  if(n.status!=='NORMALIZED'||typeof n.normalized!=='string'||Buffer.byteLength(n.normalized)>32768||!n.parameterMap||!n.symbolMap||!Array.isArray(n.ranges)||n.ranges.length>512)return block('CSHARP_INTERVAL_REPORT_INVALID');
  if(signal?.aborted||hash(await readFile(submitted))!==sourceSha256||hash(await readFile(helperPath))!==tool.helperSha256||(await registerCSharpIntervalToolchain({signal,dotnetPath})).toolchainSha256!==expectedToolchainSha256)return block('CSHARP_INTERVAL_TOOLCHAIN_CHANGED');
  const observed=analyzeNormalizedIntegerEvidence(n,input,'CSHARP');if(!mode||observed.status!=='INTERVALS_OBSERVED')return observed;
  let answer;
  if(mode==='progress')answer=await proveNormalizedLoopProgress(n,input,observed,solver,{signal});
  else{
   const generated={source:n.normalized,sourceSha256:hash(n.normalized),revisionSha256,path:'generated.js',inputs:Object.fromEntries(Object.keys(n.parameterMap).map(k=>[n.parameterMap[k],input.inputs[k]]))};
   const formal=await verifyClosedIntegerInterval(generated,solver,{signal,claimedInterval});
   answer=formal.status!=='CLOSED_INTERVAL_MODEL_VERIFIED'?{status:'INCONCLUSIVE',reason:formal.reason??'CSHARP_INTERVAL_MODEL_UNCONFIRMED',scope:observed.scope,sourceProved:false,...flags}:{status:'CLOSED_CSHARP_INTERVAL_MODEL_VERIFIED',scope:observed.scope,returnInterval:formal.returnInterval,abstractReturnInterval:observed.returnInterval,querySha256:formal.querySha256,arithmeticChecks:formal.arithmeticChecks,solver:formal.solver,sourceProved:false,...flags};
  }
  if(signal?.aborted||(await registerCSharpIntervalToolchain({signal,dotnetPath})).toolchainSha256!==expectedToolchainSha256)return block('CSHARP_INTERVAL_TOOLCHAIN_CHANGED');
  return answer;
 }catch{return block('CSHARP_INTERVAL_OBSERVATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
