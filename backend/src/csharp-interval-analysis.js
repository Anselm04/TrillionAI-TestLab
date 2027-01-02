import {createHash} from 'node:crypto';
import {mkdtemp,mkdir,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {registerCSharpSemanticToolchain} from './csharp-closed-semantics.js';
import {runBoundedProcess} from './bounded-process.js';
import {analyzeNormalizedIntegerEvidence,proveNormalizedLoopProgress} from './normalized-integer-interval-evidence.js';
import {verifyClosedIntegerInterval} from './closed-interval-symbolic.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const helper=fileURLToPath(new URL('../tools/CSharpIntegerIntervalProbe.cs',import.meta.url));
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,terminationProved:false,proof:'ABSTRACT_OVERAPPROXIMATION_ONLY'};
const block=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const globalJson=JSON.stringify({sdk:{version:'8.0.408',rollForward:'disable'}}),nuget='<configuration><packageSources><clear/></packageSources></configuration>';
const escape=x=>x.replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&apos;'}[c]));
const project=t=>'<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net8.0</TargetFramework><Nullable>enable</Nullable><UseSharedCompilation>false</UseSharedCompilation><NuGetAudit>false</NuGetAudit><RestoreSources></RestoreSources></PropertyGroup><ItemGroup><Reference Include="Microsoft.CodeAnalysis"><HintPath>'+escape(t.common.path)+'</HintPath></Reference><Reference Include="Microsoft.CodeAnalysis.CSharp"><HintPath>'+escape(t.csharp.path)+'</HintPath></Reference></ItemGroup></Project>';
const run=(binary,args,cwd,signal,timeoutMs=60000,outputLimit=128000)=>runBoundedProcess({binary:'/usr/bin/env',args:['DOTNET_CLI_TELEMETRY_OPTOUT=1','DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1','DOTNET_NOLOGO=1','DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true','DOTNET_MULTILEVEL_LOOKUP=0','DOTNET_ROOT='+dirname(binary),'DOTNET_CLI_HOME='+cwd,'HOME='+cwd,'NUGET_PACKAGES='+join(cwd,'packages'),binary,...args],cwd,signal,timeoutMs,outputLimit});
export async function registerCSharpIntervalToolchain({signal,dotnetPath}={}){
 const native=await registerCSharpSemanticToolchain({signal,dotnetPath}),source=await readFile(helper);if(source.length>32768)throw Error('C# helper budget');
 const body={native,helperSha256:hash(source),projectSha256:hash(project(native)+globalJson+nuget),configuration:'ROSLYN8_CLOSED_LONG_NO_EMIT'};return {...body,toolchainSha256:hash(JSON.stringify(body))};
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
  const build=join(cwd,'tool');await mkdir(build,{mode:0o700});const submitted=join(cwd,'submitted.cs'),helperPath=join(build,'Program.cs'),bytes=await readFile(helper);
  if(hash(bytes)!==tool.helperSha256)return block('CSHARP_INTERVAL_TOOLCHAIN_CHANGED');
  for(const [name,data] of [['global.json',globalJson],['NuGet.Config',nuget],['Probe.csproj',project(tool.native)],['Program.cs',bytes]])await writeFile(join(build,name),data,{mode:0o600,flag:'wx'});
  await writeFile(submitted,source,{mode:0o600,flag:'wx'});
  const binary=tool.native.binary.path;
  const restore=await run(binary,['restore','Probe.csproj','--configfile','NuGet.Config','--ignore-failed-sources'],build,signal);if(!good(restore))return block('TRUSTED_HELPER_BUILD_UNCONFIRMED');
  const compiled=await run(binary,['build','Probe.csproj','--no-restore','--disable-build-servers','-c','Release'],build,signal);if(!good(compiled))return block('TRUSTED_HELPER_BUILD_UNCONFIRMED');
  const r=await run(binary,[join(build,'bin','Release','net8.0','Probe.dll'),submitted,tool.native.reference.path,path],build,signal,15000,131072);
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
