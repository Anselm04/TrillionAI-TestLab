import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdir,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname,isAbsolute,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const helper=fileURLToPath(new URL('../tools/CSharpClosedSemantics.cs',import.meta.url));
const sdk='8.0.408',referencePack='8.0.15';
const keys=new Set(['files','revisionSha256','expectedToolchainSha256','signal']);
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const globalJson=JSON.stringify({sdk:{version:sdk,rollForward:'disable'}});
const nugetConfig='<configuration><packageSources><clear/></packageSources></configuration>';
const escapeXml=s=>s.replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&apos;'}[c]));
function project(common,csharp){return '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net8.0</TargetFramework><ImplicitUsings>disable</ImplicitUsings><Nullable>enable</Nullable><UseSharedCompilation>false</UseSharedCompilation><NuGetAudit>false</NuGetAudit><RestoreSources></RestoreSources></PropertyGroup><ItemGroup><Reference Include="Microsoft.CodeAnalysis"><HintPath>'+escapeXml(common)+'</HintPath></Reference><Reference Include="Microsoft.CodeAnalysis.CSharp"><HintPath>'+escapeXml(csharp)+'</HintPath></Reference></ItemGroup></Project>';}
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Absolute enrolled tool required');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>128*1024*1024)throw Error('Artifact budget');
 const digest=createHash('sha256');let size=0;
 for await(const chunk of createReadStream(resolved)){size+=chunk.length;if(size>128*1024*1024)throw Error('Artifact budget');digest.update(chunk);}
 const after=await lstat(resolved);
 if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:digest.digest('hex')};
}
const run=(binary,args,cwd,signal,timeoutMs=60000,outputLimit=128000)=>runBoundedProcess({binary:'/usr/bin/env',
 args:['DOTNET_CLI_TELEMETRY_OPTOUT=1','DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1','DOTNET_NOLOGO=1','DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true','DOTNET_MULTILEVEL_LOOKUP=0','DOTNET_ROOT='+dirname(binary),'DOTNET_CLI_HOME='+cwd,'HOME='+cwd,'NUGET_PACKAGES='+join(cwd,'packages'),binary,...args],cwd,signal,timeoutMs,outputLimit});
export async function registerCSharpSemanticToolchain({signal,dotnetPath=process.env.TESTLAB_DOTNET_BIN}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Toolchain unavailable');
 const binary=await pin(dotnetPath),root=dirname(binary.path);
 const common=await pin(join(root,'sdk',sdk,'Roslyn','bincore','Microsoft.CodeAnalysis.dll'));
 const csharp=await pin(join(root,'sdk',sdk,'Roslyn','bincore','Microsoft.CodeAnalysis.CSharp.dll'));
 const reference=await pin(join(root,'packs','Microsoft.NETCore.App.Ref',referencePack,'ref','net8.0','System.Runtime.dll'));
 const helperPin=await pin(helper);
 const cwd=await mkdtemp(join(tmpdir(),'testlab-csharp-register-'));
 try{
  await writeFile(join(cwd,'global.json'),globalJson,{mode:0o600,flag:'wx'});
  const result=await run(binary.path,['--version'],cwd,signal,10000,4000);
  if(!good(result)||result.output.trim()!==sdk)throw Error('SDK version mismatch');
  const identity={schemaVersion:1,compiler:'Roslyn',sdk,referencePack,binary,common,csharp,reference,helper:helperPin,
   trustedProjectSha256:hash(project(common.path,csharp.path)+globalJson+nugetConfig)};
  return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
 }finally{await rm(cwd,{recursive:true,force:true});}
}
function admitted(files){
 if(!Array.isArray(files)||!files.length||files.length>8)return null;
 let total=0;const paths=new Set(),result=[];
 for(const f of files){
  if(!f||Object.keys(f).length!==2||typeof f.path!=='string'||typeof f.source!=='string'||
     f.path.length>200||!(/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.cs$/.test(f.path))||paths.has(f.path.toLowerCase())||
     f.source.length<1||f.source.length>8192||!/^[\x09\x0a\x0d\x20-\x7e]*$/.test(f.source)||/#/.test(f.source))return null;
  // Conservative delimiter budget before handing strings to the compiler.
  // Comments are not stripped here; over-budget trivia is refused too.
  let depth=0;for(const char of f.source){if(char==='('||char==='{'){if(++depth>64)return null;}else if(char===')'||char==='}')depth=Math.max(0,depth-1);}
  total+=f.source.length;if(total>32768)return null;paths.add(f.path.toLowerCase());result.push({path:f.path,source:f.source});
 }
 return result.sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
}
function validated(report,files){
 const source=new Map(files.map(f=>[f.path,f.source]));
 const range=r=>r&&source.has(r.path)&&Number.isInteger(r.startByte)&&Number.isInteger(r.endByte)&&r.startByte>=0&&r.endByte>=r.startByte&&r.endByte<=source.get(r.path).length;
 const scalar=t=>['int','long','bool','void'].includes(t);
 if(report.status==='UNSUPPORTED_SOURCE')return {status:'UNSUPPORTED_SOURCE'};
 if(report.status==='COMPILER_REJECTED'&&Array.isArray(report.diagnostics)&&report.diagnostics.length>0&&report.diagnostics.length<=64&&report.diagnostics.every(d=>/^CS\d{4}$/.test(d.code)&&range(d.range)))return report;
 if(report.status!=='SEMANTICS_OBSERVED'||!Array.isArray(report.declarations)||!Array.isArray(report.references)||!Array.isArray(report.calls)||!Array.isArray(report.dependencies)||
  report.declarations.length>512||report.references.length>1024||report.calls.length>256||report.dependencies.length>256)throw Error('Unexpected semantic report');
 const byId=new Map();
 for(const d of report.declarations){
  if(!range(d.range)||typeof d.name!=='string'||d.id!==d.range.path+':'+d.range.startByte+':'+d.range.endByte||byId.has(d.id)||
   !['CLASS','METHOD','PARAMETER','LOCAL'].includes(d.kind)||source.get(d.range.path).slice(d.range.startByte,d.range.endByte)!==d.name||
   !(scalar(d.type)||d.type==='submitted-class'&&d.kind==='CLASS')||
   (d.kind==='METHOD'?!(Array.isArray(d.parameters)&&d.parameters.every(scalar)):d.parameters!==null))throw Error('Invalid declaration');
  byId.set(d.id,d);
 }
 for(const r of report.references){
  const d=byId.get(r.declarationId);
  if(!d||!['PARAMETER','LOCAL'].includes(d.kind)||d.type!==r.type||!range(r.range)||source.get(r.range.path).slice(r.range.startByte,r.range.endByte)!==d.name)throw Error('Invalid reference');
 }
 const expectedEdges=new Set();
 for(const call of report.calls){
  const target=byId.get(call.targetId),caller=byId.get(call.callerId);
  if(target?.kind!=='METHOD'||caller?.kind!=='METHOD'||target.type!==call.returnType||!range(call.range)||caller.range.path!==call.range.path||
    !Array.isArray(call.arguments)||call.arguments.length!==target.parameters.length||
    call.arguments.some((a,i)=>!range(a.range)||a.range.path!==call.range.path||a.range.startByte<call.range.startByte||a.range.endByte>call.range.endByte||
       !scalar(a.type)||a.convertedType!==target.parameters[i]||a.parameterType!==target.parameters[i]))throw Error('Invalid call binding');
  if(call.range.path!==target.range.path)expectedEdges.add(JSON.stringify({from:call.range.path,to:target.range.path}));
 }
 const actualEdges=new Set(report.dependencies.map(e=>JSON.stringify({from:e.from,to:e.to})));
 if(actualEdges.size!==report.dependencies.length||actualEdges.size!==expectedEdges.size||[...expectedEdges].some(e=>!actualEdges.has(e)))throw Error('Invalid dependency projection');
 return report;
}
function validatedAsync(report,files){
 const sources=new Map(files.map(f=>[f.path,f.source]));
 const range=r=>r&&sources.has(r.path)&&Number.isSafeInteger(r.startByte)&&Number.isSafeInteger(r.endByte)&&r.startByte>=0&&r.endByte>=r.startByte&&r.endByte<=sources.get(r.path).length;
 if(['UNSUPPORTED_SOURCE','COMPILER_REJECTED'].includes(report.status))return validated(report,files);
 if(!['ASYNC_OBSERVED','ASYNC_PARTIAL'].includes(report.status)||!Array.isArray(report.calls)||report.calls.length>128||
    !Array.isArray(report.findings)||report.findings.length>128||!Array.isArray(report.diagnosticCodes)||report.diagnosticCodes.length>64||
    report.diagnosticCodes.some(c=>!/^CS\d{4}$/.test(c)))throw Error('Unexpected async report');
 for(const c of report.calls){
  if(!range(c.range)||!range(c.targetRange)||typeof c.callee!=='string'||sources.get(c.targetRange.path).slice(c.targetRange.startByte,c.targetRange.endByte)!==c.callee||
     !/^System\.Threading\.Tasks\.Task(?:<(?:int|long|bool)>)?$/.test(c.taskType)||
     !['AWAITED','FORWARDED','FLOATING','STORED_UNRESOLVED','STORED_AND_AWAITED','UNRESOLVED_CONSUMPTION'].includes(c.disposition)||
     (c.disposition==='STORED_AND_AWAITED'?!range(c.consumerRange)||c.consumerRange.path!==c.range.path:c.consumerRange!==null))throw Error('Invalid async observation');
 }
 const floating=report.calls.filter(c=>c.disposition==='FLOATING').map(c=>JSON.stringify({code:'FLOATING_TASK',range:c.range}));
 if(report.findings.length!==floating.length||report.findings.some((f,i)=>JSON.stringify(f)!==floating[i]))throw Error('Invalid floating observations');
 if(report.status==='ASYNC_OBSERVED'&&(!report.calls.length||report.calls.some(c=>c.disposition.includes('UNRESOLVED'))))throw Error('Unresolved async observation');
 return report;
}
export async function observeClosedCSharpSemantics(input={}){return observeClosed(input,false);}
export async function observeClosedCSharpAsyncSemantics(input={}){return observeClosed(input,true);}
async function observeClosed(input,asyncProfile){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {revisionSha256,expectedToolchainSha256,signal}=input,files=admitted(input.files);
 if(!files)return blocked('SOURCE_ADMISSION_REJECTED');
 if(signal?.aborted)return blocked('CANCELLED');
 let tool;try{tool=await registerCSharpSemanticToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const manifest=files.map(f=>({path:f.path,sourceSha256:hash(f.source),bytes:f.source.length})),serialized=JSON.stringify(files);
 const scope={revisionSha256,manifest,manifestSha256:hash(JSON.stringify(manifest)),configurationSha256:hash(JSON.stringify({languageVersion:'CSharp12',outputKind:'DynamicallyLinkedLibrary',allowUnsafe:false,emit:false,admission:asyncProfile?'closed-ascii-static-async-task-v1':'closed-ascii-static-scalar-v1'})),toolchainSha256:expectedToolchainSha256};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-csharp-closed-'));
 try{
  const projectDir=join(cwd,'tool');await mkdir(projectDir,{mode:0o700});
  const requestPath=join(cwd,'input.json');
  await Promise.all([
   writeFile(join(projectDir,'global.json'),globalJson,{mode:0o600,flag:'wx'}),writeFile(join(projectDir,'NuGet.Config'),nugetConfig,{mode:0o600,flag:'wx'}),
   writeFile(join(projectDir,'Probe.csproj'),project(tool.common.path,tool.csharp.path),{mode:0o600,flag:'wx'}),
   writeFile(join(projectDir,'Program.cs'),await readFile(helper),{mode:0o600,flag:'wx'}),
   writeFile(requestPath,serialized,{mode:0o600,flag:'wx'})
  ]);
  if(hash(await readFile(join(projectDir,'Program.cs')))!==tool.helper.sha256)return blocked('HELPER_CHANGED');
  const restored=await run(tool.binary.path,['restore','Probe.csproj','--configfile','NuGet.Config','--ignore-failed-sources'],projectDir,signal);
  if(!good(restored))return blocked('TRUSTED_HELPER_BUILD_UNCONFIRMED');
  const built=await run(tool.binary.path,['build','Probe.csproj','--no-restore','--disable-build-servers','-c','Release'],projectDir,signal);
  if(!good(built))return blocked('TRUSTED_HELPER_BUILD_UNCONFIRMED');
  const dll=join(projectDir,'bin','Release','net8.0','Probe.dll');
  const result=await run(tool.binary.path,[dll,requestPath,tool.reference.path,...(asyncProfile?['--async']:[])],projectDir,signal,15000,262144);
  if(signal?.aborted)return blocked('CANCELLED');
  if(!good(result))return blocked('OBSERVATION_UNCONFIRMED');
  if(hash(await readFile(requestPath))!==hash(serialized)||(await registerCSharpSemanticToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  const observation=(asyncProfile?validatedAsync:validated)(JSON.parse(result.output),files);
  if(observation.status==='UNSUPPORTED_SOURCE')return blocked('UNSUPPORTED_SOURCE');
  return {status:observation.status,scope,observation,observationSha256:hash(JSON.stringify(observation)),...flags,
    limitations:[asyncProfile?'Bounded ASCII closed static Task calls including direct await/forwarding; no scheduling or race proof, submitted emission or execution':'Bounded ASCII closed static C# methods; no external project, imports, packages, generators or customer assembly emission/execution','Local SDK and selected compiler/reference artifact pins; not full independent host qualification or proof']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
