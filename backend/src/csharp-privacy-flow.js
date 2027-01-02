import {createHash} from 'node:crypto';
import {lstat,mkdtemp,mkdir,rm,writeFile,readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {tmpdir} from 'node:os';
import {dirname,isAbsolute,join} from 'node:path';
import {registerCSharpIntervalToolchain} from './csharp-interval-analysis.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/,name=/^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===k;
const same=(x,y)=>JSON.stringify(x)===JSON.stringify(y),reason=/^[A-Z][A-Z0-9_]{0,79}$/;
const flags={executed:false,executedCustomerSource:false,sourceProved:false,productionReady:false,deploymentAuthorized:false};
const helper=fileURLToPath(new URL('../tools/CSharpPrivacyProbe.cs',import.meta.url));
const scopeLabel='CLOSED_CSHARP_NATIVE_STRING_FLOW_TO_DECLARED_SINKS';
const blocked=why=>({status:'BLOCKED',reason:why,flows:[],...flags});
function policyOf(p){
 if(!exact(p,'entryFunction,sensitiveParameters,sinks')||typeof p.entryFunction!=='string'||!name.test(p.entryFunction)||!Array.isArray(p.sensitiveParameters)||p.sensitiveParameters.length<1||p.sensitiveParameters.length>16||p.sensitiveParameters.some(i=>!Number.isInteger(i)||i<0||i>15)||new Set(p.sensitiveParameters).size!==p.sensitiveParameters.length||!Array.isArray(p.sinks)||p.sinks.length<1||p.sinks.length>16)throw Error('Invalid flow policy');
 const seen=new Set();for(const s of p.sinks){if(!exact(s,'authorized,function')||typeof s.function!=='string'||!name.test(s.function)||s.function===p.entryFunction||seen.has(s.function)||typeof s.authorized!=='boolean')throw Error('Invalid sink policy');seen.add(s.function);}
 return {entryFunction:p.entryFunction,sensitiveParameters:[...p.sensitiveParameters].sort((a,b)=>a-b),sinks:p.sinks.map(s=>({function:s.function,authorized:s.authorized})).sort((a,b)=>a.function.localeCompare(b.function,'en'))};
}
const config=JSON.stringify({runtimeOptions:{tfm:'net8.0',framework:{name:'Microsoft.NETCore.App',version:'8.0.15'},rollForward:'Disable'}});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const run=(binary,args,cwd,signal,timeoutMs)=>runBoundedProcess({binary:'/usr/bin/env',args:['DOTNET_CLI_TELEMETRY_OPTOUT=1','DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1','DOTNET_NOLOGO=1','DOTNET_MULTILEVEL_LOOKUP=0','DOTNET_ROOT='+dirname(binary),'DOTNET_CLI_HOME='+cwd,'HOME='+cwd,'TMPDIR='+cwd,'TMP='+cwd,'TEMP='+cwd,'XDG_CACHE_HOME='+join(cwd,'cache'),binary,...args],cwd,signal,timeoutMs,outputLimit:131072});
const compilerArgs=(native,runtime,artifact,source)=>['exec','--runtimeconfig',runtime,'--depsfile',native.cscDeps.path,native.csc.path,'-nologo','-target:exe','-out:'+artifact,'-nostdlib+','-deterministic+','-nullable:enable','-langversion:12','-reference:'+native.common.path,'-reference:'+native.csharp.path,...native.references.map(r=>'-reference:'+r.path),source];
async function bytes(path,limit=128*1024*1024){
 const before=await lstat(path);if(!before.isFile()||before.size<1||before.size>limit)throw Error('Artifact budget');
 const v=await readFile(path),after=await lstat(path);if(v.length!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');return v;
}
export async function registerCSharpPrivacyToolchain({signal,dotnetPath}={}){
 const base=await registerCSharpIntervalToolchain({signal,dotnetPath}),body={base,helperSha256:hash(await bytes(helper,32768)),configuration:scopeLabel,implementationSha256:hash(await readFile(new URL(import.meta.url)))};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
function canonicalFlows(flows,source,policy){
 if(!Array.isArray(flows)||flows.length>128)return null;
 const bytes=Buffer.from(source),span=s=>exact(s,'endByte,startByte')&&Number.isInteger(s.startByte)&&Number.isInteger(s.endByte)&&s.startByte>=0&&s.endByte>s.startByte&&s.endByte<=bytes.length,part=s=>bytes.subarray(s.startByte,s.endByte).toString('utf8');
 const out=[];for(const f of flows){
  if(!exact(f,'argumentIndex,argumentRange,authorization,callRange,classification,origin,sink,sinkDeclarationRange,trail'))return null;
  const sink=policy.sinks.find(s=>s.function===f.sink);
  if(!sink||sink.authorized!==f.authorization||!['PUBLIC','SENSITIVE'].includes(f.origin)||f.classification!==(f.origin==='PUBLIC'?'PUBLIC':f.authorization?'AUTHORIZED':'LEAK')||!Number.isInteger(f.argumentIndex)||f.argumentIndex<0||f.argumentIndex>15||
   ![f.callRange,f.argumentRange,f.sinkDeclarationRange].every(span)||f.argumentRange.startByte<f.callRange.startByte||f.argumentRange.endByte>f.callRange.endByte||!part(f.sinkDeclarationRange).includes(f.sink)||!Array.isArray(f.trail)||f.trail.length<1||f.trail.length>32||!f.trail.every(span))return null;
  out.push({sink:f.sink,argumentIndex:f.argumentIndex,origin:f.origin,classification:f.classification,authorization:f.authorization,callRange:f.callRange,argumentRange:f.argumentRange,sinkDeclarationRange:f.sinkDeclarationRange,trail:f.trail});
 }
 return out;
}
export async function observeCSharpPrivacyFlow(input={},options={}){
 if(!input||Object.keys(input).some(k=>!['source','sourceSha256','revisionSha256','path','expectedToolchainSha256','policy','signal'].includes(k))||typeof input.source!=='string'||!input.source.isWellFormed()||!input.source.length||Buffer.byteLength(input.source)>32768||typeof input.path!=='string'||input.path.length>256||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.cs$/.test(input.path)||![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(x=>typeof x==='string'&&sha.test(x))||hash(input.source)!==input.sourceSha256||input.signal?.aborted)return blocked('INVALID_CSHARP_FLOW_REQUEST');
 const {path,source,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input;let policy,tool,cwd;
 if(!/^[\x09\x0a\x20-\x7e]+$/.test(source)||/[#\\]/.test(source))return blocked('OUTSIDE_CLOSED_CSHARP_FLOW');
 try{policy=policyOf(input.policy);}catch{return blocked('INVALID_CSHARP_FLOW_POLICY');}
 try{tool=await registerCSharpPrivacyToolchain({...options,signal});}catch{return blocked('CSHARP_FLOW_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('CSHARP_FLOW_TOOLCHAIN_MISMATCH');
 try{
  cwd=await mkdtemp(join(tmpdir(),'testlab-csharp-privacy-'));
  const native=tool.base.native,binary=native.binary.path,build=join(cwd,'probe'),submitted=join(cwd,'submitted.cs'),program=join(build,'Program.cs'),runtime=join(build,'Probe.runtimeconfig.json'),artifact=join(build,'Probe.dll'),referenceManifest=join(build,'references.txt'),referenceList=native.references.map(p=>p.path).join('\n')+'\n';
  await mkdir(build,{mode:0o700});const src=await bytes(helper,32768);if(hash(src)!==tool.helperSha256)return blocked('CSHARP_FLOW_TOOLCHAIN_CHANGED');
  for(const [p,v] of [[submitted,source],[program,src],[runtime,config],[referenceManifest,referenceList]])await writeFile(p,v,{mode:0o600,flag:'wx'});
  for(const [name,p] of [['Microsoft.CodeAnalysis.dll',native.common],['Microsoft.CodeAnalysis.CSharp.dll',native.csharp]]){const v=await bytes(p.path);if(hash(v)!==p.sha256)return blocked('CSHARP_FLOW_TOOLCHAIN_CHANGED');await writeFile(join(build,name),v,{mode:0o600,flag:'wx'});}
  const compiled=await run(binary,compilerArgs(native,runtime,artifact,program),build,signal,30000);if(!good(compiled))return blocked('TRUSTED_HELPER_COMPILE_UNCONFIRMED');
  const artifactSha256=hash(await bytes(artifact,4*1024*1024)),r=await run(binary,['exec','--runtimeconfig',runtime,artifact,submitted,referenceManifest,policy.entryFunction,policy.sensitiveParameters.join(','),policy.sinks.map(s=>s.function+':'+s.authorized).join(',')],build,signal,20000);
  if(!good(r))return blocked('CSHARP_FLOW_WORKER_UNCONFIRMED');
  const observed=JSON.parse(r.output),flows=canonicalFlows(observed.flows,source,policy),status=observed.status,why=observed.reason,positive=['SCOPED_FLOW_RECORDED','LEAK_OBSERVED'].includes(status);
  if(!flows||!['SCOPED_FLOW_RECORDED','LEAK_OBSERVED','TYPE_ERRORS','BLOCKED'].includes(status)||(positive?why!==null||!flows.length||flows.some(f=>f.classification==='LEAK')!==(status==='LEAK_OBSERVED'):!reason.test(why??'')||flows.length!==0))return blocked('CSHARP_FLOW_REPORT_INVALID');
  if(signal?.aborted||hash(await bytes(submitted,32768))!==sourceSha256||hash(await bytes(program,32768))!==tool.helperSha256||hash(await bytes(runtime,4096))!==hash(config)||hash(await bytes(referenceManifest,65536))!==hash(referenceList)||hash(await bytes(artifact,4*1024*1024))!==artifactSha256||hash(await bytes(join(build,'Microsoft.CodeAnalysis.dll')))!==native.common.sha256||hash(await bytes(join(build,'Microsoft.CodeAnalysis.CSharp.dll')))!==native.csharp.sha256||(await registerCSharpPrivacyToolchain({...options,signal})).toolchainSha256!==expectedToolchainSha256)return blocked('CSHARP_FLOW_TOOLCHAIN_CHANGED');
  return {status,reason:why??null,scope:{path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,policySha256:hash(JSON.stringify(policy)),profile:scopeLabel},flows,...flags};
 }catch{return blocked('CSHARP_FLOW_OBSERVATION_UNCONFIRMED');}finally{if(cwd)await rm(cwd,{recursive:true,force:true});}
}
export function createCSharpPrivacySampleAdapter(options={}){
 if(!exact(options,'binary,expectedToolchainSha256,policy')||typeof options.binary!=='string'||!isAbsolute(options.binary)||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned C# privacy worker required');
 const {binary,expectedToolchainSha256}=options,policy=policyOf(options.policy),policySha256=hash(JSON.stringify(policy));
 const bind=sample=>{
  if(!sample||typeof sample.path!=='string'||sample.path.length>256||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.cs$/.test(sample.path)||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||sample.source.length<1||sample.source.length>32768)throw Error('Immutable C# privacy sample required');
  const source=Buffer.from(sample.source);if(!Buffer.from(source.toString('utf8')).equals(source))throw Error('Invalid C# source UTF-8');return {path:sample.path,revisionSha256:sample.revisionSha256,sourceSha256:hash(source),source};
 };
 const evidence=(bound,status,flows,why)=>({schemaVersion:1,status,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,policySha256,scope:scopeLabel,flows,reason:why,...flags});
 return {id:'isolated-csharp-native-privacy-flow',language:'csharp',mode:'closed-native-privacy-flow',toolchain:'csharp-privacy:'+hash(JSON.stringify([expectedToolchainSha256,policySha256])),passingStatuses:Object.freeze(['SCOPED_FLOW_RECORDED']),bind,
  canonicalize(report,bound){
   if(!report||!['SCOPED_FLOW_RECORDED','LEAK_OBSERVED','TYPE_ERRORS','BLOCKED'].includes(report.status))return null;
   const flows=canonicalFlows(report.flows,bound.source,policy),positive=['SCOPED_FLOW_RECORDED','LEAK_OBSERVED'].includes(report.status);
   if(!flows||(positive?report.reason!==null||!flows.length||flows.some(f=>f.classification==='LEAK')!==(report.status==='LEAK_OBSERVED'):!reason.test(report.reason??'')||flows.length))return null;
   const canonical=evidence(bound,report.status,flows,report.reason);return same(report,canonical)?canonical:null;
  },
  async observe(bound){
   const r=await observeCSharpPrivacyFlow({path:bound.path,source:bound.source.toString('utf8'),sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,expectedToolchainSha256,policy},{dotnetPath:binary});
   if(!r.scope)return evidence(bound,'BLOCKED',[],r.reason??'CSHARP_FLOW_UNCONFIRMED');
   if(r.scope.path!==bound.path||r.scope.sourceSha256!==bound.sourceSha256||r.scope.revisionSha256!==bound.revisionSha256||r.scope.toolchainSha256!==expectedToolchainSha256||r.scope.policySha256!==policySha256||r.executedCustomerSource!==false)throw Error('Unbound C# privacy observation');
   return evidence(bound,r.status,r.flows,r.reason);
  }
 };
}
