import {createHash} from 'node:crypto';
import {lstat,mkdir,mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {dirname,isAbsolute,join} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {registerCSharpIntervalToolchain} from './csharp-interval-analysis.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const helper=fileURLToPath(new URL('../tools/CSharpSecurityProbe.cs',import.meta.url));
const flags={executed:false,executedCustomerSource:false,vulnerabilityFree:'NOT_CLAIMED',productionReady:false,deploymentAuthorized:false};
const block=reason=>({status:'BLOCKED',reason,...flags});
const config=JSON.stringify({runtimeOptions:{tfm:'net8.0',framework:{name:'Microsoft.NETCore.App',version:'8.0.15'},rollForward:'Disable'}});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const run=(binary,args,cwd,signal,timeoutMs)=>runBoundedProcess({binary:'/usr/bin/env',args:['DOTNET_CLI_TELEMETRY_OPTOUT=1','DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1','DOTNET_NOLOGO=1','DOTNET_MULTILEVEL_LOOKUP=0','DOTNET_ROOT='+dirname(binary),'DOTNET_CLI_HOME='+cwd,'HOME='+cwd,'TMPDIR='+cwd,'TMP='+cwd,'TEMP='+cwd,'XDG_CACHE_HOME='+join(cwd,'cache'),binary,...args],cwd,signal,timeoutMs,outputLimit:131072});
const compilerArgs=(native,runtime,artifact,source)=>['exec','--runtimeconfig',runtime,'--depsfile',native.cscDeps.path,native.csc.path,'-nologo','-target:exe','-out:'+artifact,'-nostdlib+','-deterministic+','-nullable:enable','-langversion:12','-reference:'+native.common.path,'-reference:'+native.csharp.path,...native.references.map(r=>'-reference:'+r.path),source];
const apiGroups={
 PROCESS:['System.Diagnostics.Process.Start','System.Diagnostics.ProcessStartInfo..ctor'],
 FILE:['System.IO.File.ReadAllText','System.IO.File.ReadAllBytes','System.IO.File.WriteAllText','System.IO.File.Delete','System.IO.Directory.Delete'],
 DIGEST:['System.Security.Cryptography.MD5.Create','System.Security.Cryptography.SHA1.Create','System.Security.Cryptography.HashAlgorithm.Create'],
 HTTP:['System.Net.Http.HttpClient.GetAsync','System.Net.Http.HttpClient.PostAsync'],
 SERIAL:['System.Runtime.Serialization.Formatters.Binary.BinaryFormatter.Deserialize'],
 LOAD:['System.Reflection.Assembly.Load','System.Reflection.Assembly.LoadFrom']
};
const rules={DYNAMIC_PROCESS_TARGET_REVIEW:apiGroups.PROCESS,SHELL_PROCESS_REVIEW:apiGroups.PROCESS,PROCESS_CONFIGURATION_REVIEW:apiGroups.PROCESS,DYNAMIC_FILE_PATH_REVIEW:apiGroups.FILE,WEAK_DIGEST_API_REVIEW:apiGroups.DIGEST,DYNAMIC_DIGEST_ALGORITHM_REVIEW:[apiGroups.DIGEST[2]],OUTBOUND_HTTP_API_REVIEW:apiGroups.HTTP,DESERIALIZATION_API_REVIEW:apiGroups.SERIAL,DYNAMIC_ASSEMBLY_LOAD_REVIEW:apiGroups.LOAD,INDIRECT_ENROLLED_API_REVIEW:Object.values(apiGroups).flat()};
const profile='PINNED_ROSLYN_TYPED_API_SECURITY_REVIEW';
async function bytes(path,limit=128*1024*1024){
 const before=await lstat(path);if(!before.isFile()||before.size<1||before.size>limit)throw Error('Artifact budget');
 const v=await readFile(path),after=await lstat(path);if(v.length!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');return v;
}
export async function registerCSharpSecurityToolchain({signal,dotnetPath}={}){
 const base=await registerCSharpIntervalToolchain({signal,dotnetPath}),body={base,helperSha256:hash(await bytes(helper,32768)),configurationSha256:hash(JSON.stringify({config,compilerArgs:compilerArgs(base.native,'runtime.json','Probe.dll','Program.cs'),rules,profile,execution:false,references:'PINNED_FRAMEWORK_PACK'}))};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
function canonicalFindings(list,size){
 if(!Array.isArray(list)||list.length>128)return null;
 const result=[],seen=new Set();let prev=null;
 for(const f of list){
  if(!f||Object.keys(f).sort().join(',')!=='api,endByte,rule,startByte'||!Object.hasOwn(rules,f.rule)||!rules[f.rule].includes(f.api)||!Number.isSafeInteger(f.startByte)||!Number.isSafeInteger(f.endByte)||f.startByte<0||f.endByte<=f.startByte||f.endByte>size)return null;
  const k=JSON.stringify(f);if(seen.has(k)||prev&&(f.startByte<prev.startByte||f.startByte===prev.startByte&&(f.endByte<prev.endByte||f.endByte===prev.endByte&&f.rule<prev.rule)))return null;
  seen.add(k);prev=f;result.push({rule:f.rule,api:f.api,startByte:f.startByte,endByte:f.endByte});
 }return result;
}
const reasonPattern=/^[A-Z][A-Z0-9_]{0,79}$/;
export async function observeCSharpSecurity(input={},options={}){
 if(!input||Object.keys(input).some(k=>!['source','sourceSha256','revisionSha256','path','expectedToolchainSha256','signal'].includes(k))||typeof input.source!=='string'||input.source.length<1||input.source.length>32768||
 typeof input.path!=='string'||input.path.length>256||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.cs$/.test(input.path)||![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(x=>typeof x==='string'&&sha.test(x))||hash(input.source)!==input.sourceSha256||input.signal?.aborted)return block('INVALID_CSHARP_SECURITY_REQUEST');
 const {source,sourceSha256,revisionSha256,path,expectedToolchainSha256,signal}=input;
 if(!/^[\x09\x0a\x20-\x7e]+$/.test(source)||/[#\\]/.test(source))return block('OUTSIDE_CLOSED_CSHARP_SECURITY_SOURCE');
 let tool;try{tool=await registerCSharpSecurityToolchain({...options,signal});}catch{return block('CSHARP_SECURITY_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('CSHARP_SECURITY_TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-csharp-security-'));
 try{
  const native=tool.base.native,binary=native.binary.path,build=join(cwd,'probe'),submitted=join(cwd,'submitted.cs'),program=join(build,'Program.cs'),runtime=join(build,'Probe.runtimeconfig.json'),artifact=join(build,'Probe.dll'),referenceManifest=join(build,'references.txt'),referenceList=native.references.map(p=>p.path).join('\n')+'\n';
  await mkdir(build,{mode:0o700});const src=await bytes(helper,32768);if(hash(src)!==tool.helperSha256)return block('EVIDENCE_CHANGED');
  for(const [p,v] of [[submitted,source],[program,src],[runtime,config],[referenceManifest,referenceList]])await writeFile(p,v,{mode:0o600,flag:'wx'});
  for(const [name,p] of [['Microsoft.CodeAnalysis.dll',native.common],['Microsoft.CodeAnalysis.CSharp.dll',native.csharp]]){const v=await bytes(p.path);if(hash(v)!==p.sha256)return block('EVIDENCE_CHANGED');await writeFile(join(build,name),v,{mode:0o600,flag:'wx'});}
  const compiled=await run(binary,compilerArgs(native,runtime,artifact,program),build,signal,30000);if(!good(compiled))return block('TRUSTED_HELPER_COMPILE_UNCONFIRMED');
  const artifactSha256=hash(await bytes(artifact,4*1024*1024)),r=await run(binary,['exec','--runtimeconfig',runtime,artifact,submitted,referenceManifest],build,signal,20000);
  if(!good(r))return block('CSHARP_SECURITY_WORKER_UNCONFIRMED');
  const observed=JSON.parse(r.output),findings=canonicalFindings(observed.findings,source.length);
  if(!findings||!['OBSERVED','TYPE_ERRORS','BLOCKED'].includes(observed.status)||(observed.status==='OBSERVED'?observed.reason!==null:!reasonPattern.test(observed.reason??'')||findings.length))return block('INVALID_NATIVE_REPORT');
  if(signal?.aborted||hash(await bytes(submitted,32768))!==sourceSha256||hash(await bytes(program,32768))!==tool.helperSha256||hash(await bytes(runtime,4096))!==hash(config)||hash(await bytes(referenceManifest,65536))!==hash(referenceList)||hash(await bytes(artifact,4*1024*1024))!==artifactSha256||hash(await bytes(join(build,'Microsoft.CodeAnalysis.dll')))!==native.common.sha256||hash(await bytes(join(build,'Microsoft.CodeAnalysis.CSharp.dll')))!==native.csharp.sha256||(await registerCSharpSecurityToolchain({...options,signal})).toolchainSha256!==expectedToolchainSha256)return block('CSHARP_SECURITY_EVIDENCE_CHANGED');
  return {status:observed.status,reason:observed.reason,scope:{path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,profile},findings,...flags};
 }catch{return block('CSHARP_SECURITY_OBSERVATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
export function createCSharpSecuritySampleAdapter(options={}){
 if(Object.keys(options).sort().join(',')!=='binary,expectedToolchainSha256'||typeof options.binary!=='string'||!isAbsolute(options.binary)||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned C# security compiler required');
 const {binary,expectedToolchainSha256}=options;
 const bind=sample=>{
  if(!sample||typeof sample.path!=='string'||sample.path.length>256||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.cs$/.test(sample.path)||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||sample.source.length<1||sample.source.length>32768)throw Error('Immutable C# security sample required');
  const source=Buffer.from(sample.source);if(!Buffer.from(source.toString('utf8')).equals(source))throw Error('Invalid C# security UTF-8');return {path:sample.path,revisionSha256:sample.revisionSha256,sourceSha256:hash(source),source};
 };
 const evidence=(bound,status,findings,reason)=>({schemaVersion:1,status,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,scope:profile,findings,reason,...flags});
 return {id:'isolated-csharp-native-security-api-review',language:'csharp',mode:'native-roslyn-security-api-review',toolchain:'csharp-security:'+expectedToolchainSha256,passingStatuses:Object.freeze(['OBSERVED']),bind,
  canonicalize(report,bound){
   if(!report||!['OBSERVED','TYPE_ERRORS','BLOCKED'].includes(report.status))return null;
   const f=canonicalFindings(report.findings,bound.source.length);if(!f||(report.status==='OBSERVED'?report.reason!==null:!reasonPattern.test(report.reason??'')||f.length))return null;
   const canonical=evidence(bound,report.status,f,report.reason);return JSON.stringify(report)===JSON.stringify(canonical)?canonical:null;
  },
  async observe(bound){
   const r=await observeCSharpSecurity({path:bound.path,source:bound.source.toString('utf8'),sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,expectedToolchainSha256},{dotnetPath:binary});
   if(!r.scope)return evidence(bound,'BLOCKED',[],reasonPattern.test(r.reason??'')?r.reason:'CSHARP_SECURITY_UNCONFIRMED');
   if(r.scope.path!==bound.path||r.scope.sourceSha256!==bound.sourceSha256||r.scope.revisionSha256!==bound.revisionSha256||r.scope.toolchainSha256!==expectedToolchainSha256)throw Error('C# security scope mismatch');
   return evidence(bound,r.status,r.findings,r.reason);
  }
 };
}
