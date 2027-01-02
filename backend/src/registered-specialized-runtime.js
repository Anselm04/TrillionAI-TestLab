import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname,isAbsolute,join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
const digest=value=>createHash('sha256').update(value).digest('hex');
const sha=/^[a-f0-9]{64}$/;
export const specializedRuntimeLanguages=Object.freeze(['zig','kotlin','julia','matlab','swift','objective-c']);
export const specializedTypeLanguages=Object.freeze(['zig','kotlin','swift','objective-c']);
const ids=new Set(['positive','alternate','wrong-oracle','invalid-source','type-error']);
const inputKeys=new Set(['language','fixtureId','revisionSha256','expectedToolchainSha256','signal']);
const completed=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const terminated=r=>['COMMAND_SUCCEEDED','COMMAND_FAILED'].includes(r.status)&&Number.isInteger(r.exitCode)&&r.terminationConfirmed&&!r.outputTruncated;
const rejected=r=>r.status==='COMMAND_FAILED'&&terminated(r)&&r.exitCode!==0&&r.output.trim().length>0;
const blocked=(reason,executionAttempted=false)=>({status:'BLOCKED',reason,executionAttempted,executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false});
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Absolute enrolled path required');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>512*1024*1024)throw Error('Toolchain artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const bytes of createReadStream(resolved)){size+=bytes.length;if(size>512*1024*1024)throw Error('Artifact budget');h.update(bytes);}
 const after=await lstat(resolved);
 if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
const systemPath=path=>/^\/(usr\/(bin|lib|local|share)|opt\/hostedtoolcache)\//.test(path);
function run(tool,args,cwd,signal,timeoutMs=30000,environment=[]){
 return runBoundedProcess({binary:'/usr/bin/env',args:['HOME='+cwd,'XDG_CACHE_HOME='+join(cwd,'cache'),'JULIA_DEPOT_PATH='+join(cwd,'depot'),'JULIA_LOAD_PATH=@stdlib','JULIA_PKG_OFFLINE=true',...environment,tool,...args],cwd,timeoutMs,outputLimit:32000,signal});
}
async function version(tool,args,signal,environment=[]){
 const root=await mkdtemp(join(tmpdir(),'testlab-specialized-version-'));
 try{const r=await run(tool,args,root,signal,20000,environment);if(!completed(r)||!r.output.trim())throw Error('Tool version unavailable');return r.output.trim();}
 finally{await rm(root,{recursive:true,force:true});}
}
export async function registerSpecializedRuntime(language,{signal,zigPath=process.env.TESTLAB_ZIG_BIN}={}){
 if(!specializedRuntimeLanguages.includes(language)||process.platform!=='linux')throw Error('Unregistered specialized runtime');
 const components=[{role:'environment-wrapper',...await pin('/usr/bin/env')}];let tool,metadata={},v;
 if(language==='zig'){
  tool=await pin(zigPath);
  if(!tool.path.endsWith('/zig-x86_64-linux-0.15.2/zig'))throw Error('Pinned Zig distribution required');
  v=await version(tool.path,['version'],signal);if(v!=='0.15.2')throw Error('Zig version mismatch');
 }else if(language==='kotlin'){
  tool=await pin(process.env.TESTLAB_KOTLIN_BIN);
  if(!tool.path.endsWith('/kotlinc/bin/kotlinc'))throw Error('Pinned Kotlin distribution required');
  const java=await pin(process.env.TESTLAB_KOTLIN_JAVA);if(!systemPath(java.path)||!java.path.endsWith('/bin/java'))throw Error('Unregistered Java launcher');
  const kotlinRoot=dirname(dirname(tool.path));
  components.push({role:'java',...java},{role:'kotlin-compiler',...await pin(join(kotlinRoot,'lib','kotlin-compiler.jar'))},{role:'kotlin-stdlib',...await pin(join(kotlinRoot,'lib','kotlin-stdlib.jar'))});
  metadata={java:java.path,javaHome:dirname(dirname(java.path))};
  v=await version(tool.path,['-version'],signal,['JAVA_HOME='+metadata.javaHome]);if(!/kotlinc-jvm 2\.2\.21\b/.test(v))throw Error('Kotlin version mismatch');
 }else if(language==='julia'){
  tool=await pin(process.env.TESTLAB_JULIA_BIN??'/usr/bin/julia');
  if(!systemPath(tool.path)||!tool.path.endsWith('/bin/julia'))throw Error('Unregistered Julia runtime');
  v=await version(tool.path,['--version'],signal);if(!/julia version 1\.11\.7\b/.test(v))throw Error('Julia version mismatch');
 }else if(language==='matlab'){
  tool=await pin('/usr/bin/octave-cli');if(!systemPath(tool.path))throw Error('Unregistered Octave runtime');
  v=await version(tool.path,['--version'],signal);if(!/GNU Octave/.test(v))throw Error('Expected GNU Octave compatibility runtime');
  metadata={runtimeFamily:'GNU_OCTAVE_MATLAB_COMPATIBLE_SUBSET',notMatlab:true};
 }else if(language==='swift'){
  const launcher=process.env.TESTLAB_SWIFT_BIN??'/usr/bin/swiftc';tool=await pin(launcher);
  if(!systemPath(tool.path)||!launcher.endsWith('/swiftc'))throw Error('Unregistered Swift compiler');
  metadata={launcher};v=await version(launcher,['--version'],signal);if(!/Swift version/.test(v))throw Error('Unable to identify Swift compiler');
 }else{
  tool=await pin('/usr/bin/clang');if(!systemPath(tool.path))throw Error('Unregistered Clang compiler');
  const gcc=await pin('/usr/bin/gcc');
  const include=await version(gcc.path,['-print-file-name=include'],signal),libobjc=await version(gcc.path,['-print-file-name=libobjc.so'],signal);
  if(!include.startsWith('/usr/lib/gcc/')||!isAbsolute(libobjc))throw Error('Objective-C runtime not registered');
  const header=await pin(join(include,'objc','runtime.h')),objc=await pin(libobjc);
  components.push({role:'gcc',...gcc},{role:'objc-runtime',...objc},{role:'objc-header',...header});
  metadata={include,objc:objc.path};v=await version(tool.path,['--version'],signal);
 }
 components.unshift({role:'launcher',...tool});
 const body={schemaVersion:1,language,components,version:v.slice(0,500),metadata};
 return {...body,toolchainSha256:digest(JSON.stringify(body))};
}
function fixture(language,id){
 const alt=id==='alternate',op=alt?'-':'+',expected=id==='wrong-oracle'?11:alt?4:10,bad=id==='type-error';
 let filename,source;
 if(language==='zig'){
  filename='fixture.zig';source='const std = @import("std");\nfn probe(a:i32,b:i32)i32 { return '+(bad?'"bad"':'a '+op+' b')+'; }\npub fn main() void { std.process.exit(@intCast(probe(7,3))); }\n';
 }else if(language==='kotlin'){
  filename='Fixture.kt';source='fun probe(a:Int,b:Int):Int = '+(bad?'"bad"':'a '+op+' b')+'\nfun main() { println("TESTLAB_INT="+probe(7,3)) }\n';
 }else if(language==='julia'){
  filename='fixture.jl';source='probe(a::Int,b::Int)::Int = a '+op+' b\nprintln("TESTLAB_INT=",probe(7,3))\n';
 }else if(language==='matlab'){
  filename='fixture.m';source='a = 7; b = 3; r = a '+op+' b;\nprintf("TESTLAB_INT=%d\\n",r);\n';
 }else if(language==='swift'){
  filename='Fixture.swift';source='func probe(_ a:Int,_ b:Int)->Int {return '+(bad?'"bad"':'a '+op+' b')+'}\nprint("TESTLAB_INT=\\(probe(7,3))")\n';
 }else{
  filename='fixture.m';source='#include <stdio.h>\n__attribute__((objc_root_class))\n@interface Fixture\n+ (int)probe:(int)a with:(int)b;\n@end\n@implementation Fixture\n+ (int)probe:(int)a with:(int)b { return '+(bad?'@"bad"':'a '+op+' b')+'; }\n@end\nint main(void){ printf("TESTLAB_INT=%d\\n",[Fixture probe:7 with:3]); return 0; }\n';
 }
 if(id==='invalid-source')source='@@@ invalid fixture syntax @@@\n';
 return {filename,source,expected};
}
export async function observeSpecializedRuntime(input={}){
 if(!input||Object.keys(input).some(k=>!inputKeys.has(k))||!specializedRuntimeLanguages.includes(input.language)||!ids.has(input.fixtureId)||
    typeof input.revisionSha256!=='string'||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.revisionSha256)||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {language,fixtureId,revisionSha256,expectedToolchainSha256,signal}=input;
 if(fixtureId==='type-error'&&!specializedTypeLanguages.includes(language))return blocked('UNREGISTERED_INPUT');
 if(signal?.aborted)return blocked('CANCELLED');
 let tool;try{tool=await registerSpecializedRuntime(language,{signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const source=fixture(language,fixtureId),compiler=tool.metadata.launcher??tool.components[0].path;
 const directory=await mkdtemp(join(tmpdir(),'testlab-specialized-runtime-'));let attempted=false;
 try{
  const sourcePath=join(directory,source.filename);await writeFile(sourcePath,source.source,{mode:0o600,flag:'wx'});
  let compile=[],exec=compiler,args=[],env=[],artifact=null;
  if(language==='zig'){
   compile=['build-exe',source.filename,'-O','Debug','-femit-bin=fixture.bin','--cache-dir','cache','--global-cache-dir','global-cache'];artifact='fixture.bin';exec=join(directory,artifact);
  }else if(language==='kotlin'){
   compile=[source.filename,'-include-runtime','-d','fixture.jar'];artifact='fixture.jar';exec=tool.metadata.java;args=['-jar',artifact];env=['JAVA_HOME='+tool.metadata.javaHome];
  }else if(language==='julia')args=['--startup-file=no','--history-file=no',source.filename];
  else if(language==='matlab')args=['--quiet','--no-init-file','--no-site-file','--no-history',source.filename];
  else if(language==='swift'){compile=[source.filename,'-o','fixture.bin'];artifact='fixture.bin';exec=join(directory,artifact);}
  else{compile=['-Werror','-fobjc-runtime=gcc','-I',tool.metadata.include,source.filename,tool.metadata.objc,'-o','fixture.bin'];artifact='fixture.bin';exec=join(directory,artifact);}
  const scope={revisionSha256,sourceSha256:digest(source.source),toolchainSha256:expectedToolchainSha256,configurationSha256:digest(JSON.stringify({compile,args,expected:source.expected}))};
  if(compile.length){
   const r=await run(compiler,compile,directory,signal,90000,env);
   if(!completed(r)){
    if(['invalid-source','type-error'].includes(fixtureId)&&rejected(r))return {status:'COMPILER_REJECTED',scope,executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
    return blocked('COMPILATION_UNCONFIRMED');
   }
  }
  const artifactSha256=artifact?(await pin(join(directory,artifact))).sha256:null;
  if((await registerSpecializedRuntime(language,{signal})).toolchainSha256!==expectedToolchainSha256||digest(await readFile(sourcePath))!==scope.sourceSha256)return blocked('ENROLLED_INPUT_CHANGED');
  if(signal?.aborted)return blocked('CANCELLED');
  attempted=true;const r=await run(exec,args,directory,signal,45000,env);
  if(['invalid-source','type-error'].includes(fixtureId)){
   if(!compile.length&&rejected(r))return {status:'SOURCE_REJECTED',scope,executed:false,interpreterInvoked:true,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
   return blocked('INVALID_SOURCE_ACCEPTED_OR_UNCONFIRMED',true);
  }
  if(digest(await readFile(sourcePath))!==scope.sourceSha256||artifact&&(await pin(join(directory,artifact))).sha256!==artifactSha256)return blocked('ARTIFACT_CHANGED',true);
  let observed;
  if(language==='zig'){
   if(!terminated(r)||r.output!==''||r.exitCode<0||r.exitCode>125)return blocked('RUNTIME_UNCONFIRMED',true);
   observed=r.exitCode;
  }else{
   if(!completed(r))return blocked('RUNTIME_UNCONFIRMED',true);
   const output=language==='matlab'?r.output.replace(/^error: ignoring const execution_exception& while preparing to exit\r?\n$/m,''):r.output;
   const m=/^TESTLAB_INT=([0-9]+)\r?\n$/.exec(output);if(!m)return blocked('RESULT_PROTOCOL_MISMATCH',true);observed=Number(m[1]);
  }
  return {status:observed===source.expected?'FIXTURE_MATCHED':'FIXTURE_MISMATCHED',language,fixtureId,scope,artifactSha256,observed,expected:source.expected,
   executed:true,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF',
   limitations:['Fixed trusted scalar source only',...(language==='matlab'?['GNU Octave compatible numeric subset; not proprietary MATLAB qualification']:[]),'No arbitrary code, complete toolchain dependency custody or independent host qualification']};
 }catch{return blocked('OBSERVATION_UNCONFIRMED',attempted);}
 finally{await rm(directory,{recursive:true,force:true});}
}
