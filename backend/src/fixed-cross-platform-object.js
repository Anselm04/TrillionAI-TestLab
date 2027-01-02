import {createHash} from 'node:crypto';
import {lstat,mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerObjectiveCClosedToolchain} from './objective-c-closed-ast.js';
import {inspectCrossPlatformObject} from './cross-platform-object.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,physicalTargetQualified:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const profiles={c:{file:'fixture.c'},cpp:{file:'fixture.cpp'}};
const source=language=>(language==='cpp'?'extern "C" {\n':'')+'extern int testlab_dependency(int);\nint testlab_probe(int x){return x+3;}\nint testlab_call(int v){return testlab_dependency(v);}\n'+(language==='cpp'?'}\n':'');
export function fixedCrossPlatformObjectSource(language){if(!Object.hasOwn(profiles,language))throw Error('Unregistered cross-target source');return {path:profiles[language].file,source:source(language)};}
const targets=['windows-coff-x64','windows-coff-arm64','apple-mach-o-x64','apple-mach-o-arm64'];
function args(language,target){const file=profiles[language].file;
 return target.startsWith('windows-')?['--driver-mode=cl','--target='+(target.endsWith('arm64')?'aarch64':'x86_64')+'-pc-windows-msvc','/Brepro','/c','/GS-','/Od','/Zl',file,'/Fofixture.obj']:
 ['--target='+(target.endsWith('arm64')?'arm64':'x86_64')+'-apple-darwin','-ffreestanding','-fno-stack-protector','-O0','-g0','-c',file,'-o','fixture.obj'];
}
const configDigest=language=>hash(JSON.stringify(targets.map(t=>args(language,t))));
export async function registerCrossPlatformObjectToolchain({language,signal}={}){
 if(!Object.hasOwn(profiles,language)||signal?.aborted)throw Error('Unregistered cross-target compiler fixture');
 const compiler=await registerObjectiveCClosedToolchain({signal}),body={language,compiler,sourceSha256:hash(source(language)),configurationSha256:configDigest(language)};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
function summarize(target,artifact){
 const mach=target.startsWith('apple-'),arm=target.endsWith('arm64'),prefix=mach?'_':'',format=mach?(arm?'MACH_O_ARM64_OBJECT':'MACH_O_X86_64_OBJECT'):(arm?'COFF_ARM64_OBJECT':'COFF_AMD64_OBJECT');
 if(artifact.format!==format||(!mach&&artifact.timestamp!==0))throw Error('Expected reproducible native target format');
 const p=artifact.symbols.find(s=>s.name===prefix+'testlab_probe'),c=artifact.symbols.find(s=>s.name===prefix+'testlab_call'),d=artifact.symbols.find(s=>s.name===prefix+'testlab_dependency');
 if(!p||!c||!d||p.section<1||c.section!==p.section||d.section!==0)throw Error('Expected native function and dependency symbols');
 const text=artifact.sections[p.section-1];if(text.name!==(mach?'__text':'.text')||text.size<1)throw Error('Native code section unconfirmed');
 const references=artifact.relocations.filter(r=>r.section===p.section&&r.target===d.name&&r.targetSection===0);
 if(references.length!==1||references[0].type!==(mach?2:arm?3:4)||(mach&&!references[0].external))throw Error('Expected native external call relocation');
 return {target,format,artifactSha256:artifact.artifactSha256,section:text.name,definedSymbols:[p.name,c.name],externalSymbol:d.name,relocation:{address:references[0].address,type:references[0].type}};
}
export async function observeFixedCrossPlatformObject(input={}){
 if(!input||Object.keys(input).some(k=>!['language','revisionSha256','expectedToolchainSha256','signal'].includes(k))||!Object.hasOwn(profiles,input.language)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256)||input.signal?.aborted)return blocked('INVALID_CROSS_TARGET_REQUEST');
 const {language,revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerCrossPlatformObjectToolchain({language,signal});}catch{return blocked('CROSS_TARGET_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('CROSS_TARGET_TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-cross-target-object-'));
 try{
  const path=join(cwd,profiles[language].file),out=join(cwd,'fixture.obj'),observations=[];await writeFile(path,source(language),{mode:0o600,flag:'wx'});
  for(const target of targets){
   const compiled=await runBoundedProcess({binary:'/usr/bin/env',args:[...(tool.compiler.library?['LD_LIBRARY_PATH='+tool.compiler.library]:[]),tool.compiler.compiler.path,...args(language,target)],cwd,signal,timeoutMs:30000,outputLimit:8192});
   if(!good(compiled))return blocked('CROSS_TARGET_COMPILATION_UNCONFIRMED');
   const before=await lstat(out);if(!before.isFile()||before.size<1||before.size>4*1024*1024)return blocked('CROSS_TARGET_ARTIFACT_BUDGET');
   const bytes=await readFile(out),after=await lstat(out);if(bytes.length!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))return blocked('CROSS_TARGET_ARTIFACT_CHANGED');
   observations.push(summarize(target,inspectCrossPlatformObject(bytes)));await rm(out);
  }
  if(signal?.aborted||hash(await readFile(path))!==tool.sourceSha256||(await registerCrossPlatformObjectToolchain({language,signal})).toolchainSha256!==expectedToolchainSha256)return blocked('CROSS_TARGET_EVIDENCE_CHANGED');
  return {status:'CROSS_PLATFORM_OBJECT_OBSERVED',language,scope:{language,path:profiles[language].file,revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,configurationSha256:tool.configurationSha256},targets:observations,observation:{targets:observations},observationSha256:hash(JSON.stringify({targets:observations})),...flags};
 }catch{return blocked('CROSS_TARGET_OBJECT_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}

export function validateCrossPlatformObjectReport(r,language,revisionSha256,toolchainSha256){
 if(!r||!Object.hasOwn(profiles,language)||r.language!==language||r.status!=='CROSS_PLATFORM_OBJECT_OBSERVED'||r.executed!==false||r.executedCustomerSource!==false||r.physicalTargetQualified!==false||r.productionReady!==false||r.deploymentAuthorized!==false||
 r.scope?.language!==language||r.scope.path!==profiles[language].file||r.scope.revisionSha256!==revisionSha256||r.scope.toolchainSha256!==toolchainSha256||r.scope.sourceSha256!==hash(source(language))||r.scope.configurationSha256!==configDigest(language)||
 !Array.isArray(r.targets)||r.targets.length!==targets.length||JSON.stringify(r.observation)!==JSON.stringify({targets:r.targets})||r.observationSha256!==hash(JSON.stringify(r.observation)))return false;
 return r.targets.every((row,i)=>{
  const target=targets[i],mach=target.startsWith('apple-'),arm=target.endsWith('arm64'),prefix=mach?'_':'',format=mach?(arm?'MACH_O_ARM64_OBJECT':'MACH_O_X86_64_OBJECT'):(arm?'COFF_ARM64_OBJECT':'COFF_AMD64_OBJECT');
  return row&&row.target===target&&row.format===format&&typeof row.artifactSha256==='string'&&sha.test(row.artifactSha256)&&row.section===(mach?'__text':'.text')&&JSON.stringify(row.definedSymbols)===JSON.stringify([prefix+'testlab_probe',prefix+'testlab_call'])&&row.externalSymbol===prefix+'testlab_dependency'&&row.relocation?.type===(mach?2:arm?3:4)&&Number.isSafeInteger(row.relocation.address)&&row.relocation.address>=0&&row.relocation.address<4096;
 });
}
