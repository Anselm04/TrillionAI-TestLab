import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,mkdir,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerFixedDependencyToolchain} from './fixed-dependency-simulation.js';
import {inspectCrossPlatformImage} from './cross-platform-image.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,physicalTargetQualified:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const source='package main\nfunc main(){println("fixed-image")}\n',moduleText='module testlab.local/cross-image\n\ngo 1.27.5\n';
export const fixedGoCrossImageSource=()=>({path:'fixture.go',source});
const targets=[['windows','amd64'],['windows','arm64'],['darwin','amd64'],['darwin','arm64']];
const configurationSha256=hash(JSON.stringify({moduleText,targets,cgo:false,trimpath:true,buildid:false}));
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
async function pin(path,max=256*1024*1024){
 const resolved=await realpath(path),before=await lstat(resolved);if(!before.isFile()||before.size<1||before.size>max)throw Error('Cross image budget');
 const h=createHash('sha256');let count=0;for await(const b of createReadStream(resolved)){count+=b.length;if(count>max)throw Error('Cross image budget');h.update(b);}
 const after=await lstat(resolved);if(count!==before.size||['dev','ino','size','ctimeMs','mtimeMs'].some(k=>before[k]!==after[k]))throw Error('Cross image artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
export async function registerGoCrossImageToolchain({signal,goPath}={}){
 const go=await registerFixedDependencyToolchain({language:'go',signal,binaryPath:goPath}),r=await runBoundedProcess({binary:go.binary.path,args:['env','GOROOT','GOTOOLDIR'],signal,timeoutMs:10000});
 if(!good(r))throw Error('Cross image toolchain unavailable');
 const [root,dir]=r.output.trim().split('\n');if(dir!==join(root,'pkg','tool','linux_amd64')||await realpath(root)!==root)throw Error('Unregistered Go cross image compiler');
 const components=await Promise.all(['compile','link','asm'].map(t=>pin(join(dir,t))));if(components.some(c=>!c.path.startsWith(root+'/')))throw Error('Cross image compiler escaped SDK');
 const body={go,components,sourceSha256:hash(source),configurationSha256};return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
export async function observeFixedGoCrossImage(input={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256)||input.signal?.aborted)return blocked('INVALID_CROSS_IMAGE_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerGoCrossImageToolchain({signal});}catch{return blocked('CROSS_IMAGE_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('CROSS_IMAGE_TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-go-cross-image-'));
 try{
  const path=join(cwd,'fixture.go'),module=join(cwd,'go.mod'),cache=join(cwd,'cache'),out=join(cwd,'fixture.bin'),images=[];
  await writeFile(path,source,{mode:0o600,flag:'wx'});await writeFile(module,moduleText,{mode:0o600,flag:'wx'});await mkdir(cache,{mode:0o700});
  for(const [os,arch] of targets){
   const r=await runBoundedProcess({binary:'/usr/bin/env',args:['GO111MODULE=on','GOWORK=off','GOTOOLCHAIN=local','GOENV=off','GOFLAGS=','GOPROXY=off','GOSUMDB=off','GOCACHE='+cache,'CGO_ENABLED=0','GOOS='+os,'GOARCH='+arch,'GOAMD64=v1','GOARM64=v8.0',tool.go.binary.path,'build','-trimpath','-buildvcs=false','-ldflags=-buildid=','-o',out,'.'],cwd,signal,timeoutMs:120000});
   if(!good(r))return blocked('CROSS_IMAGE_BUILD_UNCONFIRMED');
   const meta=await lstat(out);if(!meta.isFile()||meta.size<1||meta.size>64*1024*1024)return blocked('CROSS_IMAGE_ARTIFACT_BUDGET');
   const artifact=inspectCrossPlatformImage(await readFile(out)),after=await lstat(out);
   if(['dev','ino','size','mtimeMs','ctimeMs'].some(k=>meta[k]!==after[k])||artifact.machine!==(arch==='amd64'?'x86_64':'arm64')||artifact.format!==(os==='windows'?'PE32_PLUS':'MACH_O_64_EXECUTABLE'))return blocked('CROSS_IMAGE_TARGET_MISMATCH');
   images.push({os,arch,format:artifact.format,artifactSha256:artifact.artifactSha256,entrySection:artifact.entrySection,entryFileOffset:artifact.entryFileOffset,signatureVerified:false});await rm(out);
  }
  if(signal?.aborted||hash(await readFile(path))!==tool.sourceSha256||hash(await readFile(module))!==hash(moduleText)||(await registerGoCrossImageToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('CROSS_IMAGE_EVIDENCE_CHANGED');
  return {status:'FIXED_GO_CROSS_IMAGES_OBSERVED',language:'go',scope:{language:'go',path:'fixture.go',revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,configurationSha256},images,observation:{images},observationSha256:hash(JSON.stringify({images})),...flags};
 }catch{return blocked('CROSS_IMAGE_OBSERVATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}

export function validateFixedGoCrossImageReport(r,revisionSha256,toolchainSha256){
 if(!r||r.status!=='FIXED_GO_CROSS_IMAGES_OBSERVED'||r.language!=='go'||Object.entries(flags).some(([k,v])=>r[k]!==v)||r.scope?.language!=='go'||r.scope.path!=='fixture.go'||r.scope.revisionSha256!==revisionSha256||r.scope.toolchainSha256!==toolchainSha256||r.scope.sourceSha256!==hash(source)||r.scope.configurationSha256!==configurationSha256||!Array.isArray(r.images)||r.images.length!==targets.length||JSON.stringify(r.observation)!==JSON.stringify({images:r.images})||r.observationSha256!==hash(JSON.stringify(r.observation)))return false;
 return r.images.every((v,i)=>v&&v.os===targets[i][0]&&v.arch===targets[i][1]&&v.format===(v.os==='windows'?'PE32_PLUS':'MACH_O_64_EXECUTABLE')&&v.entrySection===(v.os==='windows'?'.text':'__text')&&typeof v.artifactSha256==='string'&&sha.test(v.artifactSha256)&&Number.isSafeInteger(v.entryFileOffset)&&v.entryFileOffset>0&&v.entryFileOffset<64*1024*1024&&v.signatureVerified===false);
}
