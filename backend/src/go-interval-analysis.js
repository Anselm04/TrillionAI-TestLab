import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile,readdir} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {runBoundedProcess} from './bounded-process.js';
import {verifyClosedIntegerInterval} from './closed-interval-symbolic.js';
import {analyzeNormalizedIntegerEvidence,proveNormalizedLoopProgress} from './normalized-integer-interval-evidence.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,terminationProved:false,proof:'ABSTRACT_OVERAPPROXIMATION_ONLY'};
const block=reason=>({status:'BLOCKED',reason,...flags});
const dir=fileURLToPath(new URL('../tools/go-syntax/',import.meta.url));
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Pinned Go worker required');
 const p=await realpath(path),before=await lstat(p);if(!before.isFile()||before.size<1||before.size>64*1024*1024)throw Error('Worker artifact budget');
 const h=createHash('sha256');let n=0;for await(const chunk of createReadStream(p)){n+=chunk.length;if(n>64*1024*1024)throw Error('Worker artifact budget');h.update(chunk);}
 const after=await lstat(p);if(n!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Worker artifact changed');
 return {path:p,sha256:h.digest('hex')};
}
export async function registerGoIntervalToolchain({signal,workerPath=process.env.TESTLAB_GO_INTERVAL_WORKER??process.env.TESTLAB_GO_SYNTAX}={}){
 if(signal?.aborted)throw Error('Cancelled');
 const worker=await pin(workerPath);
 const sources=[];for(const f of (await readdir(dir)).filter(x=>x.endsWith('.go')&&!x.endsWith('_test.go')).sort())sources.push({path:f,sha256:hash(await readFile(join(dir,f)))});
 const body={worker,sources,version:'go1.27.5'};return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
export async function analyzeGoIntegerIntervals(input={},options={}){
 return observeGoIntervals(input,undefined,undefined,false,options);
}
// The second solver checks only the exact admitted, normalized loop-free
// integer model. It never invokes the submitted Go function.
export async function verifyGoIntegerInterval(input={},solver,{claimedInterval,workerPath}={}){
 return observeGoIntervals(input,solver,claimedInterval,true,{workerPath});
}
export async function proveGoIntegerLoopProgress(input={},solver,{workerPath}={}){
 return observeGoIntervals(input,solver,undefined,'progress',{workerPath});
}
async function observeGoIntervals(input={},solver,claimedInterval,verifyModel=false,{workerPath}={}){
 if(!input||Object.keys(input).some(k=>!['source','sourceSha256','revisionSha256','path','inputs','expectedToolchainSha256','signal'].includes(k))||typeof input.source!=='string'||Buffer.byteLength(input.source)>32768||input.source.length<1||
 typeof input.path!=='string'||input.path.length>256||! /^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.go$/.test(input.path)||
 ![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(v=>typeof v==='string'&&sha.test(v))||hash(input.source)!==input.sourceSha256||
 !input.inputs||typeof input.inputs!=='object'||Array.isArray(input.inputs)||input.signal?.aborted)return block('INVALID_INTERVAL_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerGoIntervalToolchain({signal,workerPath});}catch{return block('GO_INTERVAL_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('GO_INTERVAL_TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-go-interval-'));
 try{
  const request=join(cwd,'request.json');await writeFile(request,JSON.stringify({schemaVersion:1,path,sourceSha256,revisionSha256,sourceBase64:Buffer.from(source).toString('base64')}),{mode:0o600,flag:'wx'});
  const r=await runBoundedProcess({binary:tool.worker.path,args:['--integer-interval-file',request],cwd,signal,timeoutMs:10000,outputLimit:131072});
  if(r.status!=='COMMAND_SUCCEEDED'||!r.terminationConfirmed||r.outputTruncated)return block('GO_INTERVAL_NORMALIZATION_UNCONFIRMED');
  const n=JSON.parse(r.output);if(n.status==='BLOCKED')return block(n.reason);
  if(n.status!=='NORMALIZED'||n.toolchain!=='go1.27.5'||n.executed!==false||n.sourceSha256!==sourceSha256||n.revisionSha256!==revisionSha256||typeof n.normalized!=='string'||Buffer.byteLength(n.normalized)>32768||
   !n.parameterMap||typeof n.parameterMap!=='object'||Array.isArray(n.parameterMap)||!n.symbolMap||typeof n.symbolMap!=='object'||Array.isArray(n.symbolMap)||!Array.isArray(n.ranges)||n.ranges.length>512)return block('GO_INTERVAL_REPORT_INVALID');
  if(signal?.aborted||(await registerGoIntervalToolchain({signal,workerPath})).toolchainSha256!==expectedToolchainSha256)return block('GO_INTERVAL_TOOLCHAIN_CHANGED');
  const observed=analyzeNormalizedIntegerEvidence(n,input,'GO');
  if(!verifyModel||observed.status!=='INTERVALS_OBSERVED')return observed;
  if(verifyModel==='progress'){
   const progress=await proveNormalizedLoopProgress(n,input,observed,solver,{signal});
   if(signal?.aborted||(await registerGoIntervalToolchain({signal,workerPath})).toolchainSha256!==expectedToolchainSha256)return block('GO_INTERVAL_TOOLCHAIN_CHANGED');
   return progress;
  }

  const generated={source:n.normalized,sourceSha256:hash(n.normalized),revisionSha256,path:'generated.js',inputs:Object.fromEntries(Object.keys(n.parameterMap).map(k=>[n.parameterMap[k],input.inputs[k]]))};
  const formal=await verifyClosedIntegerInterval(generated,solver,{signal,claimedInterval});
  if(signal?.aborted||(await registerGoIntervalToolchain({signal,workerPath})).toolchainSha256!==expectedToolchainSha256)return block('GO_INTERVAL_TOOLCHAIN_CHANGED');
  if(formal.status!=='CLOSED_INTERVAL_MODEL_VERIFIED')return {status:'INCONCLUSIVE',reason:formal.reason??'GO_INTERVAL_MODEL_UNCONFIRMED',scope:observed.scope,...flags,sourceProved:false};
  return {status:'CLOSED_GO_INTERVAL_MODEL_VERIFIED',scope:observed.scope,returnInterval:formal.returnInterval,abstractReturnInterval:observed.returnInterval,querySha256:formal.querySha256,arithmeticChecks:formal.arithmeticChecks,solver:formal.solver,sourceProved:false,...flags};

 }catch{return block('GO_INTERVAL_OBSERVATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
