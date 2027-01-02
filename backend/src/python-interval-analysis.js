import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {runBoundedProcess} from './bounded-process.js';
import {analyzeNormalizedIntegerEvidence} from './normalized-integer-interval-evidence.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const worker=fileURLToPath(new URL('../tools/python-interval-frontend.py',import.meta.url));
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,terminationProved:false,proof:'ABSTRACT_OVERAPPROXIMATION_ONLY'};
const block=reason=>({status:'BLOCKED',reason,...flags});
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Pinned Python runtime missing');
 const p=await realpath(path),before=await lstat(p);if(!before.isFile()||before.size<1||before.size>512*1024*1024)throw Error('Python runtime budget');
 let n=0;const h=createHash('sha256');for await(const b of createReadStream(p)){n+=b.length;if(n>512*1024*1024)throw Error('Python runtime budget');h.update(b);}
 const after=await lstat(p);if(n!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Python runtime changed');
 return {path:p,sha256:h.digest('hex')};
}
export async function registerPythonIntervalToolchain({signal}={}){
 const python=await pin(process.env.TESTLAB_PYTHON_SCALAR_BIN),frontend=await pin(worker),r=await runBoundedProcess({binary:python.path,args:['--version'],timeoutMs:5000,signal});
 if(r.status!=='COMMAND_SUCCEEDED'||!r.terminationConfirmed||r.output.trim()!=='Python 3.12.8')throw Error('Unpinned Python parser');
 const body={python,frontend,version:'3.12.8'};return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
export async function analyzePythonIntegerIntervals(input={}){
 if(!input||Object.keys(input).some(k=>!['source','sourceSha256','revisionSha256','path','inputs','expectedToolchainSha256','signal'].includes(k))||typeof input.source!=='string'||Buffer.byteLength(input.source)>32768||input.source.length<1||
 typeof input.path!=='string'||input.path.length>256||! /^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.py$/.test(input.path)||
 ![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(v=>typeof v==='string'&&sha.test(v))||hash(input.source)!==input.sourceSha256||
 !input.inputs||typeof input.inputs!=='object'||Array.isArray(input.inputs)||input.signal?.aborted)return block('INVALID_INTERVAL_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerPythonIntervalToolchain({signal});}catch{return block('PYTHON_INTERVAL_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('PYTHON_INTERVAL_TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-python-interval-'));
 try{
  const request=join(cwd,'request.json');await writeFile(request,JSON.stringify({source,path,sourceSha256,revisionSha256}),{mode:0o600,flag:'wx'});
  const r=await runBoundedProcess({binary:tool.python.path,args:['-I','-B',tool.frontend.path,request],cwd,signal,timeoutMs:10000,outputLimit:131072});
  if(r.status!=='COMMAND_SUCCEEDED'||!r.terminationConfirmed||r.outputTruncated)return block('PYTHON_INTERVAL_NORMALIZATION_UNCONFIRMED');
  const n=JSON.parse(r.output);if(n.status==='BLOCKED')return block(n.reason);
  if(n.status!=='NORMALIZED'||n.sourceSha256!==sourceSha256||n.revisionSha256!==revisionSha256||typeof n.normalized!=='string'||Buffer.byteLength(n.normalized)>32768||
   !n.parameterMap||typeof n.parameterMap!=='object'||Array.isArray(n.parameterMap)||!n.symbolMap||typeof n.symbolMap!=='object'||Array.isArray(n.symbolMap)||!Array.isArray(n.ranges)||n.ranges.length>512)return block('PYTHON_INTERVAL_REPORT_INVALID');
  if(signal?.aborted||(await registerPythonIntervalToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return block('PYTHON_INTERVAL_TOOLCHAIN_CHANGED');
  return analyzeNormalizedIntegerEvidence(n,input,'PYTHON');
 }catch{return block('PYTHON_INTERVAL_OBSERVATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
