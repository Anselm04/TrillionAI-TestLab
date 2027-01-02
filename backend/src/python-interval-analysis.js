import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {runBoundedProcess} from './bounded-process.js';
import {analyzeClosedIntegerIntervals} from './closed-interval-analysis.js';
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
  const keys=Object.keys(n.parameterMap);if(keys.length!==Object.keys(input.inputs).length||keys.some(k=>!Object.hasOwn(input.inputs,k)))return block('INPUT_SCOPE_MISMATCH');
  const seen=new Set();for(const r of n.ranges){const v=r.sourceStatementRange;if(!Number.isSafeInteger(r.generatedLine)||r.generatedLine<0||r.generatedLine>=n.normalized.split('\n').length||seen.has(r.generatedLine)||v?.path!==path||!Number.isSafeInteger(v.startByte)||!Number.isSafeInteger(v.endByte)||v.startByte<0||v.endByte<=v.startByte||v.endByte>Buffer.byteLength(source))return block('PYTHON_INTERVAL_RANGE_INVALID');seen.add(r.generatedLine);}
  if(signal?.aborted||(await registerPythonIntervalToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return block('PYTHON_INTERVAL_TOOLCHAIN_CHANGED');
  const transformed=Object.fromEntries(keys.map(k=>[n.parameterMap[k],input.inputs[k]]));
  const inverse=new Map(Object.entries(n.symbolMap).map(([original,generated])=>[generated,original]));
  if(inverse.size!==Object.keys(n.symbolMap).length||inverse.size>256||[...inverse].some(([generated,original])=>!/^v[0-9]{1,3}$/.test(generated)||!/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(original))||keys.some(k=>n.symbolMap[k]!==n.parameterMap[k]))return block('PYTHON_INTERVAL_SYMBOL_MAP_INVALID');
  if(new Set(Object.values(n.parameterMap)).size!==keys.length||Object.values(n.parameterMap).some(v=>!/^v[0-9]{1,3}$/.test(v)))return block('PYTHON_INTERVAL_PARAMETER_MAP_INVALID');
  const generatedSourceSha256=hash(n.normalized);
  const result=analyzeClosedIntegerIntervals({source:n.normalized,sourceSha256:generatedSourceSha256,revisionSha256,path:'generated.js',inputs:transformed});
  const bytes=Buffer.from(n.normalized),rangeMap=new Map(n.ranges.map(r=>[r.generatedLine,r.sourceStatementRange])),mappedRange=range=>{
   if(!range)return null;const line=bytes.subarray(0,range.startByte).toString('utf8').split('\n').length-1;return rangeMap.get(line)??null;
  };
  if(result.status!=='INTERVALS_OBSERVED')return {status:result.status,reason:result.reason,sourceStatementRange:mappedRange(result.range),...flags};
  const trace=result.trace.map(({range,...entry})=>({...entry,...(entry.name?{name:inverse.get(entry.name)}:{}),sourceStatementRange:mappedRange(range)}));
  if(trace.some(t=>!t.sourceStatementRange||t.kind==='ASSIGN'&&!t.name))return block('PYTHON_INTERVAL_ORIGIN_UNCONFIRMED');
  return {status:result.status,scope:{path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,generatedSourceSha256,inputIntervals:structuredClone(input.inputs),sourceAttribution:'EXACT_PYTHON_STATEMENT_RANGE',inputDomain:'DECLARED_SAFE_INTEGER_VALUES'},returnInterval:result.returnInterval,trace,...flags};
 }catch{return block('PYTHON_INTERVAL_OBSERVATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
