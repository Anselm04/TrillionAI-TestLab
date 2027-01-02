import {createHash} from 'node:crypto';
import {mkdtemp,mkdir,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {basename,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {registerJavaClosedToolchain} from './java-closed-semantics.js';
import {runBoundedProcess} from './bounded-process.js';
import {analyzeNormalizedIntegerEvidence,proveNormalizedLoopProgress} from './normalized-integer-interval-evidence.js';
import {verifyClosedIntegerInterval} from './closed-interval-symbolic.js';
const sha=/^[a-f0-9]{64}$/,hash=x=>createHash('sha256').update(x).digest('hex');
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,terminationProved:false,proof:'ABSTRACT_OVERAPPROXIMATION_ONLY'};
const block=reason=>({status:'BLOCKED',reason,...flags});
const helper=fileURLToPath(new URL('../tools/JavaIntegerIntervalProbe.java',import.meta.url));
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
export async function registerJavaIntervalToolchain({signal,javaPath}={}){
 const native=await registerJavaClosedToolchain({signal,javaPath}),source=await readFile(helper);if(source.length>32768)throw Error('Java helper budget');
 const body={native,helperSha256:hash(source),configuration:'JAVAC21_CLOSED_LONG_NO_PROCESSORS'};return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
function preflight(source){
 if(/\\|\r|\0|@/.test(source))return false;
 const stripped=source.replace(/\/\*[\s\S]*?\*\//g,' ').replace(/\/\/[^\n]*/g,' ');
 return /^[A-Za-z0-9_ \t\n{}();,+*\-<>=!]*$/.test(stripped)&&!/\b(?:import|package|extends|implements|new|throw|throws|try|catch|classloader|synchronized|native|volatile|transient|interface|enum|record|switch|for|do|break|continue|assert|instanceof)\b/.test(stripped);
}
function parseReport(output,path){
 const rows=output.trimEnd().split('\n'),status=rows.shift();
 if(status?.startsWith('BLOCKED\t'))return {status:'BLOCKED',reason:status.slice(8)};
 if(status!=='NORMALIZED'||rows.length>768)throw Error('JAVA_INTERVAL_REPORT_INVALID');
 const parameterMap=Object.create(null),symbolMap=Object.create(null),ranges=[];let normalized=null;
 for(const row of rows){
  const [kind,...parts]=row.split('\t');
  if((kind==='P'||kind==='S')&&parts.length===2&&/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(parts[0])&&/^v\d{1,3}$/.test(parts[1])){
   const map=kind==='P'?parameterMap:symbolMap;if(Object.hasOwn(map,parts[0]))throw Error('JAVA_INTERVAL_REPORT_INVALID');map[parts[0]]=parts[1];
  }else if(kind==='R'&&parts.length===3&&parts.every(x=>/^\d{1,6}$/.test(x)))ranges.push({generatedLine:Number(parts[0]),sourceStatementRange:{path,startByte:Number(parts[1]),endByte:Number(parts[2])}});
  else if(kind==='CODE'&&parts.length===1&&normalized===null){const data=Buffer.from(parts[0],'base64');if(data.length>32768||data.toString('base64')!==parts[0])throw Error('JAVA_INTERVAL_REPORT_INVALID');normalized=data.toString('utf8');}
  else throw Error('JAVA_INTERVAL_REPORT_INVALID');
 }
 if(typeof normalized!=='string'||ranges.length>512||!Object.keys(parameterMap).length)throw Error('JAVA_INTERVAL_REPORT_INVALID');
 return {status,normalized,parameterMap,symbolMap,ranges};
}
export function analyzeJavaIntegerIntervals(input={},options={}){return observe(input,undefined,undefined,undefined,options);}
export function verifyJavaIntegerInterval(input={},solver,{claimedInterval,javaPath}={}){return observe(input,solver,'interval',claimedInterval,{javaPath});}
export function proveJavaIntegerLoopProgress(input={},solver,options={}){return observe(input,solver,'progress',undefined,options);}
async function observe(input,solver,mode,claimedInterval,{javaPath}={}){
 if(!input||Object.keys(input).some(k=>!['source','sourceSha256','revisionSha256','path','inputs','expectedToolchainSha256','signal'].includes(k))||typeof input.source!=='string'||Buffer.byteLength(input.source)>32768||input.source.length<1||
 typeof input.path!=='string'||input.path.length>256||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.java$/.test(input.path)||![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(v=>typeof v==='string'&&sha.test(v))||hash(input.source)!==input.sourceSha256||!input.inputs||typeof input.inputs!=='object'||Array.isArray(input.inputs)||input.signal?.aborted)return block('INVALID_INTERVAL_REQUEST');
 if(!preflight(input.source))return block('OUTSIDE_CLOSED_JAVA_SOURCE');
 const {source,sourceSha256,revisionSha256,path,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerJavaIntervalToolchain({signal,javaPath});}catch{return block('JAVA_INTERVAL_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('JAVA_INTERVAL_TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-java-interval-'));
 try{
  const file=join(cwd,basename(path)),empty=join(cwd,'empty'),copy=join(cwd,'helper','JavaIntegerIntervalProbe.java');await mkdir(empty,{mode:0o700});await mkdir(join(cwd,'helper'),{mode:0o700});
  const helperBytes=await readFile(helper);if(hash(helperBytes)!==tool.helperSha256)return block('JAVA_INTERVAL_TOOLCHAIN_CHANGED');await writeFile(copy,helperBytes,{mode:0o600,flag:'wx'});await writeFile(file,source,{mode:0o600,flag:'wx'});
  const r=await runBoundedProcess({binary:tool.native.components.launcher.path,args:['-Xmx256m','--source','21',copy,file,empty],cwd,signal,timeoutMs:30000,outputLimit:131072});
  if(!good(r))return block('JAVA_INTERVAL_NORMALIZATION_UNCONFIRMED');
  const n=parseReport(r.output,path);if(n.status==='BLOCKED')return block(n.reason);
  if(signal?.aborted||hash(await readFile(file))!==sourceSha256||hash(await readFile(copy))!==tool.helperSha256||(await registerJavaIntervalToolchain({signal,javaPath})).toolchainSha256!==expectedToolchainSha256)return block('JAVA_INTERVAL_TOOLCHAIN_CHANGED');
  const observed=analyzeNormalizedIntegerEvidence(n,input,'JAVA');if(!mode||observed.status!=='INTERVALS_OBSERVED')return observed;
  let answer;
  if(mode==='progress')answer=await proveNormalizedLoopProgress(n,input,observed,solver,{signal});
  else{
   const generated={source:n.normalized,sourceSha256:hash(n.normalized),revisionSha256,path:'generated.js',inputs:Object.fromEntries(Object.keys(n.parameterMap).map(k=>[n.parameterMap[k],input.inputs[k]]))};
   const formal=await verifyClosedIntegerInterval(generated,solver,{signal,claimedInterval});
   answer=formal.status!=='CLOSED_INTERVAL_MODEL_VERIFIED'?{status:'INCONCLUSIVE',reason:formal.reason??'JAVA_INTERVAL_MODEL_UNCONFIRMED',scope:observed.scope,sourceProved:false,...flags}:{status:'CLOSED_JAVA_INTERVAL_MODEL_VERIFIED',scope:observed.scope,returnInterval:formal.returnInterval,abstractReturnInterval:observed.returnInterval,querySha256:formal.querySha256,arithmeticChecks:formal.arithmeticChecks,solver:formal.solver,sourceProved:false,...flags};
  }
  if(signal?.aborted||(await registerJavaIntervalToolchain({signal,javaPath})).toolchainSha256!==expectedToolchainSha256)return block('JAVA_INTERVAL_TOOLCHAIN_CHANGED');
  return answer;
 }catch{return block('JAVA_INTERVAL_OBSERVATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
