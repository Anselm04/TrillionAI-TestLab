import {createHash} from 'node:crypto';
import {mkdtemp,mkdir,rm,writeFile,readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {tmpdir} from 'node:os';
import {basename,isAbsolute,join} from 'node:path';
import {registerJavaClosedToolchain} from './java-closed-semantics.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/,name=/^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===k;
const same=(x,y)=>JSON.stringify(x)===JSON.stringify(y),reason=/^[A-Z][A-Z0-9_]{0,79}$/;
const flags={executed:false,executedCustomerSource:false,sourceProved:false,productionReady:false,deploymentAuthorized:false};
const helper=fileURLToPath(new URL('../tools/JavaPrivacyProbe.java',import.meta.url));
const scopeLabel='CLOSED_JAVA_NATIVE_STRING_FLOW_TO_DECLARED_SINKS';
const blocked=why=>({status:'BLOCKED',reason:why,flows:[],...flags});
function policyOf(p){
 if(!exact(p,'entryFunction,sensitiveParameters,sinks')||typeof p.entryFunction!=='string'||!name.test(p.entryFunction)||!Array.isArray(p.sensitiveParameters)||p.sensitiveParameters.length<1||p.sensitiveParameters.length>16||p.sensitiveParameters.some(i=>!Number.isInteger(i)||i<0||i>15)||new Set(p.sensitiveParameters).size!==p.sensitiveParameters.length||!Array.isArray(p.sinks)||p.sinks.length<1||p.sinks.length>16)throw Error('Invalid flow policy');
 const seen=new Set();for(const s of p.sinks){if(!exact(s,'authorized,function')||typeof s.function!=='string'||!name.test(s.function)||s.function===p.entryFunction||seen.has(s.function)||typeof s.authorized!=='boolean')throw Error('Invalid sink policy');seen.add(s.function);}
 return {entryFunction:p.entryFunction,sensitiveParameters:[...p.sensitiveParameters].sort((a,b)=>a-b),sinks:p.sinks.map(s=>({function:s.function,authorized:s.authorized})).sort((a,b)=>a.function.localeCompare(b.function,'en'))};
}
export async function registerJavaPrivacyToolchain({signal,javaPath}={}){
 const native=await registerJavaClosedToolchain({signal,javaPath}),bytes=await readFile(helper);
 if(bytes.length>32768)throw Error('Java privacy helper budget');
 const body={native,helperSha256:hash(bytes),configuration:scopeLabel,implementationSha256:hash(await readFile(new URL(import.meta.url)))};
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
export async function observeJavaPrivacyFlow(input={},options={}){
 if(!input||Object.keys(input).some(k=>!['source','sourceSha256','revisionSha256','path','expectedToolchainSha256','policy','signal'].includes(k))||typeof input.source!=='string'||!input.source.isWellFormed()||!input.source.length||Buffer.byteLength(input.source)>32768||typeof input.path!=='string'||input.path.length>256||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.java$/.test(input.path)||![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(x=>typeof x==='string'&&sha.test(x))||hash(input.source)!==input.sourceSha256||input.signal?.aborted)return blocked('INVALID_JAVA_FLOW_REQUEST');
 const {path,source,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input;let policy,tool,cwd;
 if(!/^[\x09\x0a\x0d\x20-\x7e]+$/.test(source)||/[\\@]/.test(source))return blocked('OUTSIDE_CLOSED_JAVA_FLOW');
 try{policy=policyOf(input.policy);}catch{return blocked('INVALID_JAVA_FLOW_POLICY');}
 try{tool=await registerJavaPrivacyToolchain({...options,signal});}catch{return blocked('JAVA_FLOW_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('JAVA_FLOW_TOOLCHAIN_MISMATCH');
 try{
  cwd=await mkdtemp(join(tmpdir(),'testlab-java-privacy-'));const file=join(cwd,basename(path)),empty=join(cwd,'empty'),trusted=join(cwd,'helper','JavaPrivacyProbe.java');
  await mkdir(empty,{mode:0o700});await mkdir(join(cwd,'helper'),{mode:0o700});const bytes=await readFile(helper);if(hash(bytes)!==tool.helperSha256)return blocked('JAVA_FLOW_TOOLCHAIN_CHANGED');
  await writeFile(file,source,{mode:0o600,flag:'wx'});await writeFile(trusted,bytes,{mode:0o600,flag:'wx'});
  const r=await runBoundedProcess({binary:tool.native.components.launcher.path,args:['-Xmx256m','--source','21',trusted,file,empty,policy.entryFunction,policy.sensitiveParameters.join(','),policy.sinks.map(s=>s.function+':'+s.authorized).join(',')],cwd,signal,timeoutMs:30000,outputLimit:262144});
  if(r.status!=='COMMAND_SUCCEEDED'||r.exitCode!==0||!r.terminationConfirmed||r.outputTruncated)return blocked('JAVA_FLOW_WORKER_UNCONFIRMED');
  const lines=r.output.trimEnd().split('\n'),[status,why,...extra]=lines.shift().split('\t'),raw=[];
  const span=s=>{if(!/^\d{1,6}:\d{1,6}$/.test(s))throw Error('Range');const [startByte,endByte]=s.split(':').map(Number);return {startByte,endByte};};
  for(const row of lines){const [sink,index,origin,classification,authorization,call,argument,declaration,trail,...tail]=row.split('\t');if(tail.length||!/^\d{1,2}$/.test(index)||!['true','false'].includes(authorization)||!trail)throw Error('Flow row');raw.push({sink,argumentIndex:Number(index),origin,classification,authorization:authorization==='true',callRange:span(call),argumentRange:span(argument),sinkDeclarationRange:span(declaration),trail:trail.split(',').map(span)});}
  const flows=canonicalFlows(raw,source,policy),positive=['SCOPED_FLOW_RECORDED','LEAK_OBSERVED'].includes(status);
  if(extra.length||!flows||!['SCOPED_FLOW_RECORDED','LEAK_OBSERVED','TYPE_ERRORS','BLOCKED'].includes(status)||(positive?why!==undefined||!flows.length||flows.some(f=>f.classification==='LEAK')!==(status==='LEAK_OBSERVED'):!reason.test(why??'')||flows.length!==0))return blocked('JAVA_FLOW_REPORT_INVALID');
  if(hash(await readFile(file))!==sourceSha256||hash(await readFile(trusted))!==tool.helperSha256)return blocked('JAVA_FLOW_TOOLCHAIN_CHANGED');
  if(signal?.aborted||(await registerJavaPrivacyToolchain({...options,signal})).toolchainSha256!==expectedToolchainSha256)return blocked('JAVA_FLOW_TOOLCHAIN_CHANGED');
  return {status,reason:why??null,scope:{path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,policySha256:hash(JSON.stringify(policy)),profile:scopeLabel},flows,...flags};
 }catch{return blocked('JAVA_FLOW_OBSERVATION_UNCONFIRMED');}finally{if(cwd)await rm(cwd,{recursive:true,force:true});}
}
export function createJavaPrivacySampleAdapter(options={}){
 if(!exact(options,'binary,expectedToolchainSha256,policy')||typeof options.binary!=='string'||!isAbsolute(options.binary)||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned Java privacy worker required');
 const {binary,expectedToolchainSha256}=options,policy=policyOf(options.policy),policySha256=hash(JSON.stringify(policy));
 const bind=sample=>{
  if(!sample||typeof sample.path!=='string'||sample.path.length>256||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.java$/.test(sample.path)||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||sample.source.length<1||sample.source.length>32768)throw Error('Immutable Java privacy sample required');
  const source=Buffer.from(sample.source);if(!Buffer.from(source.toString('utf8')).equals(source))throw Error('Invalid Java source UTF-8');return {path:sample.path,revisionSha256:sample.revisionSha256,sourceSha256:hash(source),source};
 };
 const evidence=(bound,status,flows,why)=>({schemaVersion:1,status,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,policySha256,scope:scopeLabel,flows,reason:why,...flags});
 return {id:'isolated-java-native-privacy-flow',language:'java',mode:'closed-native-privacy-flow',toolchain:'java-privacy:'+hash(JSON.stringify([expectedToolchainSha256,policySha256])),passingStatuses:Object.freeze(['SCOPED_FLOW_RECORDED']),bind,
  canonicalize(report,bound){
   if(!report||!['SCOPED_FLOW_RECORDED','LEAK_OBSERVED','TYPE_ERRORS','BLOCKED'].includes(report.status))return null;
   const flows=canonicalFlows(report.flows,bound.source,policy),positive=['SCOPED_FLOW_RECORDED','LEAK_OBSERVED'].includes(report.status);
   if(!flows||(positive?report.reason!==null||!flows.length||flows.some(f=>f.classification==='LEAK')!==(report.status==='LEAK_OBSERVED'):!reason.test(report.reason??'')||flows.length))return null;
   const canonical=evidence(bound,report.status,flows,report.reason);return same(report,canonical)?canonical:null;
  },
  async observe(bound){
   const r=await observeJavaPrivacyFlow({path:bound.path,source:bound.source.toString('utf8'),sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,expectedToolchainSha256,policy},{javaPath:binary});
   if(!r.scope)return evidence(bound,'BLOCKED',[],r.reason??'JAVA_FLOW_UNCONFIRMED');
   if(r.scope.path!==bound.path||r.scope.sourceSha256!==bound.sourceSha256||r.scope.revisionSha256!==bound.revisionSha256||r.scope.toolchainSha256!==expectedToolchainSha256||r.scope.policySha256!==policySha256||r.executedCustomerSource!==false)throw Error('Unbound Java privacy observation');
   return evidence(bound,r.status,r.flows,r.reason);
  }
 };
}
