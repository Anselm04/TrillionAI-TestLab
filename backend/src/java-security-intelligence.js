import {createHash} from 'node:crypto';
import {mkdtemp,mkdir,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {basename,isAbsolute,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {registerJavaClosedToolchain} from './java-closed-semantics.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const helper=fileURLToPath(new URL('../tools/JavaSecurityProbe.java',import.meta.url));
const scopeLabel='PINNED_JDK_TYPED_API_SECURITY_REVIEW';
const flags={executed:false,executedCustomerSource:false,vulnerabilityFree:'NOT_CLAIMED',productionReady:false,deploymentAuthorized:false};
const reasonPattern=/^[A-Z][A-Z0-9_]{0,79}$/;
const apis=['java.lang.Runtime.exec','java.lang.ProcessBuilder.<init>','java.sql.Statement.execute','java.sql.Statement.executeQuery','java.sql.Statement.executeUpdate','java.sql.Connection.prepareStatement','java.nio.file.Files.readString','java.nio.file.Files.readAllBytes','java.security.MessageDigest.getInstance','javax.crypto.Cipher.getInstance','java.io.ObjectInputStream.readObject','java.net.URL.openConnection'];
const rules={DYNAMIC_RUNTIME_COMMAND_REVIEW:[apis[0]],DYNAMIC_PROCESS_EXECUTABLE_REVIEW:[apis[1]],UNRESOLVED_SHELL_ARGUMENT_REVIEW:[apis[1]],DYNAMIC_SHELL_COMMAND_REVIEW:[apis[1]],DYNAMIC_SQL_TEXT_REVIEW:apis.slice(2,6),DYNAMIC_FILE_PATH_REVIEW:apis.slice(6,8),DYNAMIC_DIGEST_ALGORITHM_REVIEW:[apis[8]],WEAK_DIGEST_API_REVIEW:[apis[8]],DYNAMIC_CIPHER_TRANSFORMATION_REVIEW:[apis[9]],WEAK_CIPHER_TRANSFORMATION_REVIEW:[apis[9]],UNSPECIFIED_CIPHER_MODE_REVIEW:[apis[9]],DESERIALIZATION_API_REVIEW:[apis[10]],OUTBOUND_CONNECTION_API_REVIEW:[apis[11]],INDIRECT_ENROLLED_API_REVIEW:apis};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
export async function registerJavaSecurityToolchain({signal,javaPath}={}){
 const native=await registerJavaClosedToolchain({signal,javaPath}),source=await readFile(helper);
 if(source.length>32768)throw Error('Java security helper budget');
 const body={native,helperSha256:hash(source),configurationSha256:hash(JSON.stringify({scope:scopeLabel,rules,annotationProcessing:false,classPath:'EMPTY',nativeTarget:'JDK21',sourceExecution:false}))};return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
function canonicalFindings(findings,sourceBytes){
 if(!Array.isArray(findings)||findings.length>127)return null;
 const result=[];let prev=null;const seen=new Set();
 for(const f of findings){
  if(!f||Object.keys(f).sort().join(',')!=='api,endByte,rule,startByte'||!Object.hasOwn(rules,f.rule)||!rules[f.rule].includes(f.api)||!Number.isSafeInteger(f.startByte)||!Number.isSafeInteger(f.endByte)||f.startByte<0||f.endByte<=f.startByte||f.endByte>sourceBytes)return null;
  const k=JSON.stringify(f);if(seen.has(k)||prev&&(f.startByte<prev.startByte||f.startByte===prev.startByte&&(f.endByte<prev.endByte||f.endByte===prev.endByte&&f.rule<prev.rule)))return null;
  seen.add(k);prev=f;result.push({rule:f.rule,api:f.api,startByte:f.startByte,endByte:f.endByte});
 }return result;
}
export async function observeJavaSecurity(input={},options={}){
 if(!input||Object.keys(input).some(k=>!['source','sourceSha256','revisionSha256','path','expectedToolchainSha256','signal'].includes(k))||typeof input.source!=='string'||!input.source.length||input.source.length>32768||
 typeof input.path!=='string'||input.path.length>256||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.java$/.test(input.path)||![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(x=>typeof x==='string'&&sha.test(x))||hash(input.source)!==input.sourceSha256||input.signal?.aborted)return blocked('INVALID_JAVA_SECURITY_REQUEST');
 const {path,source,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input;
 if(!/^[\x09\x0a\x0d\x20-\x7e]+$/.test(source)||/[\\@]/.test(source))return blocked('OUTSIDE_CLOSED_JAVA_SECURITY_SOURCE');
 let tool,cwd;try{tool=await registerJavaSecurityToolchain({...options,signal});}catch{return blocked('JAVA_SECURITY_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('JAVA_SECURITY_TOOLCHAIN_MISMATCH');
 try{
  cwd=await mkdtemp(join(tmpdir(),'testlab-java-security-'));const empty=join(cwd,'empty'),src=join(cwd,basename(path)),trusted=join(cwd,'helper','JavaSecurityProbe.java');await mkdir(empty,{mode:0o700});await mkdir(join(cwd,'helper'),{mode:0o700});
  const bytes=await readFile(helper);if(hash(bytes)!==tool.helperSha256)return blocked('JAVA_SECURITY_EVIDENCE_CHANGED');
  await writeFile(src,source,{mode:0o600,flag:'wx'});await writeFile(trusted,bytes,{mode:0o600,flag:'wx'});
  const r=await runBoundedProcess({binary:tool.native.components.launcher.path,args:['-Xmx256m','--source','21',trusted,src,empty],cwd,signal,timeoutMs:30000,outputLimit:65536});
  if(r.status!=='COMMAND_SUCCEEDED'||r.exitCode!==0||!r.terminationConfirmed||r.outputTruncated)return blocked('JAVA_SECURITY_WORKER_UNCONFIRMED');
  const lines=r.output.trimEnd().split('\n'),[status,reason,...extra]=lines.shift().split('\t');if(extra.length||!['OBSERVED','TYPE_ERRORS','BLOCKED'].includes(status))return blocked('JAVA_SECURITY_REPORT_INVALID');
  const f=[];
  for(const line of lines){const [rule,api,start,end,...tail]=line.split('\t');if(tail.length||!/^\d{1,6}$/.test(start)||!/^\d{1,6}$/.test(end))return blocked('JAVA_SECURITY_REPORT_INVALID');f.push({rule,api,startByte:Number(start),endByte:Number(end)});}
  const findings=canonicalFindings(f,source.length);
  if(!findings||(status==='OBSERVED'?reason!==undefined:!reasonPattern.test(reason??'')||findings.length!==0))return blocked('JAVA_SECURITY_REPORT_INVALID');
  if(signal?.aborted||hash(await readFile(src))!==sourceSha256||hash(await readFile(trusted))!==tool.helperSha256||(await registerJavaSecurityToolchain({...options,signal})).toolchainSha256!==expectedToolchainSha256)return blocked('JAVA_SECURITY_EVIDENCE_CHANGED');
  return {status,reason:reason??null,scope:{path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,profile:scopeLabel},findings,...flags};
 }catch{return blocked('JAVA_SECURITY_OBSERVATION_UNCONFIRMED');}finally{if(cwd)await rm(cwd,{recursive:true,force:true});}
}
export function createJavaSecuritySampleAdapter(options={}){
 if(!options||Object.keys(options).sort().join(',')!=='binary,expectedToolchainSha256'||typeof options.binary!=='string'||!isAbsolute(options.binary)||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned Java security compiler required');
 const {binary,expectedToolchainSha256}=options;
 const bind=sample=>{
  if(!sample||typeof sample.path!=='string'||sample.path.length>256||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.java$/.test(sample.path)||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||sample.source.length<1||sample.source.length>32768)throw Error('Immutable Java security sample required');
  const source=Buffer.from(sample.source);if(!Buffer.from(source.toString('utf8')).equals(source))throw Error('Invalid Java security UTF-8');return {path:sample.path,revisionSha256:sample.revisionSha256,sourceSha256:hash(source),source};
 };
 const evidence=(bound,status,findings,reason)=>({schemaVersion:1,status,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,scope:scopeLabel,findings,reason,...flags});
 return {id:'isolated-java-native-security-api-review',language:'java',mode:'native-jdk-security-api-review',toolchain:'java-security:'+expectedToolchainSha256,passingStatuses:Object.freeze(['OBSERVED']),bind,
  canonicalize(report,bound){
   if(!report||!['OBSERVED','TYPE_ERRORS','BLOCKED'].includes(report.status))return null;
   const f=canonicalFindings(report.findings,bound.source.length);if(!f||(report.status==='OBSERVED'?report.reason!==null:!reasonPattern.test(report.reason??'')||f.length))return null;
   const canonical=evidence(bound,report.status,f,report.reason);return same(report,canonical)?canonical:null;
  },
  async observe(bound){
   const r=await observeJavaSecurity({path:bound.path,source:bound.source.toString('utf8'),sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,expectedToolchainSha256},{javaPath:binary});
   if(r.executedCustomerSource!==false||r.vulnerabilityFree!=='NOT_CLAIMED')throw Error('Unbound Java security observation');
   if(!r.scope)return evidence(bound,'BLOCKED',[],reasonPattern.test(r.reason??'')?r.reason:'JAVA_SECURITY_UNCONFIRMED');
   if(r.scope.path!==bound.path||r.scope.sourceSha256!==bound.sourceSha256||r.scope.revisionSha256!==bound.revisionSha256||r.scope.toolchainSha256!==expectedToolchainSha256)throw Error('Java security scope mismatch');
   return evidence(bound,r.status,r.findings,r.reason);
  }
 };
}
