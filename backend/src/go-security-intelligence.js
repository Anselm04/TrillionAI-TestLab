import {createHash} from 'node:crypto';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {registerGoIntervalToolchain} from './go-interval-analysis.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const apiRules={
 DYNAMIC_EXECUTABLE_REVIEW:['os/exec.Command'],DYNAMIC_SHELL_COMMAND_REVIEW:['os/exec.Command'],UNRESOLVED_SHELL_ARGUMENT_REVIEW:['os/exec.Command'],
 DYNAMIC_SQL_TEXT_REVIEW:['database/sql.DB.Query'],DYNAMIC_OUTBOUND_URL_REVIEW:['net/http.Get'],DYNAMIC_FILE_PATH_REVIEW:['os.ReadFile'],
 WEAK_DIGEST_API_REVIEW:['crypto/md5.Sum','crypto/sha1.Sum'],INDIRECT_ENROLLED_API_REVIEW:['os/exec.Command','database/sql.DB.Query','net/http.Get','os.ReadFile','crypto/md5.Sum','crypto/sha1.Sum']
};
const flags={executed:false,executedCustomerSource:false,vulnerabilityFree:'NOT_CLAIMED',productionReady:false,deploymentAuthorized:false};
const scopeLabel='CLOSED_ENROLLED_GO_API_BINDING_REVIEW';
const block=reason=>({status:'BLOCKED',reason,...flags});
const reasonPattern=/^[A-Z][A-Z0-9_]{0,79}$/;
export async function registerGoSecurityToolchain({signal,workerPath=process.env.TESTLAB_GO_SECURITY_WORKER??process.env.TESTLAB_GO_SYNTAX}={}){
 const native=await registerGoIntervalToolchain({signal,workerPath}),body={native,configurationSha256:hash(JSON.stringify({profile:scopeLabel,rules:apiRules,imports:'ONLY_REVIEWED_SYNTHETIC_API_SIGNATURES',runtimeExecution:false}))};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
function canonicalFindings(findings,sourceBytes){
 if(!Array.isArray(findings)||findings.length>127)return null;
 const result=[];let previous=null;const seen=new Set();
 for(const f of findings){
  if(!f||Object.keys(f).sort().join(',')!=='api,endByte,rule,startByte'||!Object.hasOwn(apiRules,f.rule)||!apiRules[f.rule].includes(f.api)||!Number.isSafeInteger(f.startByte)||!Number.isSafeInteger(f.endByte)||f.startByte<0||f.endByte<=f.startByte||f.endByte>sourceBytes)return null;
  const key=JSON.stringify(f);if(seen.has(key)||previous&&(f.startByte<previous.startByte||f.startByte===previous.startByte&&(f.endByte<previous.endByte||f.endByte===previous.endByte&&f.rule<previous.rule)))return null;
  seen.add(key);previous=f;result.push({rule:f.rule,api:f.api,startByte:f.startByte,endByte:f.endByte});
 }
 return result;
}
export async function observeGoSecurity(input={},options={}){
 if(!input||Object.keys(input).some(k=>!['source','sourceSha256','revisionSha256','path','expectedToolchainSha256','signal'].includes(k))||typeof input.source!=='string'||!input.source.length||Buffer.byteLength(input.source)>32768||
 typeof input.path!=='string'||input.path.length>256||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.go$/.test(input.path)||![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(x=>typeof x==='string'&&sha.test(x))||hash(input.source)!==input.sourceSha256||input.signal?.aborted)return block('INVALID_GO_SECURITY_REQUEST');
 const {path,source,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input;let tool,cwd;
 try{tool=await registerGoSecurityToolchain({...options,signal});}catch{return block('GO_SECURITY_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('GO_SECURITY_TOOLCHAIN_MISMATCH');
 try{
  cwd=await mkdtemp(join(tmpdir(),'testlab-go-security-'));const f=join(cwd,'request.json');
  await writeFile(f,JSON.stringify({schemaVersion:1,path,sourceSha256,revisionSha256,sourceBase64:Buffer.from(source).toString('base64')}),{mode:0o600,flag:'wx'});
  const r=await runBoundedProcess({binary:tool.native.worker.path,args:['--security-file',f],cwd,signal,timeoutMs:10000,outputLimit:65536});
  if(r.status!=='COMMAND_SUCCEEDED'||r.exitCode!==0||!r.terminationConfirmed||r.outputTruncated)return block('GO_SECURITY_WORKER_UNCONFIRMED');
  const n=JSON.parse(r.output),findings=canonicalFindings(n.findings,Buffer.byteLength(source));
  if(n.schemaVersion!==1||n.toolchain!=='go1.27.5'||n.sourcePath!==path||n.sourceSha256!==sourceSha256||n.revisionSha256!==revisionSha256||n.executed!==false||!findings||!['OBSERVED','TYPE_ERRORS','FAILED','BLOCKED'].includes(n.status)||
     (n.status==='OBSERVED'?n.reason!==undefined:!reasonPattern.test(n.reason??'')||findings.length!==0))return block('GO_SECURITY_REPORT_INVALID');
  if(signal?.aborted||(await registerGoSecurityToolchain({...options,signal})).toolchainSha256!==expectedToolchainSha256)return block('GO_SECURITY_TOOLCHAIN_CHANGED');
  return {status:n.status,reason:n.reason??null,scope:{path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,profile:scopeLabel},findings,...flags};
 }catch{return block('GO_SECURITY_OBSERVATION_UNCONFIRMED');}finally{if(cwd)await rm(cwd,{recursive:true,force:true});}
}
export function createGoSecuritySampleAdapter(options={}){
 if(!options||Object.keys(options).sort().join(',')!=='binary,expectedToolchainSha256'||typeof options.binary!=='string'||!isAbsolute(options.binary)||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned Go security worker required');
 const {binary,expectedToolchainSha256}=options;
 const bind=sample=>{
  if(!sample||typeof sample.path!=='string'||sample.path.length>256||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.go$/.test(sample.path)||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||sample.source.length<1||sample.source.length>32768)throw Error('Immutable Go security sample required');
  const source=Buffer.from(sample.source);if(!Buffer.from(source.toString('utf8')).equals(source))throw Error('Invalid Go security UTF-8');return {path:sample.path,revisionSha256:sample.revisionSha256,sourceSha256:hash(source),source};
 };
 const evidence=(bound,status,findings,reason)=>({schemaVersion:1,status,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,scope:scopeLabel,findings,reason,...flags});
 return {id:'isolated-go-enrolled-security-api-review',language:'go',mode:'closed-enrolled-security-api-review',toolchain:'go-security:'+expectedToolchainSha256,passingStatuses:Object.freeze(['OBSERVED']),bind,
  canonicalize(report,bound){
   if(!report||!['OBSERVED','TYPE_ERRORS','FAILED','BLOCKED'].includes(report.status))return null;
   const f=canonicalFindings(report.findings,bound.source.length);if(!f||(report.status==='OBSERVED'?report.reason!==null:!reasonPattern.test(report.reason??'')||f.length))return null;
   const canonical=evidence(bound,report.status,f,report.reason);return same(report,canonical)?canonical:null;
  },
  async observe(bound){
   const r=await observeGoSecurity({path:bound.path,source:bound.source.toString('utf8'),sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,expectedToolchainSha256},{workerPath:binary});
   if(r.executedCustomerSource!==false||r.vulnerabilityFree!=='NOT_CLAIMED')throw Error('Unbound security observation');
   if(!r.scope)return evidence(bound,'BLOCKED',[],reasonPattern.test(r.reason??'')?r.reason:'GO_SECURITY_UNCONFIRMED');
   if(r.scope.path!==bound.path||r.scope.sourceSha256!==bound.sourceSha256||r.scope.revisionSha256!==bound.revisionSha256||r.scope.toolchainSha256!==expectedToolchainSha256)throw Error('Go security scope mismatch');
   return evidence(bound,r.status,r.findings,r.reason);
  }
 };
}
