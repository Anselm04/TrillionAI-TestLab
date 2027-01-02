import {createHash,createPublicKey,sign,verify} from 'node:crypto';
import {readdir,readFile} from 'node:fs/promises';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {fixedSemanticFixture,fixedNegativeSemanticFixture,fixedCrossPlatformObjectFixture,fixedGoCrossImageFixture} from './fixed-semantic-fixtures.js';
import {adapterGovernancePayload} from './language-adapter-governance.js';
import {normalizeProjectExecutionScope} from './project-execution-scope.js';

const sha=/^[a-f0-9]{64}$/, sig=/^[A-Za-z0-9+/]{86}==$/;
const hash=x=>createHash('sha256').update(x).digest('hex');
const digest=x=>hash(JSON.stringify(x));
import {validateCrossPlatformObjectReport} from './fixed-cross-platform-object.js';
import {validateFixedGoCrossImageReport} from './fixed-go-cross-image.js';
const isCrossImage=e=>e.manifest.profileId==='registered-cross-platform-image';
const isCrossPlatform=e=>e.manifest.profileId==='registered-cross-platform-object';
const isNegative=e=>e.manifest.profileId==='registered-native-negative-control';
const fixtureFor=(languageId,suiteId)=>suiteId==='cross-platform-image'?fixedGoCrossImageFixture(languageId):suiteId==='cross-platform-object'?fixedCrossPlatformObjectFixture(languageId):suiteId==='negative'?fixedNegativeSemanticFixture(languageId):fixedSemanticFixture(languageId);
const enrolledFixture=e=>fixtureFor(e.manifest.languageId,isCrossImage(e)?'cross-platform-image':isCrossPlatform(e)?'cross-platform-object':isNegative(e)?'negative':undefined);
const exact=(x,keys)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===keys;
const validSha=x=>typeof x==='string'&&sha.test(x);
const keyDigest=key=>hash(key.export({type:'spki',format:'der'}));
const root=fileURLToPath(new URL('../',import.meta.url));
const evidenceKind='STATIC_NATIVE_SEMANTIC_FIXTURE';
const flags={executedCustomerSource:false,executionAuthorized:false,productionReady:false,deploymentAuthorized:false};
const assertLive=signal=>{if(signal?.aborted)throw Error('Semantic fixture cancelled');};

// Pin the complete backend source/worker closure, not just the entry point.
// This conservative pin deliberately requires reenrollment after code changes.
export async function nativeFixtureSourceClosure(){
 const files=[];
 async function walk(relative){
  for(const entry of (await readdir(join(root,relative),{withFileTypes:true})).sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0)){
   const path=relative+'/'+entry.name;
   if(entry.isDirectory())await walk(path);
   else if(entry.isFile())files.push({path,sha256:hash(await readFile(join(root,path)))});
   else throw Error('Unsupported backend source artifact');
  }
 }
 await walk('src');await walk('tools');
 return digest(files);
}
function profileContext(c,enrollment){
 if(!exact(c,'definitionSha256,profileId,revisionSha256,runId')||typeof c.runId!=='string'||!(/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(c.runId))||
 c.profileId!==enrollment.id||c.definitionSha256!==enrollment.definitionSha256||c.revisionSha256!==enrollment.manifest.revisionSha256)throw Error('Semantic execution context mismatch');
 return {runId:c.runId,profileId:c.profileId,definitionSha256:c.definitionSha256,revisionSha256:c.revisionSha256};
}
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
function nativeInput(entry,manifest,signal){
 const base={revisionSha256:manifest.revisionSha256,expectedToolchainSha256:manifest.toolchainSha256};
 if(!['web-closed-semantic-bindings','wasm-closed-control-flow'].includes(entry.module))base.signal=signal;
 const f=entry.fixture;
 if(entry.fixedImage)return base;
 if(entry.fixedObject)return {...base,language:entry.nativeLanguage};
 if(f.files!==undefined)return {...base,files:structuredClone(f.files)};
 if(entry.nativeLanguage)return {...base,language:entry.nativeLanguage,path:f.path,source:f.source,sourceSha256:hash(f.source)};
 if(f.path!==undefined)return {...base,path:f.path,source:f.source,sourceSha256:hash(f.source)};
 if(f.source!==undefined)return {...base,source:f.source};
 return {...base,html:f.html,css:f.css,htmlSha256:hash(f.html),cssSha256:hash(f.css)};
}
function validateNative(report,entry,manifest){
 const s=report?.scope,f=entry.fixture;
 if(entry.fixedImage&&!validateFixedGoCrossImageReport(report,manifest.revisionSha256,manifest.toolchainSha256))throw Error('Cross-platform image evidence invalid');
 if(entry.fixedObject&&!validateCrossPlatformObjectReport(report,entry.nativeLanguage,manifest.revisionSha256,manifest.toolchainSha256))throw Error('Cross-platform object evidence invalid');
 if(!report||typeof report.status!=='string'||![entry.expectedStatus,entry.positiveStatus,...[entry.rejection].flat()].includes(report.status)||report.executedCustomerSource!==false||
 report.productionReady!==false||report.deploymentAuthorized!==false||report.executed===true||report.invokedCustomerFunctions===true||
 report.instantiated===true||report.applied===true||report.provisioned===true||s?.revisionSha256!==manifest.revisionSha256||s.toolchainSha256!==manifest.toolchainSha256||
 !validSha(s.configurationSha256))throw Error('Unconfirmed native evidence');
 if(f.files!==undefined){
  const expected=entry.module==='fsharp-closed-semantics'?f.files:[...f.files].sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
  if(!Array.isArray(s.manifest)||s.manifest.length!==expected.length||s.manifestSha256!==digest(s.manifest)||
     s.manifest.some((row,index)=>!exact(row,'bytes,path,sourceSha256')||row.path!==expected[index].path||row.bytes!==Buffer.byteLength(expected[index].source)||row.sourceSha256!==hash(expected[index].source)))throw Error('Native file manifest mismatch');
 }else if(f.source!==undefined){
  if(s.sourceSha256!==hash(f.source)||(f.path!==undefined&&s.path!==f.path)||(entry.nativeLanguage!==undefined&&s.language!==entry.nativeLanguage))throw Error('Native source binding mismatch');
 }else if(s.htmlSha256!==hash(f.html)||s.cssSha256!==hash(f.css))throw Error('Native web source binding mismatch');
 const positive=entry.negative?entry.positiveStatus:entry.expectedStatus;
 if(report.status===positive&&(!report.observation||!validSha(report.observationSha256)))throw Error('Missing native observation');
 if(report.status!==positive){const diagnostics=report.diagnostics??report.observation?.diagnostics;if(!Array.isArray(diagnostics)||!diagnostics.length)throw Error('Missing native diagnostics');
  if(entry.negative&&report.status===entry.expectedStatus&&entry.diagnostic&&!diagnostics.some(d=>typeof d.code==='string'&&d.code.includes(entry.diagnostic)))throw Error('Expected native diagnostic not observed');
 }
 const encoded=JSON.stringify(report);
 if(Buffer.byteLength(encoded)>200000)throw Error('Native evidence budget');
 return JSON.parse(encoded);
}

// Operator enrollment has no customer source or executable command arguments.
export async function prepareGovernedSemanticFixture(input={}){
 if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).some(k=>!['languageId','revisionSha256','generation','scope','reviewerPublicKey','signal','suiteId'].includes(k)))throw Error('Invalid fixed enrollment fields');
 const {languageId,revisionSha256,generation,scope,reviewerPublicKey,signal,suiteId}=input;
 if(suiteId!==undefined&&!['negative','cross-platform-object','cross-platform-image'].includes(suiteId))throw Error('Unknown semantic fixture suite');
 assertLive(signal);
 if(!validSha(revisionSha256)||!Number.isSafeInteger(generation)||generation<1||
 reviewerPublicKey?.type!=='public'||reviewerPublicKey.asymmetricKeyType!=='ed25519')throw Error('Invalid semantic enrollment');
 const projectScope=normalizeProjectExecutionScope(scope);
 if(!projectScope)throw Error('Protected project scope required');
 const entry=fixtureFor(languageId,suiteId);
 const before=await nativeFixtureSourceClosure();
 const module=await import('./'+entry.module+'.js');
 const pin=await module[entry.register]({signal,...(entry.registerLanguage?{language:entry.nativeLanguage}:{})});
 if(!validSha(pin.toolchainSha256))throw Error('Native toolchain unconfirmed');
 const implementationSha256=hash(await readFile(join(root,'src',entry.module+'.js')));
 const fixtureSha256=digest(entry.fixture),reviewerKeySha256=keyDigest(reviewerPublicKey);
 const testId=(suiteId==='cross-platform-image'?'native-cross-platform-image:':suiteId==='cross-platform-object'?'native-cross-platform-object:':suiteId==='negative'?'native-semantic-negative:':'native-semantic:')+languageId,environmentId=(suiteId==='cross-platform-image'?'fixed-native-image:':suiteId==='cross-platform-object'?'fixed-native-object:':suiteId==='negative'?'fixed-native-negative:':'fixed-native-static:')+languageId;
 const configurationSha256=digest({languageId,projectScope,fixtureSha256,expectedStatus:entry.expectedStatus,reviewerKeySha256,testId,environmentId,evidenceKind});
 const dependencyManifest=[
  {name:'backend-source-worker-closure',sha256:before},
  {name:'backend-package-lock',sha256:hash(await readFile(join(root,'package-lock.json')))},
  {name:'native-toolchain-identity',sha256:pin.toolchainSha256},
 ];
 const manifest={schemaVersion:1,languageId,profileId:entry.adapterId,generation,state:'ACTIVE',revisionSha256,implementationSha256,configurationSha256,toolchainSha256:pin.toolchainSha256,dependencyManifest,scope:'STATIC_ANALYSIS_ONLY'};
 const manifestPayload=adapterGovernancePayload(manifest);
 if(before!==await nativeFixtureSourceClosure())throw Error('Backend source changed during enrollment');
 assertLive(signal);
 const id=(suiteId==='cross-platform-image'?'semantic-image-fixture:':suiteId==='cross-platform-object'?'semantic-object-fixture:':suiteId==='negative'?'semantic-negative-fixture:':'semantic-fixture:')+languageId,definitionSha256=hash(manifestPayload);
 return {id,definitionSha256,manifest,scope:projectScope,fixtureSha256,reviewerKeySha256,testId,environmentId};
}
async function currentEnrollment(enrollment,key,signal){
 const e=await prepareGovernedSemanticFixture({languageId:enrollment.manifest.languageId,revisionSha256:enrollment.manifest.revisionSha256,
 generation:enrollment.manifest.generation,scope:enrollment.scope,reviewerPublicKey:key,signal,...(isCrossImage(enrollment)?{suiteId:'cross-platform-image'}:isCrossPlatform(enrollment)?{suiteId:'cross-platform-object'}:isNegative(enrollment)?{suiteId:'negative'}:{})});
 if(!same(e,enrollment))throw Error('Semantic enrollment changed');
 return e;
}
async function collect(enrollment,signal){
 assertLive(signal);
 const entry=enrolledFixture(enrollment);
 const m=await import('./'+entry.module+'.js');
 const report=validateNative(await m[entry.observe](nativeInput(entry,enrollment.manifest,signal)),entry,enrollment.manifest);
 assertLive(signal);
 return report;
}
const receiptPayload=body=>Buffer.from('TestLab fixed native semantic review v1\0'+JSON.stringify(body));
const enrolledManifestDigest=manifest=>{const bytes=adapterGovernancePayload(manifest);return hash(bytes.subarray(bytes.indexOf(0)+1));};
const receiptBody=(context,e,report,manifestSha256)=>({schemaVersion:1,context,scope:e.scope,manifestSha256,testId:e.testId,environmentId:e.environmentId,evidenceKind,
 fixtureSha256:e.fixtureSha256,reviewerKeySha256:e.reviewerKeySha256,reportSha256:digest(report),nativeStatus:report.status,...flags});

// The reviewer is provisioned with the fixed enrollment and signing key,
// not with collector output or an operator-supplied command. It independently
// re-registers the native toolchain and reproduces the exact report.
export async function signGovernedSemanticFixtureReplay({enrollment,context,manifestSha256,reviewerPrivateKey,signal}={}){
 if(reviewerPrivateKey?.type!=='private'||reviewerPrivateKey.asymmetricKeyType!=='ed25519'||!validSha(manifestSha256))throw Error('Independent Ed25519 reviewer required');
 const key=createPublicKey(reviewerPrivateKey);
 const e=await currentEnrollment(enrollment,key,signal),c=profileContext(context,e);
 if(manifestSha256!==enrolledManifestDigest(e.manifest))throw Error('Independent manifest mismatch');
 const report=await collect(e,signal);
 await currentEnrollment(e,key,signal);
 const body=receiptBody(c,e,report,manifestSha256);
 return {body,signature:sign(null,receiptPayload(body),reviewerPrivateKey).toString('base64')};
}

export function createGovernedSemanticFixtureProfile({enrollment,governance,reviewerPublicKey,review}={}){
 if(!enrollment||typeof governance?.assess!=='function'||typeof governance?.reviewerIdentity!=='function'||typeof review!=='function'||
 reviewerPublicKey?.type!=='public'||reviewerPublicKey.asymmetricKeyType!=='ed25519')throw Error('Governed semantic profile requires independent reviewer');
 const e=structuredClone(enrollment),scope=normalizeProjectExecutionScope(e.scope);
 if(!scope||keyDigest(reviewerPublicKey)!==e.reviewerKeySha256||governance.reviewerIdentity()!==e.reviewerKeySha256)throw Error('Reviewer identity mismatch');
 const entry=enrolledFixture(e);
 const active=()=>{
  const result=governance.assess(e.manifest);
  if(result.status!=='MATCHED_ACTIVE_MANIFEST'||result.manifestSha256!==enrolledManifestDigest(e.manifest)||result.generation!==e.manifest.generation||result.executionAuthorized!==false)throw Error('Semantic governance inactive');
  return result.manifestSha256;
 };
 const receiptValid=(receipt,context,report,manifestSha256)=>{
  if(!exact(receipt,'body,signature')||!same(receipt.body,receiptBody(context,e,report,manifestSha256))||
  typeof receipt.signature!=='string'||!sig.test(receipt.signature)||Buffer.from(receipt.signature,'base64').toString('base64')!==receipt.signature)return false;
  return verify(null,receiptPayload(receipt.body),reviewerPublicKey,Buffer.from(receipt.signature,'base64'));
 };
 return Object.freeze({id:e.id,definitionSha256:e.definitionSha256,scope,testId:e.testId,environmentId:e.environmentId,evidenceKind,
  async execute(context,signal){
   const c=profileContext(context,e);await currentEnrollment(e,reviewerPublicKey,signal);
   const manifestSha256=active(),report=await collect(e,signal);
   if(active()!==manifestSha256)throw Error('Semantic governance changed during collection');
   const receipt=await review({enrollment:structuredClone(e),context:c,manifestSha256},signal);
   assertLive(signal);
   if(!receiptValid(receipt,c,report,manifestSha256)||active()!==manifestSha256)throw Error('Independent replay mismatch');
   return {...c,testId:e.testId,environmentId:e.environmentId,evidenceKind,evidenceId:'semantic:'+c.runId,status:report.status===entry.expectedStatus?'PASSED':'FAILED',report,receipt,...flags};
  },
  async verify(observation,context,signal){
   try{
    const c=profileContext(context,e);await currentEnrollment(e,reviewerPublicKey,signal);
    const manifestSha256=active(),report=validateNative(observation?.report,entry,e.manifest);
    const expected={...c,testId:e.testId,environmentId:e.environmentId,evidenceKind,evidenceId:'semantic:'+c.runId,status:report.status===entry.expectedStatus?'PASSED':'FAILED',report,receipt:observation.receipt,...flags};
    return same(observation,expected)&&receiptValid(observation.receipt,c,report,manifestSha256)&&active()===manifestSha256&&!signal?.aborted;
   }catch{return false;}
  }
 });
}
