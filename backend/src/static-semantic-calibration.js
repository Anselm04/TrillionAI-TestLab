import {createHash} from 'node:crypto';
import {normalizeProjectExecutionScope,sameProjectExecutionScope} from './project-execution-scope.js';
import {fixedSemanticFixtureIds,fixedSemanticFixture,fixedNegativeSemanticFixtureIds,fixedNegativeSemanticFixture} from './fixed-semantic-fixtures.js';
import {independentStaticCorpusIds} from './independent-static-corpus.js';
const sha=/^[a-f0-9]{64}$/,uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const labels={
 javascript:[['typed-promise-join','POSITIVE','ANALYZED'],['unconsumed-promise','UNRESOLVED','PARTIAL']],
 typescript:[['typed-await-and-return','POSITIVE','ANALYZED'],['unconsumed-promise','UNRESOLVED','PARTIAL']],
 sql:[['declared-columns','POSITIVE','VALIDATED'],['unknown-column','NEGATIVE','INVALID_QUERY'],['reference-rejects-unknown-column','NEGATIVE','REJECTED']],
 graphql:[['typed-fields','POSITIVE','VALIDATED'],['unknown-field','NEGATIVE','INVALID_QUERY']],
 yaml:[['typed-declarations','POSITIVE','VALIDATED'],['invalid-boolean','NEGATIVE','INVALID_CONFIGURATION']],
 protobuf:[['declared-descriptor','POSITIVE','PARSED'],['duplicate-field-number','NEGATIVE','INVALID']],
 c:[['direct-native-binding','POSITIVE','BINDINGS_OBSERVED'],['invalid-call','NEGATIVE','COMPILER_REJECTED']],
 cpp:[['long-overload','POSITIVE','BINDINGS_OBSERVED'],['int-overload','POSITIVE','BINDINGS_OBSERVED'],['invalid-call','NEGATIVE','COMPILER_REJECTED']],
 go:[['typed-channel-flow','POSITIVE','OBSERVED'],['invalid-direction','NEGATIVE','TYPE_ERRORS'],['unresolved-goroutine','UNRESOLVED','PARTIAL']],
 python:[['scalar-annotations','POSITIVE','CHECKED'],['invalid-assignment-return','NEGATIVE','TYPE_MISMATCH']],
 scala:[['declared-call','POSITIVE','ANALYZED:ACCEPTED'],['incompatible-argument','NEGATIVE','DIAGNOSTICS:TYPE_MISMATCH']],
 solidity:[['uint-native-ast','POSITIVE','TYPES_OBSERVED'],['bool-native-ast','POSITIVE','TYPES_OBSERVED'],['wrong-native-type','NEGATIVE','COMPILER_TYPE_REJECTED']],
 vyper:[['uint-native-ast','POSITIVE','TYPES_OBSERVED'],['bool-native-ast','POSITIVE','TYPES_OBSERVED'],['wrong-native-type','NEGATIVE','COMPILER_TYPE_REJECTED']],
};
const detailedIds=Object.freeze(Object.keys(labels).sort());
if(JSON.stringify(detailedIds)!==JSON.stringify(independentStaticCorpusIds))throw Error('Calibration corpus registration drift');
// The remaining immutable registered native fixtures have an independently
// reviewed positive observation, not a multi-label benchmark. Preserve that
// distinction and explicitly report absent negative/unresolved controls.
const corpusIds=Object.freeze([...fixedSemanticFixtureIds]);
for(const languageId of corpusIds)if(!Object.hasOwn(labels,languageId)){
 const entry=fixedSemanticFixture(languageId);
 labels[languageId]=[['registered-native-positive','POSITIVE',entry.expectedStatus]];
}
const corpusSha256=digest(Object.fromEntries(corpusIds.map(id=>[id,{labels:labels[id],fixtureSha256:digest(fixedSemanticFixture(id).fixture),
 ...(fixedNegativeSemanticFixtureIds.includes(id)?{negativeFixtureSha256:digest(fixedNegativeSemanticFixture(id).fixture),negativeExpectedStatus:fixedNegativeSemanticFixture(id).expectedStatus,standaloneControlKind:fixedNegativeSemanticFixture(id).controlKind}:{})}])));
const flags={calibrationScope:'FIXED_SIGNED_STATIC_CONTROLS',fullyQualified:false,productionReady:false,executionAuthorized:false,deploymentAuthorized:false};
const block=reason=>({status:'BLOCKED',reason,...flags});
function observed(language,o){
 if(!o||typeof o!=='object')return [];
 if(language==='sql')return [o.actual?.schemaValidation?.status,o.negative?.schemaValidation?.status,o.nativeRejected===true?'REJECTED':'UNCONFIRMED'];
 if(language==='graphql')return [o.actual?.schemaValidation?.status,o.negative?.schemaValidation?.status];
 if(['javascript','typescript','yaml','protobuf'].includes(language))return [o.actual?.status,o.negative?.status];
 if(language==='scala')return o.results?.map(r=>r.analysis?.status+':'+r.compiler)??[];
 return o.results?.map(r=>r.status)??[];
}
// Only a trusted, project-scoped durable journal can establish current
// independently signed evidence. No raw reports, source or user data are
// returned. This checks the declared benchmark, not arbitrary accuracy.
export async function calibrateStaticSemanticCorpus(input={}, {journal,signal}={}){
 if(signal?.aborted||!input||Object.keys(input).some(k=>!['scope','revisionSha256','entries'].includes(k))||
 typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||!Array.isArray(input.entries)||input.entries.length<1||input.entries.length>corpusIds.length||
 typeof journal?.get!=='function'||typeof journal?.verifyStoredObservation!=='function'||typeof journal?.scope!=='function')return block('UNREGISTERED_CALIBRATION_INPUT');
 try{
 const scope=normalizeProjectExecutionScope(input.scope);
 if(!scope||!sameProjectExecutionScope(scope,journal.scope()))return block('CALIBRATION_SCOPE_MISMATCH');
 const languages=new Set(),runs=new Set(),rows=[];
 const counters={positive:{expected:0,matched:0},negative:{expected:0,matched:0},unresolved:{expected:0,matched:0}};
 for(const item of input.entries){
  const fields=item&&Object.keys(item).sort().join(',');
  if(!item||!['languageId,runId','languageId,negativeRunId,runId'].includes(fields)||!Object.hasOwn(labels,item.languageId)||typeof item.runId!=='string'||!uuid.test(item.runId)||languages.has(item.languageId)||runs.has(item.runId))return block('INVALID_OR_DUPLICATE_CONTROL_RUN');
  if(Object.hasOwn(item,'negativeRunId')&&(!fixedNegativeSemanticFixtureIds.includes(item.languageId)||typeof item.negativeRunId!=='string'||!uuid.test(item.negativeRunId)||item.negativeRunId===item.runId||runs.has(item.negativeRunId)))return block('INVALID_OR_DUPLICATE_CONTROL_RUN');
  languages.add(item.languageId);runs.add(item.runId);if(item.negativeRunId)runs.add(item.negativeRunId);
  const job=journal.get(item.runId),o=job?.result?.observation;
  const entry=fixedSemanticFixture(item.languageId),detailed=detailedIds.includes(item.languageId);
  if(signal?.aborted||job?.state!=='VERIFIED'||job.integrity!==true||job.profileId!=='semantic-fixture:'+item.languageId||job.revisionSha256!==input.revisionSha256||o?.runId!==item.runId||
   o.evidenceKind!=='STATIC_NATIVE_SEMANTIC_FIXTURE'||o.executedCustomerSource!==false||o.report?.scope?.revisionSha256!==input.revisionSha256||
   (detailed&&(o.report.status!=='STATIC_CORPUS_MATCHED'||o.report.scope?.language!==item.languageId))||
   o.receipt?.body?.testId!=='native-semantic:'+item.languageId||o.receipt.body.fixtureSha256!==digest(entry.fixture)||
   typeof o.receipt.body.reportSha256!=='string'||!sha.test(o.receipt.body.reportSha256)||
   !await journal.verifyStoredObservation({runId:item.runId,observation:o,signal}))return block('CURRENT_SIGNED_CONTROL_EVIDENCE_REQUIRED');
  const actual=detailed?observed(item.languageId,o.report.observation):[o.report.status],expected=labels[item.languageId];
  if(!Array.isArray(actual)||actual.length!==expected.length)return block('CONTROL_COUNT_MISMATCH');
  let controls;try{controls=expected.map(([controlId,kind,expect],index)=>{
   const observedStatus=actual[index];if(typeof observedStatus!=='string'||!/^[A-Z_:]{1,80}$/.test(observedStatus))throw Error('Unrecognized control observation');
   const matched=observedStatus===expect,key=kind.toLowerCase();counters[key].expected++;if(matched)counters[key].matched++;
   return {controlId,kind,expectedStatus:expect,observedStatus,matched};
  });}catch{return block('CONTROL_OBSERVATION_UNCONFIRMED');}
  let negativeReportSha256;
  if(item.negativeRunId){
   const negative=fixedNegativeSemanticFixture(item.languageId),j=journal.get(item.negativeRunId),n=j?.result?.observation;
   if(signal?.aborted||j?.state!=='VERIFIED'||j.integrity!==true||j.profileId!=='semantic-negative-fixture:'+item.languageId||j.revisionSha256!==input.revisionSha256||n?.runId!==item.negativeRunId||
    n.evidenceKind!=='STATIC_NATIVE_SEMANTIC_FIXTURE'||n.executedCustomerSource!==false||n.report?.scope?.revisionSha256!==input.revisionSha256||
    n.receipt?.body?.testId!=='native-semantic-negative:'+item.languageId||n.receipt.body.fixtureSha256!==digest(negative.fixture)||
    typeof n.receipt.body.reportSha256!=='string'||!sha.test(n.receipt.body.reportSha256)||
    !await journal.verifyStoredObservation({runId:item.negativeRunId,observation:n,signal}))return block('CURRENT_SIGNED_NEGATIVE_CONTROL_REQUIRED');
   const observedStatus=n.report.status;if(typeof observedStatus!=='string'||!/^[A-Z_:]{1,80}$/.test(observedStatus))return block('CONTROL_OBSERVATION_UNCONFIRMED');
   const matched=observedStatus===negative.expectedStatus,counter=counters[negative.controlKind.toLowerCase()];counter.expected++;if(matched)counter.matched++;
   controls.push({controlId:negative.controlKind==='UNRESOLVED'?'registered-native-unresolved':'registered-native-negative',kind:negative.controlKind,expectedStatus:negative.expectedStatus,observedStatus,matched});
   negativeReportSha256=n.receipt.body.reportSha256;
  }
  const missingControlKinds=['POSITIVE','NEGATIVE','UNRESOLVED'].filter(kind=>!controls.some(c=>c.kind===kind));
  rows.push({languageId:item.languageId,runId:item.runId,reportSha256:o.receipt.body.reportSha256,
   ...(negativeReportSha256?{negativeRunId:item.negativeRunId,negativeReportSha256}:{}),
   controlScope:detailed?'DECLARED_MULTI_CONTROL_CORPUS':negativeReportSha256?(fixedNegativeSemanticFixture(item.languageId).controlKind==='UNRESOLVED'?'SEPARATE_SIGNED_POSITIVE_AND_UNRESOLVED':'SEPARATE_SIGNED_POSITIVE_AND_NEGATIVE'):'REGISTERED_POSITIVE_FIXTURE_ONLY',missingControlKinds,controls});
 }
 // Recheck after aggregation: an earlier receipt may have been revoked
 // while a subsequent benchmark was independently verified.
 for(const row of rows){
  const job=journal.get(row.runId),o=job?.result?.observation;
  if(signal?.aborted||o?.receipt?.body?.reportSha256!==row.reportSha256||!await journal.verifyStoredObservation({runId:row.runId,observation:o,signal}))return block('CALIBRATION_EVIDENCE_RETIRED');
  if(row.negativeRunId){const n=journal.get(row.negativeRunId)?.result?.observation;
   if(signal?.aborted||n?.receipt?.body?.reportSha256!==row.negativeReportSha256||!await journal.verifyStoredObservation({runId:row.negativeRunId,observation:n,signal}))return block('CALIBRATION_EVIDENCE_RETIRED');
  }
 }
 const expected=Object.values(counters).reduce((n,c)=>n+c.expected,0),matched=Object.values(counters).reduce((n,c)=>n+c.matched,0);
 return {status:expected===matched?'SCOPED_BENCHMARK_MATCHED':'SCOPED_BENCHMARK_MISMATCH',revisionSha256:input.revisionSha256,projectScopeSha256:digest(scope),corpusSha256,
  registeredLanguageCount:corpusIds.length,detailedControlLanguageCount:detailedIds.length,standaloneNegativeLanguageCount:fixedNegativeSemanticFixtureIds.filter(id=>fixedNegativeSemanticFixture(id).controlKind==='NEGATIVE').length,standaloneUnresolvedLanguageCount:fixedNegativeSemanticFixtureIds.filter(id=>fixedNegativeSemanticFixture(id).controlKind==='UNRESOLVED').length,positiveOnlyLanguageCount:corpusIds.length-detailedIds.length-fixedNegativeSemanticFixtureIds.length,observedLanguageCount:languages.size,missingLanguages:corpusIds.filter(id=>!languages.has(id)),expected,matched,counters,rows:rows.sort((a,b)=>a.languageId<b.languageId?-1:1),...flags};
 }catch{return block('CALIBRATION_UNAVAILABLE');}
}
