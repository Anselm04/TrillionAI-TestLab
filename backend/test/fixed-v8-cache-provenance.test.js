import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {fixedV8CacheFixture,registerFixedV8CacheToolchain,observeFixedV8Cache,checkFixedV8CacheBinding} from '../src/fixed-v8-cache-provenance.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const revisionSha256='a'.repeat(64),hash=x=>createHash('sha256').update(x).digest('hex');
for(const language of ['javascript','typescript']){
 test('actual pinned '+language+' V8 cache native replay and exact byte reproduction', {timeout:120000},async()=>{
  const t=await registerFixedV8CacheToolchain(language),req={revisionSha256,expectedToolchainSha256:t.toolchainSha256},r=await observeFixedV8Cache(language,req);
  assert.equal(r.status,'FIXED_V8_CACHE_MATCHED',JSON.stringify(r));assert.ok(r.projection.nativeAccepted&&r.projection.nativeLengthMismatchRejected&&r.projection.sameLengthSourceSubstitutionRefused&&r.projection.cacheMutationRefused);
  assert.equal(r.executed,false);assert.equal(r.cacheReuseAuthorized,false);assert.deepEqual(await observeFixedV8Cache(language,req),r);
  assert.equal((await observeFixedV8Cache(language,{...req,expectedToolchainSha256:'b'.repeat(64)})).status,'BLOCKED');
 });
 test('independent signed '+language+' V8 opaque cache review binds exact source and artifact',{timeout:120000},async()=>{
  const t=await registerFixedV8CacheToolchain(language),f=fixedV8CacheFixture(language),adapter=sampleAssuranceAdapter('fixed-'+language+'-v8-cache',{binary:process.execPath,expectedToolchainSha256:t.toolchainSha256}),sample={path:f.path,source:Buffer.from(f.source),revisionSha256},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
  assert.equal(report.status,'FIXED_V8_CACHE_MATCHED');assert.equal(adapter.canonicalize({...report,cacheReuseAuthorized:true},bound),null);assert.throws(()=>sampleDefinition(adapter,{...sample,source:Buffer.from(f.source.replace('3 + 2','4 + 2'))}));
  const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
  const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
  const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
  assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
 });
}
test('exact V8 binding policy refuses same-length source and changed bytes before native ingestion',()=>{
 const source='fixed',cache=Buffer.alloc(64,3),expected={sourceSha256:hash(source),cacheSha256:hash(cache)};
 assert.equal(checkFixedV8CacheBinding(source,cache,expected),true);assert.equal(checkFixedV8CacheBinding('other',cache,expected),false);
 assert.equal(checkFixedV8CacheBinding(source,Buffer.alloc(64,4),expected),false);
});
test('opaque V8 cache provenance remains scoped to JS/TS LANG-26/27/28',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(x=>x.profileId==='registered-fixed-v8-cache-provenance');assert.equal(Boolean(e),['javascript','typescript'].includes(l.id)&&['LANG-26','LANG-27','LANG-28'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
