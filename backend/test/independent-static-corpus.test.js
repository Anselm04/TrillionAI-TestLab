import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {independentStaticCorpusIds,independentStaticCorpusSource,observeIndependentStaticCorpus,registerIndependentStaticCorpus} from '../src/independent-static-corpus.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
import {fixedSemanticFixtureIds} from '../src/fixed-semantic-fixtures.js';
const hash=x=>createHash('sha256').update(x).digest('hex');
test('independent corpus registry is exact and admits only its immutable source and toolchain',async()=>{
 assert.equal(independentStaticCorpusIds.length,13);
 assert.deepEqual([...fixedSemanticFixtureIds],[...languageRequirementTrace().languages.map(x=>x.id)].sort());
 const f=independentStaticCorpusSource('sql'),tool=await registerIndependentStaticCorpus({language:'sql'}),input={language:'sql',...f,sourceSha256:hash(f.source),revisionSha256:'a'.repeat(64),expectedToolchainSha256:tool.toolchainSha256};
 const result=await observeIndependentStaticCorpus(input);assert.equal(result.status,'STATIC_CORPUS_MATCHED');assert.equal(result.executed,false);
 for(const changed of [{source:f.source+' '},{sourceSha256:'b'.repeat(64)},{expectedToolchainSha256:'c'.repeat(64)},{language:'foreign'},{path:'other.sql'},{command:'invalid'}])assert.equal((await observeIndependentStaticCorpus({...input,...changed})).status,'BLOCKED');
 const aborted=new AbortController();aborted.abort();assert.equal((await observeIndependentStaticCorpus({...input,signal:aborted.signal})).status,'BLOCKED');
 let exercised=0;for(const l of languageRequirementTrace().languages){const r=l.requirements.find(x=>x.id==='LANG-20');assert.equal(r.status,'PARTIALLY_IMPLEMENTED');assert.ok(r.evidence.some(x=>x.profileId==='governed-fixed-semantic-review'));exercised++;}
 assert.equal(exercised,47);
 for(const l of languageRequirementTrace().languages){const r=l.requirements.find(x=>x.id==='LANG-42');const enrolled=r.evidence.some(e=>e.profileId==='registered-static-semantic-calibration');assert.equal(enrolled,true);assert.equal(r.status,'PARTIALLY_IMPLEMENTED');if(!independentStaticCorpusIds.includes(l.id))assert.match(r.scope,/missing negative and unresolved control classes/);}
});
