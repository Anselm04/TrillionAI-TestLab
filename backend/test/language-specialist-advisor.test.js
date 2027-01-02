import {test} from 'node:test';
import assert from 'node:assert/strict';
import {catalogLanguageSpecialists,adviseLanguageSpecialist} from '../src/language-specialist-advisor.js';
import {languageReferenceCorpusSha256} from '../src/language-reference-corpus.js';
import {verificationGoals} from '../src/language-verification-strategy.js';
const rev='a'.repeat(64);
test('all 47 language-specific advisors use registered requirement and reference scopes with no execution',async()=>{
 const catalog=catalogLanguageSpecialists();assert.equal(catalog.length,47);
 for(const entry of catalog){
  const r=await adviseLanguageSpecialist({languageId:entry.languageId,goal:'SEMANTIC',revisionSha256:rev,referenceEdition:entry.editions[0],referenceCorpusSha256:entry.referenceCorpusSha256,maxRecommendations:2});
  assert.ok(['GAPS_REMAIN','REVIEW_REQUIRED'].includes(r.status),entry.languageId);assert.equal(r.specialistId,entry.specialistId);assert.equal(r.adviceSource,'DETERMINISTIC_RULE_GROUNDED');
  assert.deepEqual([...r.recommendations.map(s=>s.requirementId),...r.remainingRequirementIds].sort(),[...verificationGoals.SEMANTIC].sort());
  assert.equal(r.sourceProved,false);assert.equal(r.modelExecutionAuthorized,false);assert.equal(r.customerExecutionAuthorized,false);
 }
});
test('untrusted optional adviser can reorder only known requirements; invalid and slow advice falls back',async()=>{
 const input={languageId:'protobuf',goal:'SEMANTIC',revisionSha256:rev,referenceEdition:'proto3-wire-reference-2027-01-02',referenceCorpusSha256:languageReferenceCorpusSha256,maxRecommendations:16};
 const baseline=await adviseLanguageSpecialist(input);
 const accepted=await adviseLanguageSpecialist(input,{proposeOrder:async context=>{assert.ok(context.referenceCards.length);assert.equal(Object.hasOwn(context,'source'),false);return [...context.registeredRequirements].reverse().map(x=>x.requirementId);}});
 assert.equal(accepted.adapterStatus,'ORDER_ACCEPTED');assert.equal(accepted.adviceSource,'VALIDATED_OPERATOR_ADVISER_ORDER');assert.deepEqual(accepted.recommendations.map(r=>r.requirementId),[...verificationGoals.SEMANTIC].reverse());
 for(const proposer of [()=>['RUN_SCRIPT'],()=>['LANG-02'],()=>verificationGoals.SEMANTIC.map(()=> 'LANG-02'),()=>({command:'ignored'}),()=>new Promise(()=>{})]){
  const r=await adviseLanguageSpecialist(input,{proposeOrder:proposer,timeoutMs:20});assert.equal(r.adapterStatus,'ORDER_REJECTED_OR_UNAVAILABLE');assert.deepEqual(r.recommendations,baseline.recommendations);assert.equal(r.executed,false);
 }
 assert.equal((await adviseLanguageSpecialist({...input,referenceCorpusSha256:'b'.repeat(64)})).status,'BLOCKED');
 const abort=new AbortController();const result=adviseLanguageSpecialist(input,{proposeOrder:()=>new Promise(()=>{}),signal:abort.signal,timeoutMs:1000});abort.abort();assert.equal((await result).status,'BLOCKED');
});

import {languageRequirementTrace} from '../src/language-requirement-trace.js';
test('language-specific advisory architecture records bounded LANG14 evidence without model qualification',()=>{
 for(const l of languageRequirementTrace().languages){const row=l.requirements.find(r=>r.id==='LANG-14');assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.ok(row.evidence.some(e=>e.profileId==='registered-language-specialist-advisor'));assert.match(row.scope,/No trained or connected generative model/);}
});
