import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerV8JitTranslationToolchain,observeV8JitTranslation,validateV8JitTranslationReport,parseFixedV8JitEvidence} from '../src/fixed-v8-jit-translation.js';
import {evaluateFixedNativeTranslationModel} from '../src/formal-fixed-native-translation.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const revisionSha256='a'.repeat(64);
test('actual V8 jitless and confirmed TurboFan optimizer reproduce fixed finite domain', {timeout:120000},async()=>{
 const t=await registerV8JitTranslationToolchain(),req={revisionSha256,expectedToolchainSha256:t.toolchainSha256},r=await observeV8JitTranslation(req);
 assert.equal(r.status,'FIXED_V8_JIT_MATCHED',JSON.stringify(r));assert.deepEqual(r.variants.map(v=>[v.id,v.turboFanConfirmed,v.mismatchCount]),[['jitless',false,0],['optimized',true,0],['mutant',true,1]]);
 assert.equal(r.variants[0].functionSha256,r.variants[1].functionSha256);assert.notEqual(r.variants[1].functionSha256,r.variants[2].functionSha256);
 assert.equal(validateV8JitTranslationReport(r,revisionSha256,t.toolchainSha256),true);const altered=structuredClone(r);altered.variants[1].turboFanConfirmed=false;assert.equal(validateV8JitTranslationReport(altered,revisionSha256,t.toolchainSha256),false);
 assert.deepEqual(await observeV8JitTranslation(req),r);
});
test('actual V8 finite optimizer domain agrees with pinned Z3 recurrence and mutation', {skip:!process.env.TESTLAB_Z3_LIBRARY,timeout:120000},async()=>{
 const t=await registerV8JitTranslationToolchain(),report=await observeV8JitTranslation({revisionSha256,expectedToolchainSha256:t.toolchainSha256}),config={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
 const r=await evaluateFixedNativeTranslationModel({report,language:'javascript',revisionSha256,toolchainSha256:t.toolchainSha256,config});
 assert.equal(r.status,'PROVEN_WITHIN_STATED_ASSUMPTIONS',JSON.stringify(r));assert.deepEqual(r.solver.results,['unsat','sat']);assert.equal(r.counterexample.x,7);assert.equal(r.counterexample.y,11);
});
test('V8 optimizer evidence remains scoped to actual JavaScript criteria',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(x=>x.profileId==='registered-fixed-v8-jit-translation');assert.equal(Boolean(e),l.id==='javascript'&&['LANG-16','LANG-24','LANG-45'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});

test('V8 runtime data remains separate from compiler diagnostic streams and rejects changed rows',async()=>{
 const {fixedNativeTranslationOracle}=await import('../src/fixed-native-translation-validation.js');
 const domain=fixedNativeTranslationOracle(),trace=domain.map(r=>'TRACE:'+r.x+','+r.y+','+r.expected).join('\n')+'\n';
 // A native stderr warning may arrive after stdout has begun; it must
 // never be parsed as a partial runtime data row.
 assert.equal(parseFixedV8JitEvidence('Warning: disabling flag --expose_wasm due to competing flags\n','jitless',trace).rows.length,256);
 const diagnostic='[completed compiling 0x123 <JSFunction transform (sfi = 0x456)> (target TURBOFAN)]';
 assert.equal(parseFixedV8JitEvidence(diagnostic,'optimized',trace).compiled,true);
 assert.throws(()=>parseFixedV8JitEvidence(diagnostic,'optimized',trace.replace('TRACE:0,1,','TRACE:0,2,')),/Finite domain mismatch/);
 assert.throws(()=>parseFixedV8JitEvidence(diagnostic,'optimized',trace.split('\n').slice(0,100).join('\n')),/Unconfirmed V8 optimizer mode/);
});
