import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerJavaJitTranslationToolchain,observeJavaJitTranslation,validateJavaJitTranslationReport} from '../src/fixed-java-jit-translation.js';
import {evaluateFixedNativeTranslationModel} from '../src/formal-fixed-native-translation.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const enabled=process.env.TESTLAB_JAVA_BIN,revisionSha256='a'.repeat(64);
test('actual pinned JDK21 interpreter and level-4 compiler agree on finite Java domain and deliberate drift',{skip:!enabled,timeout:120000},async()=>{
 const t=await registerJavaJitTranslationToolchain(),req={revisionSha256,expectedToolchainSha256:t.toolchainSha256},r=await observeJavaJitTranslation(req);
 assert.equal(r.status,'FIXED_JAVA_JIT_MATCHED',JSON.stringify(r));assert.equal(r.inputCount,256);assert.deepEqual(r.variants.map(v=>[v.id,v.jitLevel4Confirmed,v.mismatchCount]),[['interpreter',false,0],['jit',true,0],['mutant',true,1]]);
 assert.equal(r.variants[0].artifactSha256,r.variants[1].artifactSha256);assert.notEqual(r.variants[1].artifactSha256,r.variants[2].artifactSha256);
 assert.equal(validateJavaJitTranslationReport(r,revisionSha256,t.toolchainSha256),true);assert.equal(validateJavaJitTranslationReport({...r,productionReady:true},revisionSha256,t.toolchainSha256),false);
 const altered=structuredClone(r);altered.variants[1].jitLevel4Confirmed=false;assert.equal(validateJavaJitTranslationReport(altered,revisionSha256,t.toolchainSha256),false);
 assert.deepEqual(await observeJavaJitTranslation(req),r);
});
test('actual JVM JIT finite-domain artifacts agree with pinned Z3 recurrence and counterexample',{skip:!enabled||!process.env.TESTLAB_Z3_LIBRARY,timeout:120000},async()=>{
 const t=await registerJavaJitTranslationToolchain(),report=await observeJavaJitTranslation({revisionSha256,expectedToolchainSha256:t.toolchainSha256}),config={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
 const r=await evaluateFixedNativeTranslationModel({report,language:'java',revisionSha256,toolchainSha256:t.toolchainSha256,config});
 assert.equal(r.status,'PROVEN_WITHIN_STATED_ASSUMPTIONS',JSON.stringify(r));assert.deepEqual(r.solver.results,['unsat','sat']);assert.equal(r.domainCount,256);assert.equal(r.counterexample.x,7);assert.equal(r.counterexample.y,11);
});
test('Java JIT evidence remains scoped to actual Java criteria',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(x=>x.profileId==='registered-fixed-java-jit-translation');assert.equal(Boolean(e),l.id==='java'&&['LANG-16','LANG-24','LANG-45'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
