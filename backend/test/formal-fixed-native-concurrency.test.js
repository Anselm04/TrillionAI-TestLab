import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {registerNativeConcurrencyToolchain,observeNativeConcurrency,validateNativeConcurrencyReport} from '../src/fixed-native-concurrency.js';
import {fixedNativeConcurrencyModel,nativeConcurrencyMutations} from '../src/formal-fixed-native-concurrency.js';
import {checkReachability,normalizeFormalModel} from '../src/formal-model.js';
import {checkFormalTransitionWitnesses} from '../src/formal-transition-witnesses.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';
import {TLC_SHA256} from '../src/tlc-formal-verification.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),revision=hash(JSON.stringify(['fixed-native-concurrency.js','formal-fixed-native-concurrency.js'].map(p=>[p,hash(readFileSync(new URL('../src/'+p,import.meta.url)))])));
const env=process.env,enabled=env.TESTLAB_C_BINDINGS_NATIVE||env.TESTLAB_SYSTEMS_COMPILERS;
const empty=()=>({attempted:false,guarded:false,bothCompleted:false,finalTwo:false,lostUpdate:false});
for(const language of ['c','cpp'])test('actual '+language+' completed thread outcomes agree with finite concurrency model and solvers',{skip:!enabled,timeout:180000},async()=>{
 const t=await registerNativeConcurrencyToolchain({language}),report=await observeNativeConcurrency({language,revisionSha256:revision,expectedToolchainSha256:t.toolchainSha256});
 assert.equal(report.status,'FIXED_NATIVE_CONCURRENCY_MATCHED',JSON.stringify(report));assert.equal(validateNativeConcurrencyReport(report,language,revision,t.toolchainSha256),true);
 const rows=new Map(report.records.map(r=>[r.id,r]));
 const state=action=>{const r=rows.get(action.replaceAll('_','-'));assert.ok(r);return {attempted:true,guarded:r.id==='atomic',bothCompleted:r.workersCompleted===2,finalTwo:r.finalValue===2,lostUpdate:r.lostUpdates===1};};
 const projection={id:'actual-native-concurrency-outcomes:'+language,definitionSha256:hash(JSON.stringify([hash(readFileSync(new URL(import.meta.url))),report.scope,report.artifactSha256,report.runtimeComponentsSha256,report.records])),maxTransitions:16,
  async observe({trace,action,revisionSha256}){assert.equal(revisionSha256,revision);let before=empty();for(const step of trace.slice(1)){before=state(step.action);assert.deepEqual(before,step.state);}return {before,enabled:true,state:state(action)};}};
 const checked=await checkFormalTransitionWitnesses(normalizeFormalModel(fixedNativeConcurrencyModel(revision)),projection);
 assert.equal(checked.checked?.status,'FIXED_POINT',JSON.stringify(checked));assert.equal(checked.implementation.transitionsChecked,6);
 for(const mutation of nativeConcurrencyMutations){const bad=normalizeFormalModel(fixedNativeConcurrencyModel(revision,mutation));assert.equal(checkReachability(bad).status,'COUNTEREXAMPLE');assert.equal((await checkFormalTransitionWitnesses(bad,projection)).reason,'IMPLEMENTATION_TRANSITION_MISMATCH');}
 for(const config of [{kind:'z3',library:env.TESTLAB_Z3_LIBRARY,librarySha256:env.TESTLAB_Z3_SHA256,version:env.TESTLAB_Z3_VERSION},{kind:'tlc',library:env.TESTLAB_TLC_LIBRARY,java:env.TESTLAB_TLC_JAVA,librarySha256:TLC_SHA256,version:'1.7.4'}])if(config.library){
  const proof=await createRegisteredFormalVerifier(config,projection).evaluate(fixedNativeConcurrencyModel(revision));assert.equal(proof.status,'PROVEN_WITHIN_STATED_ASSUMPTIONS',JSON.stringify(proof));assert.equal(proof.implementation.transitionsChecked,6);
  for(const mutation of nativeConcurrencyMutations)assert.equal((await createRegisteredFormalVerifier(config).evaluate(fixedNativeConcurrencyModel(revision,mutation))).status,'DISPROVEN_WITH_COUNTEREXAMPLE');
 }
});
