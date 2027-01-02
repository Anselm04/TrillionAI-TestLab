import {test} from 'node:test';
import assert from 'node:assert/strict';
import {evaluateFixedDurableProgress,observeDurableProgressWitnesses,checkFixedDurableProgress} from '../src/formal-durable-progress.js';
import {TLC_SHA256} from '../src/tlc-formal-verification.js';
test('actual durable execution resumes each of two jobs, observes paused and disabled transitions, and preserves terminal state',async()=>{
 const witness=await observeDurableProgressWitnesses();
 assert.equal(witness.status,'MATCHED_FIXED_PROGRESS_TRANSITIONS');assert.equal(witness.transitionsChecked,12);assert.equal(witness.witnesses.length,12);assert.equal(witness.publicExecutionAuthorized,false);
 assert.equal(checkFixedDurableProgress().status,'FINITE_FAIR_PROGRESS_HOLDS');
 for(const mutation of ['omitSecondFairness','disableSecondJob','omitFirstFairness']){
  const r=checkFixedDurableProgress(mutation);assert.equal(r.status,'FAIR_NONTERMINAL_LASSO');assert.notEqual(r.counterexample.state,3);
 }
});
test('pinned TLC independently checks eventual completion under explicit weak fairness and identifies actual liveness counterexamples',{skip:!process.env.TESTLAB_TLC_LIBRARY,timeout:120000},async()=>{
 const config={library:process.env.TESTLAB_TLC_LIBRARY,librarySha256:TLC_SHA256,java:process.env.TESTLAB_TLC_JAVA,version:'1.7.4'};
 const result=await evaluateFixedDurableProgress(config);
 assert.equal(result.status,'MODEL_LIVENESS_PROVEN_WITH_STATED_FAIRNESS',JSON.stringify(result));assert.equal(result.implementation.transitionsChecked,12);assert.equal(result.productionReady,false);
 for(const mutation of ['omitSecondFairness','disableSecondJob','omitFirstFairness']){
  const bad=await evaluateFixedDurableProgress(config,{mutation});assert.equal(bad.status,'MODEL_LIVENESS_DISPROVEN_WITH_COUNTEREXAMPLE',JSON.stringify(bad));assert.notEqual(bad.counterexample.state,3);
 }
 assert.equal((await evaluateFixedDurableProgress({...config,librarySha256:'a'.repeat(64)})).status,'INCONCLUSIVE');
});
