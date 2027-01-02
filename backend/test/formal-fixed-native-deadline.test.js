import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {nativeDeadlineLanguages,registerNativeDeadlineToolchain,observeNativeDeadline,validateNativeDeadlineReport} from '../src/fixed-native-deadline.js';
import {fixedNativeDeadlineModel,nativeDeadlineMutations} from '../src/formal-fixed-native-deadline.js';
import {checkReachability,normalizeFormalModel} from '../src/formal-model.js';
import {checkFormalTransitionWitnesses} from '../src/formal-transition-witnesses.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';
import {TLC_SHA256} from '../src/tlc-formal-verification.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),revision=hash(JSON.stringify(['fixed-native-deadline.js','formal-fixed-native-deadline.js'].map(p=>[p,hash(readFileSync(new URL('../src/'+p,import.meta.url)))])));
const env=process.env,empty=()=>({attempted:false,withinDeadline:false,allCompleted:false,missed:false});
for(const language of nativeDeadlineLanguages)test('actual '+language+' virtual native deadline outcomes agree with finite solver witnesses',{skip:!(['javascript','typescript'].includes(language)?true:language==='dart'?env.TESTLAB_DART_BIN:language==='csharp'?env.TESTLAB_DOTNET_BIN:language==='python'?env.TESTLAB_PYTHON_SCALAR_BIN:language==='go'?env.TESTLAB_GO_DEPENDENCY_BIN:language==='java'?env.TESTLAB_JAVA_BIN:env.TESTLAB_OBJC_CLANG_BIN),timeout:180000},async()=>{
 const t=await registerNativeDeadlineToolchain({language}),report=await observeNativeDeadline({language,revisionSha256:revision,expectedToolchainSha256:t.toolchainSha256});
 assert.equal(report.status,'FIXED_NATIVE_DEADLINE_MATCHED',JSON.stringify(report));assert.equal(validateNativeDeadlineReport(report,language,revision,t.toolchainSha256),true);
 const rows=new Map(report.records.map(r=>[r.id,r])),state=action=>{const r=rows.get(action);assert.ok(r);return {attempted:true,withinDeadline:r.latencies.every(x=>x<=2),allCompleted:r.latencies.length===2,missed:r.missedDeadlines>0};};
 const projection={id:'native-virtual-deadline:'+language,definitionSha256:hash(JSON.stringify([hash(readFileSync(new URL(import.meta.url))),report.scope,report.records])),maxTransitions:16,
  async observe({trace,action,revisionSha256}){assert.equal(revisionSha256,revision);let before=empty();for(const step of trace.slice(1)){before=state(step.action);assert.deepEqual(before,step.state);}return {before,enabled:true,state:state(action)};}};
 const checked=await checkFormalTransitionWitnesses(normalizeFormalModel(fixedNativeDeadlineModel(revision)),projection);
 assert.equal(checked.checked?.status,'FIXED_POINT',JSON.stringify(checked));assert.equal(checked.implementation.transitionsChecked,6);
 for(const mutation of nativeDeadlineMutations){const bad=normalizeFormalModel(fixedNativeDeadlineModel(revision,mutation));assert.equal(checkReachability(bad).status,'COUNTEREXAMPLE');assert.equal((await checkFormalTransitionWitnesses(bad,projection)).reason,'IMPLEMENTATION_TRANSITION_MISMATCH');}
 for(const config of [{kind:'z3',library:env.TESTLAB_Z3_LIBRARY,librarySha256:env.TESTLAB_Z3_SHA256,version:env.TESTLAB_Z3_VERSION},{kind:'tlc',library:env.TESTLAB_TLC_LIBRARY,java:env.TESTLAB_TLC_JAVA,librarySha256:TLC_SHA256,version:'1.7.4'}])if(config.library){
  const proof=await createRegisteredFormalVerifier(config,projection).evaluate(fixedNativeDeadlineModel(revision));assert.equal(proof.status,'PROVEN_WITHIN_STATED_ASSUMPTIONS',JSON.stringify(proof));assert.equal(proof.implementation.transitionsChecked,6);
  for(const mutation of nativeDeadlineMutations)assert.equal((await createRegisteredFormalVerifier(config).evaluate(fixedNativeDeadlineModel(revision,mutation))).status,'DISPROVEN_WITH_COUNTEREXAMPLE');
 }
});
