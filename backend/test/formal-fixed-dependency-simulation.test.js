import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runFixedDependencySimulation,validateFixedDependencySimulationReport} from '../src/fixed-dependency-simulation.js';
import {fixedDependencySimulationModel,fixedDependencyCases,fixedDependencyMutations} from '../src/formal-fixed-dependency-simulation.js';
import {checkReachability,normalizeFormalModel} from '../src/formal-model.js';
import {checkFormalTransitionWitnesses} from '../src/formal-transition-witnesses.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';
import {TLC_SHA256} from '../src/tlc-formal-verification.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),revision=hash(JSON.stringify(['fixed-dependency-simulation.js','formal-fixed-dependency-simulation.js'].map(p=>[p,hash(readFileSync(new URL('../src/'+p,import.meta.url)))])));
const enabled={javascript:true,typescript:true,python:true,java:process.env.TESTLAB_JAVA_BIN,go:process.env.TESTLAB_GO_DEPENDENCY_BIN,csharp:process.env.TESTLAB_DOTNET_BIN,php:process.env.TESTLAB_PHP_STATIC_BIN,c:process.env.TESTLAB_C_BINDINGS_NATIVE||process.env.TESTLAB_SYSTEMS_COMPILERS,cpp:process.env.TESTLAB_C_BINDINGS_NATIVE||process.env.TESTLAB_SYSTEMS_COMPILERS};
const empty=()=>({attempted:false,accepted:false,valid:false,current:false,bounded:false,oneRequest:false,followedRedirect:false});
for(const language of Object.keys(enabled))test('actual '+language+' local dependency response policy matches finite implementation and solver witnesses',{skip:!enabled[language],timeout:180000},async()=>{
 const result=await runFixedDependencySimulation({language,revisionSha256:revision});assert.equal(result.status,'FIXED_DEPENDENCY_SIMULATION_MATCHED',JSON.stringify(result));
 assert.equal(validateFixedDependencySimulationReport(result,language,revision,result.toolchainSha256),true);
 if(language==='typescript'){const artifact=structuredClone(result);artifact.artifactSha256='b'.repeat(64);assert.equal(validateFixedDependencySimulationReport(artifact,language,revision,result.toolchainSha256),false);}
 const changed=structuredClone(result);changed.reports[0].matched=false;assert.equal(validateFixedDependencySimulationReport(changed,language,revision,result.toolchainSha256),false);
 const rows=new Map(result.reports.map(r=>[r.fixtureId,r]));
 const state=action=>{if(action===null)return empty();const r=rows.get(action),expected=fixedDependencyCases[action];
  assert.ok(r&&expected);return {attempted:true,accepted:r.status==='ACCEPTED',...expected,oneRequest:r.requests===1,followedRedirect:action==='redirect'&&r.unexpected>0};};
 const projection={id:'fixed-local-dependency:'+language,definitionSha256:hash(JSON.stringify([hash(readFileSync(new URL(import.meta.url))),result.toolchainSha256,result.fixtureSha256])),maxTransitions:64,
  async observe({trace,action,revisionSha256}){assert.equal(revisionSha256,revision);let prior=empty();for(const step of trace.slice(1)){prior=state(step.action);assert.deepEqual(prior,step.state);}return {before:prior,enabled:true,state:state(action)};}};
 const model=normalizeFormalModel(fixedDependencySimulationModel(revision)),checked=await checkFormalTransitionWitnesses(model,projection);
 assert.equal(checked.checked?.status,'FIXED_POINT',JSON.stringify(checked));assert.equal(checked.implementation.transitionsChecked,40);
 for(const mutation of fixedDependencyMutations){const bad=normalizeFormalModel(fixedDependencySimulationModel(revision,mutation));assert.equal(checkReachability(bad).status,'COUNTEREXAMPLE');assert.equal((await checkFormalTransitionWitnesses(bad,projection)).reason,'IMPLEMENTATION_TRANSITION_MISMATCH');}
 for(const config of [
  {kind:'z3',library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION},
  {kind:'tlc',library:process.env.TESTLAB_TLC_LIBRARY,java:process.env.TESTLAB_TLC_JAVA,librarySha256:TLC_SHA256,version:'1.7.4'}
 ])if(config.library){
  const proof=await createRegisteredFormalVerifier(config,projection).evaluate(fixedDependencySimulationModel(revision));assert.equal(proof.status,'PROVEN_WITHIN_STATED_ASSUMPTIONS',JSON.stringify(proof));assert.equal(proof.implementation.transitionsChecked,40);
  for(const mutation of fixedDependencyMutations)assert.equal((await createRegisteredFormalVerifier(config).evaluate(fixedDependencySimulationModel(revision,mutation))).status,'DISPROVEN_WITH_COUNTEREXAMPLE');
 }
});
