import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {registerFixedGoPythonPrivacyBoundary,observeFixedGoPythonPrivacyBoundary,validateFixedGoPythonPrivacyBoundary} from '../src/fixed-go-python-privacy-boundary.js';
import {fixedGoPythonPrivacyModel,privacyBoundaryCases,privacyBoundaryMutations} from '../src/formal-fixed-go-python-privacy.js';
import {checkReachability,normalizeFormalModel} from '../src/formal-model.js';
import {checkFormalTransitionWitnesses} from '../src/formal-transition-witnesses.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';
import {TLC_SHA256} from '../src/tlc-formal-verification.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),revision=hash(JSON.stringify(['fixed-go-python-privacy-boundary.js','formal-fixed-go-python-privacy.js'].map(p=>[p,hash(readFileSync(new URL('../src/'+p,import.meta.url)))])));
const env=process.env,enabled=(env.TESTLAB_GO_PRIVACY_WORKER||env.TESTLAB_GO_SYNTAX)&&env.TESTLAB_GO_DEPENDENCY_BIN&&env.TESTLAB_PYTHON_SCALAR_BIN;
const empty=()=>({attempted:false,sensitive:false,authorized:false,leak:false,allowed:false,publicValue:false});
test('actual Go and Python privacy transport exhaustively witnesses the finite four-case disclosure policy',{skip:!enabled,timeout:180000},async()=>{
 const t=await registerFixedGoPythonPrivacyBoundary(),report=await observeFixedGoPythonPrivacyBoundary({revisionSha256:revision,expectedToolchainSha256:t.toolchainSha256});
 assert.equal(report.status,'FIXED_GO_PYTHON_PRIVACY_BOUNDARY_MATCHED',JSON.stringify(report));assert.equal(validateFixedGoPythonPrivacyBoundary(report,revision,t.toolchainSha256),true);
 const rows=new Map(report.records.map(r=>[r.id,r]));assert.deepEqual([...rows.keys()],Object.keys(privacyBoundaryCases));
 const state=action=>{const id=action.replaceAll('_','-'),r=rows.get(id);assert.ok(r);
  const s={attempted:true,sensitive:r.sender.origin==='SENSITIVE',authorized:r.receiver.authorization,leak:r.receiver.classification==='LEAK',allowed:r.receiver.classification==='AUTHORIZED',publicValue:r.receiver.classification==='PUBLIC'};
  assert.deepEqual({sensitive:s.sensitive,authorized:s.authorized},privacyBoundaryCases[id]);return s;};
 const projection={id:'actual-go-python-disclosure-policy',definitionSha256:hash(JSON.stringify([hash(readFileSync(new URL(import.meta.url))),report.scope,report.artifactSha256,report.records])),maxTransitions:32,
  async observe({trace,action,revisionSha256}){assert.equal(revisionSha256,revision);let before=empty();for(const step of trace.slice(1)){before=state(step.action);assert.deepEqual(before,step.state);}return {before,enabled:true,state:state(action)};}};
 const model=normalizeFormalModel(fixedGoPythonPrivacyModel(revision)),checked=await checkFormalTransitionWitnesses(model,projection);
 assert.equal(checked.checked?.status,'FIXED_POINT',JSON.stringify(checked));assert.equal(checked.implementation.transitionsChecked,20);
 for(const mutation of privacyBoundaryMutations){const bad=normalizeFormalModel(fixedGoPythonPrivacyModel(revision,mutation));assert.equal(checkReachability(bad).status,'COUNTEREXAMPLE');assert.equal((await checkFormalTransitionWitnesses(bad,projection)).reason,'IMPLEMENTATION_TRANSITION_MISMATCH');}
 for(const config of [{kind:'z3',library:env.TESTLAB_Z3_LIBRARY,librarySha256:env.TESTLAB_Z3_SHA256,version:env.TESTLAB_Z3_VERSION},{kind:'tlc',library:env.TESTLAB_TLC_LIBRARY,java:env.TESTLAB_TLC_JAVA,librarySha256:TLC_SHA256,version:'1.7.4'}])if(config.library){
  const proof=await createRegisteredFormalVerifier(config,projection).evaluate(fixedGoPythonPrivacyModel(revision));
  assert.equal(proof.status,'PROVEN_WITHIN_STATED_ASSUMPTIONS',JSON.stringify(proof));assert.equal(proof.implementation.transitionsChecked,20);
  for(const mutation of privacyBoundaryMutations)assert.equal((await createRegisteredFormalVerifier(config).evaluate(fixedGoPythonPrivacyModel(revision,mutation))).status,'DISPROVEN_WITH_COUNTEREXAMPLE');
 }
});
