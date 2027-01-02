import assert from 'node:assert/strict';
import test from 'node:test';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
import {planLanguageVerificationStrategy,verificationGoals} from '../src/language-verification-strategy.js';
const revisionSha256='a'.repeat(64);
test('automatic strategy selection reconciles every registered language without authorizing execution',()=>{
 const trace=languageRequirementTrace();
 for(const language of trace.languages){
  for(const goal of Object.keys(verificationGoals)){
   const input={languageId:language.id,goal,revisionSha256};
   const plan=planLanguageVerificationStrategy(input);
   assert.equal(plan.languageId,language.id);assert.equal(plan.revisionSha256,revisionSha256);
   assert.deepEqual(plan,planLanguageVerificationStrategy(input));
   assert.equal(plan.executed,false);assert.equal(plan.customerExecutionAuthorized,false);
   assert.equal(plan.cacheReuseAuthorized,false);assert.equal(plan.productionReady,false);
   assert.equal(plan.deploymentAuthorized,false);
   assert.deepEqual(plan.stages.map(s=>s.requirementId),verificationGoals[goal]);
   for(const stage of plan.stages){
    const cell=language.requirements.find(r=>r.id===stage.requirementId);
    assert.equal(stage.requirementStatus,cell.status);
    assert.ok(stage.profiles.every(p=>cell.evidence.some(e=>e.profileId===p.profileId)));
    if(['NOT_IMPLEMENTED','UNASSESSED'].includes(cell.status)){
     assert.equal(stage.disposition,'IMPLEMENT_OR_AUDIT');assert.deepEqual(stage.profiles,[]);
    }
    if(stage.profiles.length)assert.equal(stage.liveToolStatus,'NOT_CHECKED');
   }
  }
  const strategy=language.requirements.find(r=>r.id==='LANG-44');
  assert.equal(strategy.status,'PARTIALLY_IMPLEMENTED');
  assert.equal(strategy.evidence.find(e=>e.profileId==='registered-verification-strategy').qualification,'FIXTURE_QUALIFIED');
 }
});
test('selects concrete C# attribution vs scoped native hardware candidate and separates runtime from proof plans',()=>{
 const c=planLanguageVerificationStrategy({languageId:'csharp',goal:'SEMANTIC',revisionSha256});
 const stage=c.stages.find(s=>s.requirementId==='LANG-06');
 assert.ok(stage.profiles.some(p=>p.profileId==='submitted-csharp-roslyn-closed-semantic'));
 assert.equal(stage.disposition,'REVALIDATE_REGISTERED_PROFILE');
 const hdl=planLanguageVerificationStrategy({languageId:'systemverilog',goal:'SEMANTIC',revisionSha256});
 const hdlStage=hdl.stages.find(s=>s.requirementId==='LANG-05');
 assert.equal(hdlStage.disposition,'QUALIFY_CANDIDATE');
 assert.ok(hdlStage.profiles.some(p=>p.profileId==='submitted-hdl-native-netlist'));
 assert.equal(hdl.customerExecutionAuthorized,false);
 const wasm=planLanguageVerificationStrategy({languageId:'webassembly',goal:'EXECUTION',revisionSha256});
 assert.ok(wasm.stages.find(s=>s.requirementId==='LANG-16').profiles.some(p=>p.profileId==='registered-engine-runtime'));
 assert.equal(wasm.customerExecutionAuthorized,false);
 const proof=planLanguageVerificationStrategy({languageId:'webassembly',goal:'FORMAL',revisionSha256});
 assert.equal(proof.stages.find(s=>s.requirementId==='LANG-17').disposition,'IMPLEMENT_OR_AUDIT');
 assert.notEqual(proof.strategySha256,wasm.strategySha256);
});
test('rejects unknown goals, languages, arbitrary binary or command selection, and bad revision',()=>{
 for(const input of [{languageId:'csharp',goal:'constructor',revisionSha256},{languageId:'unknown',goal:'SEMANTIC',revisionSha256},
 {languageId:'csharp',goal:'SEMANTIC',revisionSha256:'bad'},{languageId:'csharp',goal:'SEMANTIC',revisionSha256,command:'sh'}]){
  assert.throws(()=>planLanguageVerificationStrategy(input));
 }
});

test('every enrolled syntax strategy has explicit identification candidate identity without claiming qualification',async()=>{
 const {languageRequirementTrace}=await import('../src/language-requirement-trace.js');
 for(const language of languageRequirementTrace().languages){
  const plan=planLanguageVerificationStrategy({languageId:language.id,goal:'SYNTAX',revisionSha256:'a'.repeat(64)});
  const identification=plan.stages.find(s=>s.requirementId==='LANG-01').profiles.find(p=>p.implementation==='backend/src/language-intelligence.js');
  assert.equal(identification.profileId,'registered-language-identification');assert.equal(identification.qualification,'PARTIAL');assert.equal(identification.requiresFreshVerification,true);
  assert.equal(plan.executed,false);assert.equal(plan.productionReady,false);
 }
});
