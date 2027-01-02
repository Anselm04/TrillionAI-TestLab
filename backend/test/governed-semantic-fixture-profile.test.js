import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {spawn} from 'node:child_process';
import {mkdir,mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {DurableExecution} from '../src/durable-execution.js';
import {fixedSemanticFixtureIds,fixedSemanticFixture,fixedNegativeSemanticFixtureIds,fixedNegativeSemanticFixture} from '../src/fixed-semantic-fixtures.js';
import {adapterGovernancePayload,openLanguageAdapterGovernance} from '../src/language-adapter-governance.js';
import {prepareGovernedSemanticFixture,createGovernedSemanticFixtureProfile} from '../src/governed-semantic-fixture-profile.js';
import {languageReferenceCorpusSha256,retrieveReviewedLanguageReference} from '../src/language-reference-corpus.js';
import {calibrateStaticSemanticCorpus} from '../src/static-semantic-calibration.js';
import {independentStaticCorpusIds} from '../src/independent-static-corpus.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const operator=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),revisionSha256='a'.repeat(64);
const scope={tenantId:'qualification',projectId:'fixed-semantic-fixtures'};
const worker=fileURLToPath(new URL('../tools/review-fixed-semantic-fixture.mjs',import.meta.url));
const env=process.env;
const enabled={scala:env.TESTLAB_SCALA_JAVA&&env.TESTLAB_SCALA_DISTRIBUTION,c:env.TESTLAB_SYSTEMS_COMPILERS==='1'||env.TESTLAB_C_BINDINGS_NATIVE==='1',cpp:env.TESTLAB_SYSTEMS_COMPILERS==='1'||env.TESTLAB_C_BINDINGS_NATIVE==='1',go:env.TESTLAB_GO_SYNTAX,python:env.TESTLAB_PYTHON_SCALAR_BIN,solidity:env.TESTLAB_SOLC_BIN,vyper:env.TESTLAB_EVM_PYTHON,javascript:true,typescript:true,sql:true,graphql:true,yaml:true,protobuf:true,
 shell:env.TESTLAB_SHELLCHECK_BIN,dockerfile:true,
 php:env.TESTLAB_PHP_STATIC_BIN||env.TESTLAB_SCRIPT_INTERPRETERS==='1',
 ruby:env.TESTLAB_RUBY_STATIC_BIN||env.TESTLAB_SCRIPT_INTERPRETERS==='1',
 lua:env.TESTLAB_LUAC_STATIC_BIN||env.TESTLAB_SCRIPT_INTERPRETERS==='1',
 matlab:env.TESTLAB_OCTAVE_STATIC_BIN||env.TESTLAB_SPECIALIZED_LANGUAGES?.split(',').includes('matlab'),
 ada:env.TESTLAB_ADA_FRONTEND||env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('ada'),
 fortran:env.TESTLAB_FORTRAN_BIN||env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('fortran'),
 cobol:env.TESTLAB_COBOL_BIN||env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('cobol'),
 vhdl:env.TESTLAB_GHDL_BIN||env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('vhdl'),
 verilog:env.TESTLAB_IVERILOG_BIN||env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('verilog'),
 systemverilog:env.TESTLAB_IVERILOG_BIN||env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('systemverilog'),
 terraform:env.TESTLAB_TERRAFORM_BIN&&env.TESTLAB_TERRAFORM_BINARY_SHA256,
 zig:env.TESTLAB_ZIG_BIN,
 rust:env.TESTLAB_RUSTC||env.TESTLAB_SYSTEMS_COMPILERS==='1',
 csharp:env.TESTLAB_DOTNET_BIN, dart:env.TESTLAB_DART_BIN, java:env.TESTLAB_JAVA_BIN,
 kotlin:env.TESTLAB_KOTLIN_BIN&&env.TESTLAB_KOTLIN_JAVA, fsharp:env.TESTLAB_DOTNET_BIN,
 assembly:env.TESTLAB_SYSTEMS_COMPILERS==='1'||env.TESTLAB_ASSEMBLY_NATIVE==='1',
 clojure:env.TESTLAB_CLOJURE_ANALYZER_JARS||env.TESTLAB_MANAGED_NATIVE_LANGUAGES?.split(',').includes('clojure'),
 elixir:env.TESTLAB_ELIXIR_BIN||env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('elixir'),
 erlang:env.TESTLAB_ERLANG_ERLEXEC||env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('erlang'),
 haskell:env.TESTLAB_GHC_BIN||env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('haskell'),
 julia:env.TESTLAB_JULIA_BIN||env.TESTLAB_SPECIALIZED_LANGUAGES?.split(',').includes('julia'),
 'objective-c':env.TESTLAB_OBJC_CLANG_BIN||env.TESTLAB_SPECIALIZED_LANGUAGES?.split(',').includes('objective-c'),
 ocaml:env.TESTLAB_OCAML_BIN||env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('ocaml'),
 powershell:env.TESTLAB_PWSH_BIN||env.TESTLAB_MANAGED_NATIVE_LANGUAGES?.split(',').includes('powershell'),
 r:env.TESTLAB_R_BIN||env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('r'),
 swift:env.TESTLAB_SWIFT_BIN||env.TESTLAB_SPECIALIZED_LANGUAGES?.split(',').includes('swift'),
 html:true,css:true,webassembly:true,
};
const signed=body=>({body,operatorSignature:sign(null,adapterGovernancePayload(body),operator.privateKey).toString('base64'),reviewerSignature:sign(null,adapterGovernancePayload(body),reviewer.privateKey).toString('base64')});
const launch=(config,request,signal)=>new Promise((resolve,reject)=>{
 const child=spawn(process.execPath,[worker,config],{stdio:['pipe','pipe','pipe'],signal,timeout:180000});
 let data='',error='';child.stdout.on('data',x=>{data+=x;if(data.length>32768)child.kill();});child.stderr.on('data',x=>{error+=x;if(error.length>8192)child.kill();});
 child.on('error',reject);child.stdin.on('error',reject);child.on('close',code=>{if(code!==0)return reject(Error(error||'Reviewer refused'));try{resolve(JSON.parse(data));}catch(e){reject(e);}});
 child.stdin.end(JSON.stringify(request));
});
async function setup(t,languageId,suiteId){
 const root=await mkdtemp(join(tmpdir(),'testlab-governed-fixture-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const workspaceRoot=join(root,'sources');await mkdir(workspaceRoot,{mode:0o700});
 const options={path:join(root,'governance.sqlite'),workspaceRoot,operatorPublicKey:operator.publicKey,reviewerPublicKey:reviewer.publicKey};
 const governance=await openLanguageAdapterGovernance(options);
 const enrollment=await prepareGovernedSemanticFixture({languageId,revisionSha256,generation:1,scope,reviewerPublicKey:reviewer.publicKey,...(suiteId?{suiteId}:{})});
 const config=join(root,'reviewer.json');
 await writeFile(config,JSON.stringify({enrollment,privateKeyPem:reviewer.privateKey.export({type:'pkcs8',format:'pem'})}),{mode:0o600});
 const review=({context,manifestSha256},signal)=>launch(config,{context,manifestSha256},signal);
 const profile=overrides=>createGovernedSemanticFixtureProfile({enrollment,governance,reviewerPublicKey:reviewer.publicKey,review,...overrides});
 return {governance,enrollment,profile,review,config,journalPath:join(root,'runs.sqlite'),options};
}
test('fixed registry covers the exact traced native profiles and cannot accept arbitrary source',()=>{
 assert.equal(fixedSemanticFixtureIds.length,47);
 for(const languageId of fixedSemanticFixtureIds){
  const f=fixedSemanticFixture(languageId);
  assert.ok(languageRequirementTrace({languageId}).languages[0].requirements.some(row=>row.evidence.some(e=>e.profileId===f.adapterId)));
  f.fixture.source='modified';
  assert.notEqual(fixedSemanticFixture(languageId).fixture.source,'modified');
 }
 assert.throws(()=>fixedSemanticFixture('../server'));
});
for(const languageId of fixedSemanticFixtureIds)test('governed native fixed '+languageId+' fixture independently reviewed in a separate process and persisted',{skip:!enabled[languageId]},async t=>{
 const {governance,enrollment,profile,journalPath}=await setup(t,languageId);
 const p=profile(),options={profiles:[p],scope};let journal=new DurableExecution(journalPath,options);
 try{
  governance.apply(signed(enrollment.manifest));
  const run=journal.submit({profileId:p.id,revisionSha256});
  const result=await journal.runNext({checkCapacity:()=>true,expectedRunId:run.runId});
  assert.equal(result.state,'VERIFIED',JSON.stringify(result));
  const o=result.result.observation;assert.equal(o.status,'PASSED');assert.equal(o.executedCustomerSource,false);
  assert.equal(o.receipt.body.nativeStatus,fixedSemanticFixture(languageId).expectedStatus);
  if(['r','elixir','erlang'].includes(languageId)){const kinds=new Set(o.report.observation.literalTypes.map(x=>x.nativeType));for(const k of languageId==='r'?['integer','double','logical','character']:['integer','float','boolean'])assert.ok(kinds.has(k),k);}
  journal.close();journal=new DurableExecution(journalPath,options);
  assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);
  const changed=structuredClone(o);changed.receipt.signature='A'.repeat(86)+'==';
  assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:changed}),false);
  {
   const measured=await calibrateStaticSemanticCorpus({scope,revisionSha256,entries:[{languageId,runId:run.runId}]},{journal});
   assert.equal(measured.status,'SCOPED_BENCHMARK_MATCHED',JSON.stringify(measured));assert.equal(measured.observedLanguageCount,1);assert.equal(measured.registeredLanguageCount,47);assert.equal(measured.detailedControlLanguageCount,13);assert.equal(measured.positiveOnlyLanguageCount,0);assert.equal(measured.standaloneNegativeLanguageCount,31);assert.equal(measured.standaloneUnresolvedLanguageCount,3);assert.equal(measured.expected,measured.matched);assert.ok(measured.expected>=(independentStaticCorpusIds.includes(languageId)?2:1));assert.equal(measured.fullyQualified,false);
   if(!independentStaticCorpusIds.includes(languageId)){assert.equal(measured.rows[0].controlScope,'REGISTERED_POSITIVE_FIXTURE_ONLY');assert.deepEqual(measured.rows[0].missingControlKinds,['NEGATIVE','UNRESOLVED']);assert.equal(measured.counters.negative.expected,0);}
  }
 }finally{journal.close();governance.close();}
});
test('unsigned, stale, wrong-revision, tampered or revoked native collection cannot become verified',async t=>{
 const {governance,enrollment,profile,review,journalPath}=await setup(t,'webassembly');
 let called=0;
 const p=profile({review:async(req,signal)=>{called++;return review(req,signal);}});
 let journal=new DurableExecution(journalPath,{profiles:[p],scope});
 const run=async(revision=revisionSha256)=>{const j=journal.submit({profileId:p.id,revisionSha256:revision});return journal.runNext({checkCapacity:()=>true,expectedRunId:j.runId});};
 try{
  assert.equal((await run()).state,'BLOCKED');assert.equal(called,0);
  governance.apply(signed(enrollment.manifest));
  assert.equal((await run('b'.repeat(64))).state,'BLOCKED');assert.equal(called,0);
  const good=await run();assert.equal(good.state,'VERIFIED');assert.equal(called,1);
  journal.close();
  const tampered=profile({review:async(req,signal)=>{const r=await review(req,signal);r.body.reportSha256='0'.repeat(64);return r;}});
  journal=new DurableExecution(journalPath,{profiles:[tampered],scope});
  assert.equal((await run()).state,'BLOCKED');
  journal.close();
  const revoked=profile({review:async(req,signal)=>{const r=await review(req,signal);governance.apply(signed({...enrollment.manifest,generation:2,state:'REVOKED'}));return r;}});
  journal=new DurableExecution(journalPath,{profiles:[revoked],scope});
  assert.equal((await run()).state,'BLOCKED');
  assert.equal(await journal.verifyStoredObservation({runId:good.runId,observation:good.result.observation}),false);
  assert.equal((await run()).state,'BLOCKED');
 }finally{journal.close();governance.close();}
});
test('reviewer refuses supplied source and rejects unregistered reviewer identity or changed fixture binding',async t=>{
 const {governance,enrollment,profile,config}=await setup(t,'html');
 try{
  const foreign=generateKeyPairSync('ed25519');
  assert.throws(()=>profile({reviewerPublicKey:foreign.publicKey}),/identity/);
  await assert.rejects(prepareGovernedSemanticFixture({languageId:'html',revisionSha256,generation:1,scope,reviewerPublicKey:reviewer.publicKey,source:'bad'}),/fields/);
  await assert.rejects(launch(config,{context:{},manifestSha256:'b'.repeat(64),source:'not allowed'}),/refused/i);
  const changed=structuredClone(enrollment);changed.fixtureSha256='b'.repeat(64);
  const p=profile({enrollment:changed});const context={runId:'aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa',profileId:p.id,definitionSha256:p.definitionSha256,revisionSha256};
  await assert.rejects(p.execute(context),/changed/);
 }finally{governance.close();}
});

test('calibration aggregates current independent SQL and YAML controls and withholds a concurrently revoked result',async t=>{
 const a=await setup(t,'sql'),b=await setup(t,'yaml'),profiles=[a.profile(),b.profile()];
 const journal=new DurableExecution(a.journalPath,{profiles,scope});
 try{
  a.governance.apply(signed(a.enrollment.manifest));b.governance.apply(signed(b.enrollment.manifest));
  const entries=[];for(const [i,languageId] of ['sql','yaml'].entries()){
   const run=journal.submit({profileId:profiles[i].id,revisionSha256});assert.equal((await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true})).state,'VERIFIED');entries.push({languageId,runId:run.runId});
  }
  const input={scope,revisionSha256,entries},result=await calibrateStaticSemanticCorpus(input,{journal});
  assert.equal(result.status,'SCOPED_BENCHMARK_MATCHED');assert.equal(result.observedLanguageCount,2);assert.equal(result.missingLanguages.length,45);
  assert.deepEqual(result.counters,{positive:{expected:2,matched:2},negative:{expected:3,matched:3},unresolved:{expected:0,matched:0}});assert.equal(result.fullyQualified,false);
  const referenceInput={languageId:'sql',edition:'sqlite-c-api-reference-2027-01-02',expectedCorpusSha256:languageReferenceCorpusSha256,scope,revisionSha256,runId:entries[0].runId};
  const linked=await retrieveReviewedLanguageReference(referenceInput,{journal});assert.equal(linked.status,'REFERENCE_WITH_SCOPED_NATIVE_REVIEW');assert.equal(linked.benchmark.scope,'LANGUAGE_FIXTURE_ONLY_NOT_RULE_PROOF');assert.equal(linked.sourceProved,false);assert.equal(linked.referenceOnly,true);
  assert.equal((await retrieveReviewedLanguageReference({...referenceInput,runId:entries[1].runId},{journal})).reason,'CURRENT_REFERENCE_FIXTURE_REVIEW_REQUIRED');
  assert.equal((await calibrateStaticSemanticCorpus({...input,scope:{...scope,projectId:'foreign'}},{journal})).reason,'CALIBRATION_SCOPE_MISMATCH');
  assert.equal((await calibrateStaticSemanticCorpus({...input,entries:[entries[0],entries[0]]},{journal})).reason,'INVALID_OR_DUPLICATE_CONTROL_RUN');
  assert.equal((await calibrateStaticSemanticCorpus({...input,revisionSha256:'b'.repeat(64)},{journal})).reason,'CURRENT_SIGNED_CONTROL_EVIDENCE_REQUIRED');
  let revoked=false;const wrapped={scope:()=>journal.scope(),get:id=>journal.get(id),async verifyStoredObservation(args){const ok=await journal.verifyStoredObservation(args);if(!revoked&&args.runId===entries[1].runId){revoked=true;a.governance.apply(signed({...a.enrollment.manifest,generation:2,state:'REVOKED'}));}return ok;}};
  assert.equal((await calibrateStaticSemanticCorpus(input,{journal:wrapped})).reason,'CALIBRATION_EVIDENCE_RETIRED');
  assert.equal((await calibrateStaticSemanticCorpus(input,{journal})).reason,'CURRENT_SIGNED_CONTROL_EVIDENCE_REQUIRED');
  assert.equal((await retrieveReviewedLanguageReference(referenceInput,{journal})).reason,'CURRENT_REFERENCE_FIXTURE_REVIEW_REQUIRED');
 }finally{journal.close();a.governance.close();b.governance.close();}
});

for(const languageId of fixedNegativeSemanticFixtureIds)test('governed native negative '+languageId+' fixture verifies actual rejection independently without executing',{skip:!enabled[languageId],timeout:240000},async t=>{
 const f=await setup(t,languageId,'negative'),p=f.profile(),fixture=fixedNegativeSemanticFixture(languageId),journal=new DurableExecution(f.journalPath,{profiles:[p],scope});
 try{
  f.governance.apply(signed(f.enrollment.manifest));
  const run=journal.submit({profileId:p.id,revisionSha256});const result=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});
  assert.equal(result.state,'VERIFIED',JSON.stringify(result));const o=result.result.observation;
  assert.equal(o.status,'PASSED');assert.equal(o.report.status,fixture.expectedStatus);assert.equal(o.runId,run.runId);assert.equal(o.executedCustomerSource,false);
  assert.ok((o.report.diagnostics??o.report.observation?.diagnostics).length);
  assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();f.governance.close();}
});
test('negative controls have independent enrollment identities and cannot replace positive fixture definitions',()=>{
 for(const l of languageRequirementTrace().languages){const fixture=fixedSemanticFixture(l.id),negative=fixedNegativeSemanticFixtureIds.includes(l.id);
  const row=l.requirements.find(r=>r.id==='LANG-42');assert.equal(row.evidence.some(e=>e.profileId==='registered-native-negative-control'),negative);
  if(negative){const f=fixedNegativeSemanticFixture(l.id);assert.notEqual(f.adapterId,fixture.adapterId);assert.notDeepEqual(f.fixture,fixture.fixture);}
 }
});

test('separate positive and native negative receipts calibrate together and either revocation invalidates the benchmark',{skip:!enabled.java,timeout:240000},async t=>{
 const positive=await setup(t,'java'),negative=await setup(t,'java','negative');
 // Both authorities are the same enrolled keys; distinct manifest profile
 // IDs must coexist in one protected governance ledger.
 const a=positive.profile(),b=negative.profile({governance:positive.governance}),journal=new DurableExecution(positive.journalPath,{profiles:[a,b],scope});
 try{
  positive.governance.apply(signed(positive.enrollment.manifest));positive.governance.apply(signed(negative.enrollment.manifest));
  const p=journal.submit({profileId:a.id,revisionSha256}),n=journal.submit({profileId:b.id,revisionSha256});
  for(const runId of [p.runId,n.runId])assert.equal((await journal.runNext({expectedRunId:runId,checkCapacity:()=>true})).state,'VERIFIED');
  const input={scope,revisionSha256,entries:[{languageId:'java',runId:p.runId,negativeRunId:n.runId}]};
  const result=await calibrateStaticSemanticCorpus(input,{journal});assert.equal(result.status,'SCOPED_BENCHMARK_MATCHED',JSON.stringify(result));assert.equal(result.expected,2);
  assert.deepEqual(result.counters,{positive:{expected:1,matched:1},negative:{expected:1,matched:1},unresolved:{expected:0,matched:0}});
  assert.equal(result.rows[0].controlScope,'SEPARATE_SIGNED_POSITIVE_AND_NEGATIVE');assert.deepEqual(result.rows[0].missingControlKinds,['UNRESOLVED']);
  assert.equal((await calibrateStaticSemanticCorpus({...input,entries:[{...input.entries[0],negativeRunId:p.runId}]},{journal})).reason,'INVALID_OR_DUPLICATE_CONTROL_RUN');
  positive.governance.apply(signed({...negative.enrollment.manifest,generation:2,state:'REVOKED'}));
  assert.equal((await calibrateStaticSemanticCorpus(input,{journal})).reason,'CURRENT_SIGNED_NEGATIVE_CONTROL_REQUIRED');
  assert.equal((await calibrateStaticSemanticCorpus({...input,entries:[{languageId:'java',runId:p.runId}]},{journal})).status,'SCOPED_BENCHMARK_MATCHED');
 }finally{journal.close();positive.governance.close();negative.governance.close();}
});

test('actual R unresolved lexical control remains a separate unresolved class, never a false negative pass',{skip:!enabled.r,timeout:180000},async t=>{
 const positive=await setup(t,'r'),unknown=await setup(t,'r','negative'),a=positive.profile(),b=unknown.profile({governance:positive.governance}),journal=new DurableExecution(positive.journalPath,{profiles:[a,b],scope});
 try{
  positive.governance.apply(signed(positive.enrollment.manifest));positive.governance.apply(signed(unknown.enrollment.manifest));
  const p=journal.submit({profileId:a.id,revisionSha256}),n=journal.submit({profileId:b.id,revisionSha256});
  for(const runId of [p.runId,n.runId])assert.equal((await journal.runNext({expectedRunId:runId,checkCapacity:()=>true})).state,'VERIFIED');
  const result=await calibrateStaticSemanticCorpus({scope,revisionSha256,entries:[{languageId:'r',runId:p.runId,negativeRunId:n.runId}]},{journal});
  assert.equal(result.status,'SCOPED_BENCHMARK_MATCHED',JSON.stringify(result));assert.deepEqual(result.counters,{positive:{expected:1,matched:1},negative:{expected:0,matched:0},unresolved:{expected:1,matched:1}});
  assert.equal(result.rows[0].controlScope,'SEPARATE_SIGNED_POSITIVE_AND_UNRESOLVED');assert.deepEqual(result.rows[0].missingControlKinds,['NEGATIVE']);assert.equal(result.fullyQualified,false);
 }finally{journal.close();positive.governance.close();unknown.governance.close();}
});

for(const languageId of ['c','cpp'])test('governed native cross-platform '+languageId+' object fixtures independently reproduce exact four target artifact bytes',{skip:!enabled['objective-c'],timeout:180000},async t=>{
 const f=await setup(t,languageId,'cross-platform-object'),p=f.profile(),journal=new DurableExecution(f.journalPath,{profiles:[p],scope});
 try{
  f.governance.apply(signed(f.enrollment.manifest));const run=journal.submit({profileId:p.id,revisionSha256});const r=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});
  assert.equal(r.state,'VERIFIED',JSON.stringify(r));const o=r.result.observation;assert.equal(o.status,'PASSED');assert.equal(o.executedCustomerSource,false);assert.equal(o.report.executed,false);
  assert.equal(o.report.targets.length,4);assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();f.governance.close();}
});

test('governed native Go cross-platform image fixtures independently reproduce exact four target executable bytes',{skip:!env.TESTLAB_GO_DEPENDENCY_BIN,timeout:300000},async t=>{
 const f=await setup(t,'go','cross-platform-image'),p=f.profile(),journal=new DurableExecution(f.journalPath,{profiles:[p],scope});
 try{
  f.governance.apply(signed(f.enrollment.manifest));const run=journal.submit({profileId:p.id,revisionSha256});const r=await journal.runNext({expectedRunId:run.runId,checkCapacity:()=>true});
  assert.equal(r.state,'VERIFIED',JSON.stringify(r));const o=r.result.observation;assert.equal(o.status,'PASSED');assert.equal(o.executedCustomerSource,false);assert.equal(o.report.executed,false);
  assert.equal(o.report.images.length,4);assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),true);
  f.governance.apply(signed({...f.enrollment.manifest,generation:2,state:'REVOKED'}));assert.equal(await journal.verifyStoredObservation({runId:run.runId,observation:o}),false);
 }finally{journal.close();f.governance.close();}
});
