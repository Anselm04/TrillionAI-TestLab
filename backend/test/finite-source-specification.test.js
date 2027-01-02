import {registerRubyIntervalToolchain} from '../src/ruby-interval-analysis.js';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {verifyBoundFiniteSourceSpecification,signBoundSourceSpecificationRole,finiteSourceSolverIdentitySha256} from '../src/finite-source-specification.js';
import {signFiniteSpecificationRole} from '../src/finite-specification-coverage.js';
import {registeredScriptIntervalToolchainSha256} from '../src/integer-interval-sample-adapter.js';
import {registerPythonIntervalToolchain} from '../src/python-interval-analysis.js';
import {registerGoIntervalToolchain} from '../src/go-interval-analysis.js';
import {registerNativeCIntervalToolchain} from '../src/native-c-interval-analysis.js';
import {registerJavaIntervalToolchain} from '../src/java-interval-analysis.js';
import {registerCSharpIntervalToolchain} from '../src/csharp-interval-analysis.js';
import {registerDartIntervalToolchain} from '../src/dart-interval-analysis.js';
import {registerRustIntervalToolchain} from '../src/rust-interval-analysis.js';
import {registerPhpIntervalToolchain} from '../src/php-interval-analysis.js';
import {registerLuaIntervalToolchain} from '../src/lua-interval-analysis.js';
import {registerNativeSingleIntegerToolchain} from '../src/native-single-integer-interval.js';
import {registerScalaIntervalToolchain} from '../src/scala-interval-analysis.js';
import {registerKotlinIntervalToolchain} from '../src/kotlin-interval-analysis.js';
import {registerSwiftIntervalToolchain} from '../src/swift-interval-analysis.js';
const env=process.env,solver={library:env.TESTLAB_Z3_LIBRARY,librarySha256:env.TESTLAB_Z3_SHA256,version:env.TESTLAB_Z3_VERSION},hash=x=>createHash('sha256').update(x).digest('hex'),rev='a'.repeat(64);
const author=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),keys={authorPublicKey:author.publicKey,reviewerPublicKey:reviewer.publicKey};
const spec=revisionSha256=>({revisionSha256,domain:[{name:'x',min:0,max:1}],assumption:{op:'true'},clauses:[{id:'zero',authority:'independent-contract',guard:{op:'eq',left:{var:'x'},right:{value:0}},expect:2},{id:'one',authority:'independent-contract',guard:{op:'eq',left:{var:'x'},right:{value:1}},expect:3}]});
const both=(input,signer)=>({authorSignature:signer(input,{role:'author',privateKey:author.privateKey,...keys}),reviewerSignature:signer(input,{role:'reviewer',privateKey:reviewer.privateKey,...keys})});
const approved=(input,toolchains={})=>({solver,toolchains,...keys,specificationApproval:both(input.specification,signFiniteSpecificationRole),sourceApproval:both(input,signBoundSourceSpecificationRole)});
const req=(language,path,source,pin=registeredScriptIntervalToolchainSha256,revisionSha256=rev)=>({language,path,source,sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin,specification:spec(revisionSha256)});
const go=env.TESTLAB_GO_INTERVAL_WORKER??env.TESTLAB_GO_SYNTAX;
const nativePin=t=>({binary:t.native.compiler.path,toolchainSha256:t.toolchainSha256,...(t.native.library?{library:t.native.library}:{})});
const profiles={
 javascript:{enabled:true,path:'fixture.js',source:'function f(x){return x+2;}'},
 typescript:{enabled:true,path:'fixture.ts',source:'function f(x:number):number{return x+2;}'},
 python:{enabled:env.TESTLAB_PYTHON_SCALAR_BIN,path:'fixture.py',source:'def f(x:int)->int:\n    return x+2\n',pin:async()=>{const t=await registerPythonIntervalToolchain();return {binary:t.python.path,toolchainSha256:t.toolchainSha256};}},
 go:{enabled:go,path:'fixture.go',source:'package probe\nfunc f(x int64) int64{return x+2}',pin:async()=>{const t=await registerGoIntervalToolchain({workerPath:go});return {binary:go,toolchainSha256:t.toolchainSha256};}},
 c:{enabled:env.TESTLAB_OBJC_CLANG_BIN,path:'fixture.c',source:'long long f(long long x){return x+2LL;}',pin:async()=>nativePin(await registerNativeCIntervalToolchain({language:'c'}))},
 cpp:{enabled:env.TESTLAB_OBJC_CLANG_BIN,path:'fixture.cpp',source:'long long f(long long x){return x+2LL;}',pin:async()=>nativePin(await registerNativeCIntervalToolchain({language:'cpp'}))},
 java:{enabled:env.TESTLAB_JAVA_BIN,path:'Fixture.java',source:'class Fixture { static long f(long x){return x+2L;} }',pin:async()=>{const t=await registerJavaIntervalToolchain();return {binary:t.native.components.launcher.path,toolchainSha256:t.toolchainSha256};}},
 csharp:{enabled:env.TESTLAB_DOTNET_BIN,path:'Fixture.cs',source:'static class Fixture { static long F(long x){return x+2L;} }',pin:async()=>{const t=await registerCSharpIntervalToolchain();return {binary:t.native.binary.path,toolchainSha256:t.toolchainSha256};}},
 dart:{enabled:env.TESTLAB_DART_BIN,path:'fixture.dart',source:'int f(int x){return x+2;}',pin:async()=>{const t=await registerDartIntervalToolchain();return {binary:t.native.components.binary.path,toolchainSha256:t.toolchainSha256};}},
 rust:{enabled:env.TESTLAB_RUSTC,path:'fixture.rs',source:'pub fn f(x:i64)->i64 {return x+2;}',pin:async()=>{const t=await registerRustIntervalToolchain();return {binary:t.native.components[0].path,toolchainSha256:t.toolchainSha256};}},
 php:{enabled:env.TESTLAB_PHP_STATIC_BIN,path:'fixture.php',source:'<?php\ndeclare(strict_types=1);\nfunction f(int $x): int {\n    return $x + 2;\n}\n',pin:async()=>{const t=await registerPhpIntervalToolchain();return {binary:t.native.binary.path,toolchainSha256:t.toolchainSha256};}},
 ruby:{enabled:env.TESTLAB_RUBY_STATIC_BIN,path:'fixture.rb',source:'def f(x)\n  x + 2\nend\n',pin:async()=>{const t=await registerRubyIntervalToolchain();return {binary:t.native.binary.path,toolchainSha256:t.toolchainSha256};}},
 lua:{enabled:env.TESTLAB_LUAC_STATIC_BIN,path:'fixture.lua',source:'local function f(x)\n    return x + 2\nend\nreturn f\n',pin:async()=>{const t=await registerLuaIntervalToolchain();return {binary:t.native.binary.path,toolchainSha256:t.toolchainSha256};}},
 zig:{enabled:env.TESTLAB_ZIG_BIN,path:'fixture.zig',source:'export fn f(x: i64) i64 {\n    return x + 2;\n}\n',pin:async()=>{const t=await registerNativeSingleIntegerToolchain({language:'zig'});return {binary:t.native.tool.path,toolchainSha256:t.toolchainSha256};}},
 fortran:{enabled:env.TESTLAB_FORTRAN_BIN,path:'fixture.f90',source:'module fixture\nimplicit none\ncontains\ninteger(kind=8) function f(x) result(y)\ninteger(kind=8), intent(in) :: x\ny = x + 2_8\nend function f\nend module fixture\n',pin:async()=>{const t=await registerNativeSingleIntegerToolchain({language:'fortran'});return {binary:t.native.driver.path,toolchainSha256:t.toolchainSha256};}},
 scala:{enabled:env.TESTLAB_SCALA_DISTRIBUTION&&env.TESTLAB_SCALA_JAVA,path:'fixture.scala',source:'package fixture\ndef f(x: Long): Long = {\n x + 2L\n}\n',pin:async()=>{const t=await registerScalaIntervalToolchain();return {binary:env.TESTLAB_SCALA_DISTRIBUTION,javaBinary:t.native.java.path,toolchainSha256:t.toolchainSha256};}},
 kotlin:{enabled:env.TESTLAB_KOTLIN_BIN&&env.TESTLAB_KOTLIN_JAVA,path:'fixture.kt',source:'package fixture\nfun f(x: Long): Long {\n return x + 2L\n}\n',pin:async()=>{const t=await registerKotlinIntervalToolchain();return {binary:t.native.script.path,javaBinary:t.native.java.path,toolchainSha256:t.toolchainSha256};}},
 swift:{enabled:env.TESTLAB_SWIFT_BIN,path:'fixture.swift',source:'func f(_ x: Int) -> Int {\n    return x + 2\n}\n',pin:async()=>{const t=await registerSwiftIntervalToolchain();return {binary:t.native.launcher,toolchainSha256:t.toolchainSha256};}}
};
for(const [language,p] of Object.entries(profiles))test('actual independently reviewed finite source specification for '+language,{skip:!solver.library||!p.enabled,timeout:180000},async()=>{
 const pin=p.pin?await p.pin():null,input={...req(language,p.path,p.source,pin?.toolchainSha256),expectedSolverIdentitySha256:finiteSourceSolverIdentitySha256(solver)},r=await verifyBoundFiniteSourceSpecification(input,approved(input,pin?{[language]:pin}:{}));
 assert.equal(r.status,'BOUND_FINITE_SOURCE_SPECIFICATION_MATCHED',JSON.stringify(r));assert.deepEqual(r.observations,[{input:{x:0},value:2},{input:{x:1},value:3}]);assert.equal(r.sourceAuthority,'DISTINCT_SIGNED_KEYS_VERIFIED');assert.equal(r.reviewed.authority,'DISTINCT_SIGNED_KEYS_VERIFIED');assert.equal(r.sourceProved,false);assert.equal(r.executedCustomerSource,false);assert.equal(r.modelQueries.length,2);assert.equal(r.scope.solverIdentitySha256,input.expectedSolverIdentitySha256);
});
test('finite source mismatch, contradiction, gap and changed source approval remain explicitly unconfirmed or failed',{skip:!solver.library,timeout:60000},async()=>{
 const input=req('javascript','fixture.js','function f(x){return x+2;}'),original=approved(input),mutated=req('javascript','fixture.js','function f(x){return x+3;}');
 assert.equal((await verifyBoundFiniteSourceSpecification(mutated,original)).reason,'BOUND_SOURCE_AUTHORITY_UNCONFIRMED');
 const bad=await verifyBoundFiniteSourceSpecification(mutated,approved(mutated));assert.equal(bad.status,'BOUND_FINITE_SOURCE_SPECIFICATION_MISMATCH');assert.equal(bad.conformance.mismatchCount,2);
 const gap=structuredClone(input);gap.specification.clauses.pop();const incomplete=await verifyBoundFiniteSourceSpecification(gap,approved(gap));assert.equal(incomplete.reason,'REVIEWED_SPECIFICATION_UNCONFIRMED');assert.equal(incomplete.reviewed.status,'SPECIFICATION_GAPS');
 const contradictory=structuredClone(input);contradictory.specification.clauses[1].guard={op:'true'};const conflict=await verifyBoundFiniteSourceSpecification(contradictory,approved(contradictory));assert.equal(conflict.reviewed.status,'SPECIFICATION_CONTRADICTION');
 assert.throws(()=>signBoundSourceSpecificationRole(input,{role:'reviewer',privateKey:author.privateKey,...keys}));
 const withLoop=req('javascript','fixture.js','function f(x){while(x<1){x=x+1;} return x+2;}');const loop=await verifyBoundFiniteSourceSpecification(withLoop,approved(withLoop));assert.equal(loop.reason,'SOURCE_SINGLETON_MODEL_UNCONFIRMED');
});
test('staged finite source specification selects the exact approved component without proof or execution authority',{skip:!solver.library,timeout:60000},async t=>{
 const {mkdtemp,mkdir,rm}=await import('node:fs/promises'),{join}=await import('node:path'),{tmpdir}=await import('node:os');
 const {SubmissionAdmission}=await import('../src/submission-admission.js'),{admitAndStageSubmission}=await import('../src/submission-intake.js'),{prepareSubmittedFiniteSourceSpecification}=await import('../src/submission-interval-check.js');
 const dir=await mkdtemp(join(tmpdir(),'testlab-finite-source-intake-'));t.after(()=>rm(dir,{recursive:true,force:true}));const intake=join(dir,'intake');await mkdir(intake,{mode:0o700});
 const admission=new SubmissionAdmission(join(dir,'admission.sqlite'));t.after(()=>admission.close());const tenantId='finite-source-tenant',files=[{path:'fixture.js',source:Buffer.from(profiles.javascript.source)}];
 const row=await admitAndStageSubmission({admission,root:intake,tenantId,entries:files.map(f=>({type:'file',path:f.path,bytes:f.source.length,sha256:hash(f.source)})),readChunks:p=>[files.find(f=>f.path===p).source]});
 const args={admission,tenantId,submissionId:row.id,files,componentPath:'fixture.js',approvedAdapters:['closed-finite-source-specification'],expectedToolchainSha256:registeredScriptIntervalToolchainSha256,expectedSolverIdentitySha256:finiteSourceSolverIdentitySha256(solver),specification:spec(row.revisionSha256)};
 const selected=prepareSubmittedFiniteSourceSpecification(args);assert.equal(selected.status,'SELECTED');assert.equal(selected.authorityRequired,true);assert.equal(selected.executionAuthorized,false);
 assert.equal((await verifyBoundFiniteSourceSpecification(selected.input,approved(selected.input))).status,'BOUND_FINITE_SOURCE_SPECIFICATION_MATCHED');
 assert.equal(prepareSubmittedFiniteSourceSpecification({...args,approvedAdapters:[]}).status,'NO_APPROVED_ADAPTER');
 assert.throws(()=>prepareSubmittedFiniteSourceSpecification({...args,specification:spec(rev)}),/revision mismatch/);
 assert.throws(()=>prepareSubmittedFiniteSourceSpecification({...args,files:[{path:'fixture.js',source:Buffer.from(profiles.javascript.source.replace('+2','+3'))}]}),/integrity mismatch/);
});

test('protected finite source sample independently signs exact bound observations and rejects omitted or changed model evidence',{skip:!solver.library,timeout:60000},async()=>{
 const {sampleAssuranceAdapter}=await import('../src/sample-assurance-adapters.js'),{sampleDefinition,attestSample,reviewSample,verifySampleDecision}=await import('../src/isolated-sample-assurance.js'),{randomUUID}=await import('node:crypto');
 const input=req('javascript','fixture.js',profiles.javascript.source),a=approved(input);
 const options={language:input.language,expectedToolchainSha256:input.expectedToolchainSha256,solver,toolchains:{},sourceApproval:a.sourceApproval,specificationApproval:a.specificationApproval,specification:input.specification,authorPublicKeyPem:author.publicKey.export({type:'spki',format:'pem'}),reviewerPublicKeyPem:reviewer.publicKey.export({type:'spki',format:'pem'})};
 const adapter=sampleAssuranceAdapter('closed-finite-source-specification',options),sample={path:input.path,revisionSha256:input.revisionSha256,source:Buffer.from(input.source)},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'FINITE_SOURCE_SPEC_MATCHED',JSON.stringify(report));assert.equal(report.executed,false);assert.deepEqual(adapter.canonicalize(report,bound),report);
 const missing=structuredClone(report);missing.observation.observations.pop();assert.equal(adapter.canonicalize(missing,bound),null);
 const changed=structuredClone(report);changed.observation.observations[0].value=9;assert.equal(adapter.canonicalize(changed,bound),null);
 const changedPin=structuredClone(report);changedPin.observation.modelQueries[0].proofIdentitySha256='f'.repeat(64);assert.equal(adapter.canonicalize(changedPin,bound),null);
 const worker=generateKeyPairSync('ed25519'),independent=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256:input.revisionSha256};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:independent.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(decision.decision.body.decision,'ACCEPTED');
 assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:independent.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
 assert.equal((await adapter.observe(adapter.bind({...sample,source:Buffer.from(input.source.replace('+2','+3'))}))).status,'INCONCLUSIVE');
});
test('finite source specification trace is partial and only applies to actual supported native frontends',async()=>{
 const {languageRequirementTrace}=await import('../src/language-requirement-trace.js');
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const p=row.evidence.find(x=>x.profileId==='registered-bound-finite-source-specification');
  const authority=row.evidence.find(x=>x.profileId==='registered-finite-source-solver-authority');assert.equal(Boolean(authority),Object.hasOwn(profiles,l.id)&&row.id==='LANG-38');
  assert.equal(Boolean(p),Object.hasOwn(profiles,l.id)&&['LANG-29','LANG-30'].includes(row.id));if(p){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(p.qualification,'PARTIAL');}
 }
});

// Hosted public repository CI qualifies the actual compiler/solver from
// two separate OS accounts. Direct local tests above never substitute
// for this role-separation control.
for(const [language,p] of Object.entries(profiles))test('distinct account finite source specification for '+language,{skip:env.TESTLAB_FINITE_SOURCE_SEPARATED_E2E!=='1'||!solver.library||!p.enabled,timeout:300000},async t=>{
 assert.equal(process.getuid(),0);
 const {mkdtemp,mkdir,chmod,chown,writeFile,rm}=await import('node:fs/promises'),{join}=await import('node:path'),{tmpdir}=await import('node:os');
 const {sampleAssuranceAdapter}=await import('../src/sample-assurance-adapters.js'),{createIsolatedSampleRuntime,sampleKeyId}=await import('../src/isolated-sample-assurance.js'),{DurableExecution}=await import('../src/durable-execution.js');
 const root=await mkdtemp(join(tmpdir(),'testlab-finite-source-roles-'));t.after(()=>rm(root,{recursive:true,force:true}));await chmod(root,0o755);
 const identities={controllerUid:21021,workerUid:21022,reviewerUid:21023},worker=generateKeyPairSync('ed25519'),independent=generateKeyPairSync('ed25519');
 const pins=p.pin?await p.pin():null,input={...req(language,p.path,p.source,pins?.toolchainSha256),expectedSolverIdentitySha256:finiteSourceSolverIdentitySha256(solver)},a=approved(input,pins?{[language]:pins}:{});
 const options={language,expectedSolverIdentitySha256:input.expectedSolverIdentitySha256,expectedToolchainSha256:input.expectedToolchainSha256,solver,toolchains:pins?{[language]:pins}:{},sourceApproval:a.sourceApproval,specificationApproval:a.specificationApproval,specification:input.specification,authorPublicKeyPem:author.publicKey.export({type:'spki',format:'pem'}),reviewerPublicKeyPem:reviewer.publicKey.export({type:'spki',format:'pem'})};
 const adapterName='closed-finite-source-specification',adapter=sampleAssuranceAdapter(adapterName,options),sample={path:input.path,revisionSha256:input.revisionSha256,source:Buffer.from(input.source)};
 const workerDirectory=join(root,'worker'),reviewerDirectory=join(root,'reviewer'),bundleRoot=join(root,'bundle');
 for(const [dir,uid] of [[workerDirectory,identities.workerUid],[reviewerDirectory,identities.reviewerUid]]){await mkdir(dir,{mode:0o700});await chown(dir,uid,uid);}
 async function privateFile(dir,name,content,uid){const path=join(dir,name);await writeFile(path,content,{mode:0o600});await chown(path,uid,uid);return path;}
 const wp=await privateFile(workerDirectory,'worker.pem',worker.privateKey.export({type:'pkcs8',format:'pem'}),identities.workerUid),rp=await privateFile(reviewerDirectory,'reviewer.pem',independent.privateKey.export({type:'pkcs8',format:'pem'}),identities.reviewerUid),workerPublic=join(root,'worker.pub');
 await writeFile(workerPublic,worker.publicKey.export({type:'spki',format:'pem'}),{mode:0o644});
 const common={...identities,adapter:adapterName,adapterOptions:options,workerKeyId:sampleKeyId(worker.publicKey)};
 const workerConfig=await privateFile(workerDirectory,'config.json',JSON.stringify({...common,workerPrivateKey:wp}),identities.workerUid);
 const reviewerConfig=await privateFile(reviewerDirectory,'config.json',JSON.stringify({...common,workerPublicKey:workerPublic,reviewerPrivateKey:rp,reviewerKeyId:sampleKeyId(independent.publicKey)}),identities.reviewerUid);
 const runtime=await createIsolatedSampleRuntime({adapter,sample,identities,workerPublicKey:worker.publicKey,reviewerPublicKey:independent.publicKey,workerConfig,reviewerConfig,workerDirectory,reviewerDirectory,bundleRoot,roleTimeoutMs:120000,traceTestId:'finite-source-'+language});
 const journal=new DurableExecution(join(root,'journal.sqlite'),{profiles:runtime.profiles});
 try{
  const queued=journal.submit({profileId:adapter.id,revisionSha256:input.revisionSha256}),completed=await journal.runNext({expectedRunId:queued.runId,checkCapacity:()=>true});
  assert.equal(completed.state,'VERIFIED',runtime.lastRoleError()?.message??JSON.stringify(completed));
  const observation=completed.result.observation,bundle=await runtime.readBundle(queued.runId);
  assert.equal(observation.status,'PASSED',JSON.stringify({language,status:bundle.report?.status,reason:bundle.report?.reason}));assert.equal(observation.evidenceKind,'STATIC_REVIEWED_FINITE_SOURCE_SPECIFICATION');assert.equal(observation.executedCustomerSource,false);
  assert.equal(bundle.decision.body.identitySeparation,'OS_ACCOUNT');assert.notEqual(bundle.decision.body.workerKeyId,bundle.decision.body.reviewerKeyId);
  assert.equal(bundle.decision.body.observationStatus,'FINITE_SOURCE_SPEC_MATCHED');assert.deepEqual(bundle.report.observation.observations,[{input:{x:0},value:2},{input:{x:1},value:3}]);
  assert.equal(await journal.verifyStoredObservation({runId:queued.runId,observation}),true);
 }finally{journal.close();}
});

test('author and reviewer bind the exact solver version and hash and refuse swapped or downgraded signed authority',{skip:!solver.library,timeout:60000},async()=>{
 const original=req('javascript','fixture.js',profiles.javascript.source),input={...original,expectedSolverIdentitySha256:finiteSourceSolverIdentitySha256(solver)},a=approved(input);
 assert.equal((await verifyBoundFiniteSourceSpecification(original,approved(original))).status,'BOUND_FINITE_SOURCE_SPECIFICATION_MATCHED');
 const r=await verifyBoundFiniteSourceSpecification(input,a);assert.equal(r.status,'BOUND_FINITE_SOURCE_SPECIFICATION_MATCHED',JSON.stringify(r));assert.equal(r.scope.solverIdentitySha256,input.expectedSolverIdentitySha256);
 assert.equal((await verifyBoundFiniteSourceSpecification(original,a)).reason,'BOUND_SOURCE_AUTHORITY_UNCONFIRMED');
 assert.equal((await verifyBoundFiniteSourceSpecification(input,approved(original))).reason,'BOUND_SOURCE_AUTHORITY_UNCONFIRMED');
 const changed={...input,expectedSolverIdentitySha256:'b'.repeat(64)};
 assert.equal((await verifyBoundFiniteSourceSpecification(changed,a)).reason,'BOUND_SOURCE_AUTHORITY_UNCONFIRMED');
 assert.equal((await verifyBoundFiniteSourceSpecification(changed,approved(changed))).reason,'PINNED_SOURCE_SOLVER_MISMATCH');
 for(const altered of [{...solver,librarySha256:'b'.repeat(64)},{...solver,version:'4.99.99.0'}])assert.equal((await verifyBoundFiniteSourceSpecification(input,{...a,solver:altered})).reason,'PINNED_SOURCE_SOLVER_MISMATCH');
 // Caller-owned configuration mutation must not affect later singleton checks.
 const mutable={...solver};const pending=verifyBoundFiniteSourceSpecification(input,{...a,solver:mutable});mutable.librarySha256='b'.repeat(64);assert.equal((await pending).status,'BOUND_FINITE_SOURCE_SPECIFICATION_MATCHED');
 const {sampleAssuranceAdapter}=await import('../src/sample-assurance-adapters.js');
 const options={language:input.language,expectedSolverIdentitySha256:input.expectedSolverIdentitySha256,expectedToolchainSha256:input.expectedToolchainSha256,solver,toolchains:{},sourceApproval:a.sourceApproval,specificationApproval:a.specificationApproval,specification:input.specification,authorPublicKeyPem:author.publicKey.export({type:'spki',format:'pem'}),reviewerPublicKeyPem:reviewer.publicKey.export({type:'spki',format:'pem'})};
 const adapter=sampleAssuranceAdapter('closed-finite-source-specification',options),sample={path:input.path,revisionSha256:input.revisionSha256,source:Buffer.from(input.source)},bound=adapter.bind(sample),signed=await adapter.observe(bound);
 assert.equal(signed.status,'FINITE_SOURCE_SPEC_MATCHED',JSON.stringify(signed));assert.deepEqual(adapter.canonicalize(signed,bound),signed);
 assert.throws(()=>sampleAssuranceAdapter('closed-finite-source-specification',{...options,solver:{...solver,librarySha256:'b'.repeat(64)}}),/Pinned source solver mismatch/);
 const {expectedSolverIdentitySha256:removed,...downgraded}=options,legacy=sampleAssuranceAdapter('closed-finite-source-specification',downgraded);
 assert.equal((await legacy.observe(legacy.bind(sample))).status,'INCONCLUSIVE');
});
