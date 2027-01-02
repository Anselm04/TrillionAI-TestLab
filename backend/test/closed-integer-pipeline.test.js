import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerGoIntervalToolchain} from '../src/go-interval-analysis.js';
import {registerPythonIntervalToolchain,verifyPythonIntegerInterval} from '../src/python-interval-analysis.js';
import {verifyClosedIntegerPipeline,integerPipelineProofIdentity,integerComponentProofIdentity} from '../src/closed-integer-pipeline.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),revisionSha256='a'.repeat(64);
const solver={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
const go=process.env.TESTLAB_GO_INTERVAL_WORKER??process.env.TESTLAB_GO_SYNTAX,python=process.env.TESTLAB_PYTHON_SCALAR_BIN;
const component=(id,language,path,source,inputs,from)=>({id,language,path,source,sourceSha256:hash(source),inputs,...(from?{from}:{})});
const root=component('root','javascript','root.js','function root(x){return x+2;}',{x:{min:0,max:3}});
const ts=component('scale','typescript','scale.ts','function scale(x:number):number{return x*2;}',{x:{min:2,max:5}},{component:'root',parameter:'x'});
test('actual pinned Z3 independently checks JS/TS declared pipeline bounds and refuses an underdeclared interface',{skip:!solver.library,timeout:60000},async()=>{
 const input={revisionSha256,components:[root,ts]},r=await verifyClosedIntegerPipeline(input,{solver});
 assert.equal(r.status,'CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:4,max:10});assert.equal(r.sourceProved,false);assert.equal(r.interfaces.length,1);
 assert.equal(r.proofIdentitySha256,integerPipelineProofIdentity(r.modelSha256,r.observations,r.interfaces));
 assert.ok(r.observations.every(o=>o.proofIdentitySha256===integerComponentProofIdentity(revisionSha256,o)));
 const equivalent=structuredClone(input);equivalent.components[0].source='function root(x){return x+1+1;}';equivalent.components[0].sourceSha256=hash(equivalent.components[0].source);
 const other=await verifyClosedIntegerPipeline(equivalent,{solver});assert.equal(other.status,'CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED');assert.deepEqual(other.returnInterval,r.returnInterval);assert.notEqual(other.proofIdentitySha256,r.proofIdentitySha256);

 const tight=structuredClone(input);tight.components[1].inputs.x.max=4;assert.equal((await verifyClosedIntegerPipeline(tight,{solver})).reason,'INTERFACE_BOUND_UNCONFIRMED');
 const cycle=structuredClone(input);cycle.components[1].from.component='scale';assert.equal((await verifyClosedIntegerPipeline(cycle,{solver})).reason,'UNSUPPORTED_PIPELINE_EDGE');
});
test('actual pinned CPython and Go normalization and independent Z3 compose a four-language integer interface',{skip:!solver.library||!go||!python,timeout:60000},async()=>{
 const g=await registerGoIntervalToolchain({workerPath:go}),p=await registerPythonIntervalToolchain({pythonPath:python});
 const py=component('offset','python','offset.py','def offset(x: int) -> int:\n    return x - 3\n',{x:{min:4,max:10}},{component:'scale',parameter:'x'});
 const golang=component('finish','go','finish.go','package probe\nfunc finish(x int64) int64 { return x*3 }',{x:{min:1,max:7}},{component:'offset',parameter:'x'});
 const toolchains={go:{binary:go,toolchainSha256:g.toolchainSha256},python:{binary:python,toolchainSha256:p.toolchainSha256}};
 const r=await verifyClosedIntegerPipeline({revisionSha256,components:[root,ts,py,golang]},{solver,toolchains});
 assert.equal(r.status,'CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:3,max:21});assert.equal(r.interfaces.length,3);assert.equal(r.observations.length,4);assert.equal(r.interfaceRuntimeQualified,false);
 assert.ok(r.observations.every(x=>x.solver.status==='unsat'&&x.sourceSha256.length===64));
 const narrowed=await verifyPythonIntegerInterval({path:py.path,source:py.source,sourceSha256:py.sourceSha256,revisionSha256,inputs:py.inputs,expectedToolchainSha256:p.toolchainSha256},solver,{pythonPath:python,claimedInterval:{min:2,max:6}});
 assert.equal(narrowed.status,'INCONCLUSIVE');assert.equal(narrowed.reason,'ABSTRACT_BOUND_OR_SAFE_INTERMEDIATE_VIOLATION');
});

test('independently signed pipeline profile binds every source, model query, interface and configured solver',{skip:!solver.library,timeout:60000},async()=>{
 const {sampleAssuranceAdapter}=await import('../src/sample-assurance-adapters.js'),{attestSample,reviewSample,sampleDefinition,verifySampleDecision}=await import('../src/isolated-sample-assurance.js'),{generateKeyPairSync,randomUUID}=await import('node:crypto');
 const adapter=sampleAssuranceAdapter('closed-integer-pipeline',{solver,toolchains:{}}),sample={path:'closed-pipeline.json',revisionSha256,source:Buffer.from(JSON.stringify({revisionSha256,components:[root,ts]}))};
 const {bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);assert.equal(report.status,'PIPELINE_MODELS_COMPOSED',JSON.stringify(report));assert.deepEqual(report.observation.returnInterval,{min:4,max:10});
 assert.deepEqual(adapter.canonicalize(report,bound),report);
 const wrongProof=structuredClone(report);wrongProof.observation.proofIdentitySha256='f'.repeat(64);assert.equal(adapter.canonicalize(wrongProof,bound),null);
 const wrongPin=structuredClone(report);wrongPin.observation.observations[0].toolchainSha256='f'.repeat(64);assert.equal(adapter.canonicalize(wrongPin,bound),null);

 const changed=structuredClone(report);changed.observation.interfaces[0].produced.max=100;assert.equal(adapter.canonicalize(changed,bound),null);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const result=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(result.decision.body.decision,'ACCEPTED');assert.equal(result.decision.body.productionReady,false);
 assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:result.decision,independentReport:result.independentReport}),true);
});

test('actual staged multi-language pipeline requires operator-selected paths, exact manifest and configured solver',{skip:!solver.library,timeout:60000},async t=>{
 const {mkdtemp,mkdir,rm}=await import('node:fs/promises'),{join}=await import('node:path'),{tmpdir}=await import('node:os');
 const {SubmissionAdmission}=await import('../src/submission-admission.js'),{admitAndStageSubmission}=await import('../src/submission-intake.js'),{prepareSubmittedIntegerPipelineCheck}=await import('../src/submission-interval-check.js');
 const dir=await mkdtemp(join(tmpdir(),'testlab-pipeline-intake-'));t.after(()=>rm(dir,{recursive:true,force:true}));const intake=join(dir,'intake');await mkdir(intake,{mode:0o700});
 const admission=new SubmissionAdmission(join(dir,'admission.sqlite'));t.after(()=>admission.close());const tenantId='pipeline-tenant';
 const files=[root,ts].map(x=>({path:x.path,source:Buffer.from(x.source)}));files.push({path:'unrelated.txt',source:Buffer.from('untouched')});
 const row=await admitAndStageSubmission({admission,root:intake,tenantId,entries:files.map(f=>({type:'file',path:f.path,bytes:f.source.length,sha256:hash(f.source)})),readChunks:p=>[files.find(f=>f.path===p).source]});
 const components=[root,ts].map(({id,path,inputs,from})=>({id,path,inputs,...(from?{from}:{})}));
 const input={admission,tenantId,submissionId:row.id,files,components,approvedAdapters:['closed-integer-pipeline'],adapterOptions:{solver,toolchains:{}}};
 const selected=prepareSubmittedIntegerPipelineCheck(input);assert.equal(selected.status,'SELECTED',JSON.stringify(selected));assert.equal(selected.revisionSha256,row.revisionSha256);assert.equal(selected.executionAuthorized,false);
 const report=await selected.adapter.observe(selected.adapter.bind(selected.sample));assert.equal(report.status,'PIPELINE_MODELS_COMPOSED');assert.deepEqual(report.observation.returnInterval,{min:4,max:10});
 assert.equal(prepareSubmittedIntegerPipelineCheck({...input,approvedAdapters:[]}).status,'NO_APPROVED_ADAPTER');
 const bad=structuredClone(files);bad[2].source[0]^=1;assert.throws(()=>prepareSubmittedIntegerPipelineCheck({...input,files:bad}),/integrity mismatch/);
 assert.throws(()=>prepareSubmittedIntegerPipelineCheck({...input,tenantId:'foreign'}),/staged submission/i);
});

test('actual six-language composition joins Clang C/C++ signed integer AST models to JS/TS/Python/Go',{skip:!solver.library||!go||!python||!process.env.TESTLAB_OBJC_CLANG_BIN,timeout:120000},async()=>{
 const {registerNativeCIntervalToolchain}=await import('../src/native-c-interval-analysis.js'),g=await registerGoIntervalToolchain({workerPath:go}),p=await registerPythonIntervalToolchain({pythonPath:python}),c=await registerNativeCIntervalToolchain({language:'c'}),cpp=await registerNativeCIntervalToolchain({language:'cpp'});
 const py=component('offset','python','offset.py','def offset(x: int) -> int:\n    return x-3\n',{x:{min:4,max:10}},{component:'scale',parameter:'x'}),
 golang=component('finish','go','finish.go','package probe\nfunc finish(x int64) int64 { return x*3 }',{x:{min:1,max:7}},{component:'offset',parameter:'x'}),
 cstage=component('nativeC','c','native.c','long long nativeC(long long x){return x+1LL;}',{x:{min:3,max:21}},{component:'finish',parameter:'x'}),
 cppstage=component('nativeCpp','cpp','native.cpp','long long nativeCpp(long long x){return x*2LL;}',{x:{min:4,max:22}},{component:'nativeC',parameter:'x'});
 const nativePin=t=>({binary:t.native.compiler.path,toolchainSha256:t.toolchainSha256,...(t.native.library?{library:t.native.library}:{})});
 const toolchains={go:{binary:go,toolchainSha256:g.toolchainSha256},python:{binary:python,toolchainSha256:p.toolchainSha256},c:nativePin(c),cpp:nativePin(cpp)};
 const r=await verifyClosedIntegerPipeline({revisionSha256,components:[root,ts,py,golang,cstage,cppstage]},{solver,toolchains});
 assert.equal(r.status,'CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:8,max:44});assert.equal(r.interfaces.length,5);assert.equal(r.sourceProved,false);assert.equal(r.interfaceRuntimeQualified,false);
});

test('actual javac signed long model joins the other six language components in a seven-stage declared integer composition',{skip:!solver.library||!go||!python||!process.env.TESTLAB_OBJC_CLANG_BIN||!process.env.TESTLAB_JAVA_BIN,timeout:120000},async()=>{
 const {registerNativeCIntervalToolchain}=await import('../src/native-c-interval-analysis.js'),{registerJavaIntervalToolchain}=await import('../src/java-interval-analysis.js');
 const g=await registerGoIntervalToolchain({workerPath:go}),p=await registerPythonIntervalToolchain({pythonPath:python}),c=await registerNativeCIntervalToolchain({language:'c'}),cpp=await registerNativeCIntervalToolchain({language:'cpp'}),java=await registerJavaIntervalToolchain();
 const py=component('offset','python','offset.py','def offset(x: int) -> int:\n    return x-3\n',{x:{min:4,max:10}},{component:'scale',parameter:'x'}),
 golang=component('finish','go','finish.go','package probe\nfunc finish(x int64) int64 { return x*3 }',{x:{min:1,max:7}},{component:'offset',parameter:'x'}),
 cstage=component('nativeC','c','native.c','long long nativeC(long long x){return x+1LL;}',{x:{min:3,max:21}},{component:'finish',parameter:'x'}),
 cppstage=component('nativeCpp','cpp','native.cpp','long long nativeCpp(long long x){return x*2LL;}',{x:{min:4,max:22}},{component:'nativeC',parameter:'x'}),
 last=component('javaStage','java','Fixture.java','class Fixture {static long f(long x){return x-5L;}}',{x:{min:8,max:44}},{component:'nativeCpp',parameter:'x'});
 const nativePin=t=>({binary:t.native.compiler.path,toolchainSha256:t.toolchainSha256,...(t.native.library?{library:t.native.library}:{})});
 const toolchains={go:{binary:go,toolchainSha256:g.toolchainSha256},python:{binary:python,toolchainSha256:p.toolchainSha256},c:nativePin(c),cpp:nativePin(cpp),java:{binary:java.native.components.launcher.path,toolchainSha256:java.toolchainSha256}};
 const r=await verifyClosedIntegerPipeline({revisionSha256,components:[root,ts,py,golang,cstage,cppstage,last]},{solver,toolchains});
 assert.equal(r.status,'CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:3,max:39});assert.equal(r.interfaces.length,6);assert.equal(r.sourceProved,false);assert.equal(r.interfaceRuntimeQualified,false);
});

test('actual available native compiler models compose through up to eighteen independently verified declared stages',{skip:!solver.library||!go||!python||!process.env.TESTLAB_OBJC_CLANG_BIN||!process.env.TESTLAB_JAVA_BIN||!process.env.TESTLAB_DOTNET_BIN,timeout:180000},async()=>{
 const {registerNativeCIntervalToolchain}=await import('../src/native-c-interval-analysis.js'),{registerJavaIntervalToolchain}=await import('../src/java-interval-analysis.js'),{registerCSharpIntervalToolchain}=await import('../src/csharp-interval-analysis.js');
 const g=await registerGoIntervalToolchain({workerPath:go}),p=await registerPythonIntervalToolchain({pythonPath:python}),c=await registerNativeCIntervalToolchain({language:'c'}),cpp=await registerNativeCIntervalToolchain({language:'cpp'}),java=await registerJavaIntervalToolchain(),cs=await registerCSharpIntervalToolchain();
 const nativePin=t=>({binary:t.native.compiler.path,toolchainSha256:t.toolchainSha256,...(t.native.library?{library:t.native.library}:{})});
 const toolchains={go:{binary:go,toolchainSha256:g.toolchainSha256},python:{binary:python,toolchainSha256:p.toolchainSha256},c:nativePin(c),cpp:nativePin(cpp),java:{binary:java.native.components.launcher.path,toolchainSha256:java.toolchainSha256},csharp:{binary:cs.native.binary.path,toolchainSha256:cs.toolchainSha256}};
 const components=[root,ts],expected=[{min:2,max:5},{min:4,max:10}];
 // One longer proof contains every prefix observation and exact interface.
 // Re-running each prefix previously repeated the same native compilers.
 const append=(id,language,path,source,min,max,pin)=>{
  components.push(component(id,language,path,source,{x:expected.at(-1)},{component:components.at(-1).id,parameter:'x'}));expected.push({min,max});if(pin)toolchains[language]=pin;
 };
 append('offset','python','offset.py','def offset(x: int) -> int:\n    return x-3\n',1,7);
 append('finish','go','finish.go','package probe\nfunc finish(x int64) int64 { return x*3 }',3,21);
 append('nativeC','c','native.c','long long nativeC(long long x){return x+1LL;}',4,22);
 append('nativeCpp','cpp','native.cpp','long long nativeCpp(long long x){return x*2LL;}',8,44);
 append('javaStage','java','Fixture.java','class Fixture {static long f(long x){return x-5L;}}',3,39);
 append('csharpStage','csharp','Fixture.cs','static class Fixture {static long F(long x){return x+4L;}}',7,43);
 if(process.env.TESTLAB_DART_BIN){
  const {registerDartIntervalToolchain}=await import('../src/dart-interval-analysis.js'),d=await registerDartIntervalToolchain();
  append('dartStage','dart','fixture.dart','int f(int x){return x*2;}',14,86,{binary:d.native.components.binary.path,toolchainSha256:d.toolchainSha256});
 }
 if(components.length===9&&process.env.TESTLAB_RUSTC){
  const {registerRustIntervalToolchain}=await import('../src/rust-interval-analysis.js'),r=await registerRustIntervalToolchain();
  append('rustStage','rust','fixture.rs','pub fn f(x:i64)->i64 {return x-1;}',13,85,{binary:r.native.components[0].path,toolchainSha256:r.toolchainSha256});
 }
 if(components.length===10&&process.env.TESTLAB_SWIFT_BIN){
  const {registerSwiftIntervalToolchain}=await import('../src/swift-interval-analysis.js'),s=await registerSwiftIntervalToolchain();
  append('swiftStage','swift','fixture.swift','func f(_ x: Int) -> Int {\n    return x + 2\n}\n',15,87,{binary:s.native.launcher,toolchainSha256:s.toolchainSha256});
 }
 if(components.length===11&&process.env.TESTLAB_KOTLIN_BIN&&process.env.TESTLAB_KOTLIN_JAVA){
  const {registerKotlinIntervalToolchain}=await import('../src/kotlin-interval-analysis.js'),k=await registerKotlinIntervalToolchain();
  append('kotlinStage','kotlin','fixture.kt','package fixture\nfun f(x: Long): Long {\n return x + 1L\n}\n',16,88,{binary:k.native.script.path,javaBinary:k.native.java.path,toolchainSha256:k.toolchainSha256});
 }
 if(components.length===12&&process.env.TESTLAB_SCALA_JAVA&&process.env.TESTLAB_SCALA_DISTRIBUTION){
  const {registerScalaIntervalToolchain}=await import('../src/scala-interval-analysis.js'),s=await registerScalaIntervalToolchain();
  append('scalaStage','scala','fixture.scala','package fixture\ndef f(x: Long): Long = {\n x + 1L\n}\n',17,89,{binary:process.env.TESTLAB_SCALA_DISTRIBUTION,javaBinary:s.native.java.path,toolchainSha256:s.toolchainSha256});
 }
 if(components.length===13&&process.env.TESTLAB_ZIG_BIN){
  const {registerNativeSingleIntegerToolchain}=await import('../src/native-single-integer-interval.js'),z=await registerNativeSingleIntegerToolchain({language:'zig'});
  append('zigStage','zig','fixture.zig','export fn f(x: i64) i64 {\n    return x + 1;\n}\n',18,90,{binary:z.native.tool.path,toolchainSha256:z.toolchainSha256});
 }
 if(components.length===14&&process.env.TESTLAB_FORTRAN_BIN){
  const {registerNativeSingleIntegerToolchain}=await import('../src/native-single-integer-interval.js'),f=await registerNativeSingleIntegerToolchain({language:'fortran'});
  append('fortranStage','fortran','fixture.f90','module fixture\nimplicit none\ncontains\ninteger(kind=8) function f(x) result(y)\ninteger(kind=8), intent(in) :: x\ny = x - 1_8\nend function f\nend module fixture\n',17,89,{binary:f.native.driver.path,toolchainSha256:f.toolchainSha256});
 }
 if(components.length===15&&process.env.TESTLAB_LUAC_STATIC_BIN){
  const {registerLuaIntervalToolchain}=await import('../src/lua-interval-analysis.js'),l=await registerLuaIntervalToolchain();
  append('luaStage','lua','fixture.lua','local function f(x)\n    return x + 1\nend\nreturn f\n',18,90,{binary:l.native.binary.path,toolchainSha256:l.toolchainSha256});
 }
 if(components.length===16&&process.env.TESTLAB_PHP_STATIC_BIN){
  const {registerPhpIntervalToolchain}=await import('../src/php-interval-analysis.js'),p=await registerPhpIntervalToolchain();
  append('phpStage','php','fixture.php','<?php\ndeclare(strict_types=1);\nfunction f(int $x): int {\n    return $x + 1;\n}\n',19,91,{binary:p.native.binary.path,toolchainSha256:p.toolchainSha256});
 }
 if(components.length===17&&process.env.TESTLAB_RUBY_STATIC_BIN){
  const {registerRubyIntervalToolchain}=await import('../src/ruby-interval-analysis.js'),r=await registerRubyIntervalToolchain();
  append('rubyStage','ruby','fixture.rb','def f(x)\n  x + 1\nend\n',20,92,{binary:r.native.binary.path,toolchainSha256:r.toolchainSha256});
 }
 if(process.env.TESTLAB_REQUIRE_FULL_INTEGER_PIPELINE==='1')assert.equal(components.length,18,'All eighteen enrolled native toolchains required');
 const result=await verifyClosedIntegerPipeline({revisionSha256,components},{solver,toolchains});
 assert.equal(result.status,'CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED',JSON.stringify(result));assert.equal(result.observations.length,components.length);
 assert.deepEqual(result.observations.map(o=>o.returnInterval),expected);assert.deepEqual(result.returnInterval,expected.at(-1));assert.equal(result.interfaces.length,components.length-1);
 for(const [i,edge] of result.interfaces.entries())assert.deepEqual(edge.produced,expected[i]);
 assert.equal(result.sourceProved,false);assert.equal(result.interfaceRuntimeQualified,false);
});
