import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerDartSemanticToolchain,observeClosedDartFutureSemantics} from '../src/dart-closed-semantics.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const revisionSha256='a'.repeat(64),pinEnv=process.env.TESTLAB_DART_BIN;
const files=[{path:'src/Fixture.dart',source:`Future<int> load(int v) async { return v; }
Future<int> run() async {
  await load(1);
  load(2);
  final p=load(3);
  await p;
  return load(4);
}
Future<int> forward(){return load(5);}
void discard(){load(6);}
`}];
test('actual Dart analyzer attributes Future types and distinguishes native discarded and unawaited lints',{skip:!pinEnv},async()=>{
 const pin=await registerDartSemanticToolchain({asyncProfile:true});
 const result=await observeClosedDartFutureSemantics({files,revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
 assert.equal(result.status,'FUTURES_OBSERVED',JSON.stringify(result));assert.equal(result.executedCustomerSource,false);
 assert.match(pin.asyncManifestSha256,/^[a-f0-9]{64}$/);
 const obs=result.observation;
 assert.equal(obs.futureCalls.length,6);
 assert.deepEqual(obs.futureCalls.map(c=>c.disposition),['NO_LINT_REPORTED','UNAWAITED_FUTURES','NO_LINT_REPORTED','NO_LINT_REPORTED','NO_LINT_REPORTED','DISCARDED_FUTURES']);
 assert.equal(obs.findings.length,2);
 for(const c of obs.futureCalls){
  assert.equal(c.staticType,'Future<int> Function(int)');
  assert.equal(files[0].source.slice(c.range.startByte,c.range.endByte),'load');
  assert.equal(files[0].source.slice(c.targetRange.startByte,c.targetRange.endByte),'load');
 }
});
test('actual Dart analyzer rejects type errors and external providers; no-call observations remain partial',{skip:!pinEnv},async()=>{
 const pin=await registerDartSemanticToolchain({asyncProfile:true});
 const run=source=>observeClosedDartFutureSemantics({files:[{path:'src/Fixture.dart',source}],revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
 const wrong=await run('Future<int> load(int v) async { return v; } Future<int> run() async { return await load(true); }');
 assert.equal(wrong.status,'COMPILER_REJECTED',JSON.stringify(wrong));assert.ok(wrong.observation.diagnostics.some(d=>d.code==='ARGUMENT_TYPE_NOT_ASSIGNABLE'));
 const external=await run('Future<int> run() async { return await Future.value(7); }');
 assert.equal(external.reason,'UNSUPPORTED_SOURCE');
 const empty=await run('Future<int> load() async { return 7; }');
 assert.equal(empty.status,'FUTURES_PARTIAL',JSON.stringify(empty));
 const suppressed=await run('// ignore_for_file: unawaited_futures\nFuture<int> load() async { return 7; }');
 assert.equal(suppressed.reason,'SOURCE_ADMISSION_REJECTED');
 const externalImport=await run("import 'dart:io'; Future<int> load() async { return 7; }");
 assert.equal(externalImport.reason,'SOURCE_ADMISSION_REJECTED');
});

test('native Dart Future lint evidence is scoped solely to Dart concurrency',()=>{
 for(const language of languageRequirementTrace().languages){
  const row=language.requirements.find(r=>r.id==='LANG-11');
  const evidence=row.evidence.find(e=>e.profileId==='submitted-dart-future-lints');
  assert.equal(Boolean(evidence),language.id==='dart');
  if(evidence){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(evidence.qualification,'PARTIAL');}
 }
});
