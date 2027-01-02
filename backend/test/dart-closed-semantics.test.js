import assert from 'node:assert/strict';
import {test} from 'node:test';
import {registerDartSemanticToolchain,observeClosedDartSemantics} from '../src/dart-closed-semantics.js';
const revisionSha256='a'.repeat(64),wrong='b'.repeat(64);
const sources=[
 {path:'lib/math.dart',source:'int twice(int x) => x + x;\ndouble widen(double x) => x + 0.5;\n'},
 {path:'main.dart',source:"import 'lib/math.dart';\nint run(int x) {\n  var result = twice(x);\n  return result;\n}\ndouble decimal(double x) {\n  var result = widen(x);\n  return result;\n}\n"}
];
const request={files:sources,revisionSha256,expectedToolchainSha256:wrong};
test('closed Dart admission rejects external URI resolution, conditional directives, traversal, duplicate paths and caller commands',async()=>{
 const invalid=[
  [{path:'../x.dart',source:'int x() => 1;'}],
  [{path:'x.dart',source:'int x() => 1;'},{path:'X.dart',source:'int y() => 2;'}],
  [{path:'x.dart',source:"import 'package:outside/x.dart';\nint x()=>1;"}],
  [{path:'x.dart',source:"import '../outside.dart';\nint x()=>1;"}],
  [{path:'x.dart',source:"import 'missing.dart';\nint x()=>1;"}],
  [{path:'x.dart',source:"import 'dart:io';\nint x()=>1;"}],
  [{path:'x.dart',source:"import 'y.dart' if (dart.library.io) 'z.dart';\nint x()=>1;"},{path:'y.dart',source:'int y()=>1;'},{path:'z.dart',source:'int z()=>1;'}],
  [{path:'x.dart',source:"part 'y.dart';\nint x()=>1;"},{path:'y.dart',source:'int y()=>1;'}],
  [{path:'x.dart',source:'@trusted int x()=>1;'}],
  [{path:'x.dart',source:"int x()=>1;\nimport 'y.dart';"},{path:'y.dart',source:'int y()=>1;'}],
  [{path:'x.dart',source:'int x()=>1;'.repeat(1000)}],
  [{path:'x.dart',source:'int x()=>1;',command:'/usr/bin/true'}],
  [{path:'x.dart',source:'int Māori()=>1;'}]
 ];
 for(const files of invalid){
  const r=await observeClosedDartSemantics({...request,files});
  assert.equal(r.reason,'SOURCE_ADMISSION_REJECTED',JSON.stringify(files));
  assert.equal(r.executedCustomerSource,false);
 }
 assert.equal((await observeClosedDartSemantics({...request,binary:'/usr/bin/true'})).reason,'UNREGISTERED_INPUT');
 assert.equal((await observeClosedDartSemantics({...request,signal:AbortSignal.abort()})).reason,'CANCELLED');
});
test('actual Dart analyzer resolves relative imported calls and precise inferred variable/parameter types',{skip:!process.env.TESTLAB_DART_BIN},async()=>{
 const pin=await registerDartSemanticToolchain();
 assert.match(pin.version,/^Dart SDK version: 3\./);
 const enrolled={...request,expectedToolchainSha256:pin.toolchainSha256};
 const [a,b]=await Promise.all([observeClosedDartSemantics(enrolled),observeClosedDartSemantics({...enrolled,files:[...sources].reverse()})]);
 for(const r of [a,b]){assert.equal(r.status,'SEMANTICS_OBSERVED',JSON.stringify(r));assert.equal(r.executed,false);assert.equal(r.executedCustomerSource,false);assert.equal(r.productionReady,false);}
 assert.deepEqual(a,b);
 const o=a.observation,byId=new Map(o.declarations.map(d=>[d.id,d]));
 const calls=o.references.filter(r=>r.kind==='DIRECT_CALL');
 assert.equal(calls.length,2);
 assert.deepEqual(calls.map(r=>[byId.get(r.declarationId).name,r.staticType]),[['twice','int Function(int)'],['widen','double Function(double)']]);
 const locals=o.declarations.filter(d=>d.kind==='LOCAL_VARIABLE');
 assert.deepEqual(locals.map(d=>[d.name,d.type]),[['result','int'],['result','double']]);
 assert.notEqual(locals[0].id,locals[1].id);
 assert.ok(locals.every(d=>o.references.some(r=>r.declarationId===d.id&&r.staticType===d.type)));
 assert.deepEqual(o.dependencies,[{from:'main.dart',to:'lib/math.dart',kind:'CALL'},{from:'main.dart',to:'lib/math.dart',kind:'IMPORT'}]);
 for(const d of o.declarations){const file=sources.find(f=>f.path===d.range.path);assert.equal(file.source.slice(d.range.startByte,d.range.endByte),d.name);}
 assert.equal((await observeClosedDartSemantics(request)).reason,'TOOLCHAIN_MISMATCH');
});
test('actual analyzer rejects incompatible arguments/undefined names and closed policy refuses outside SDK members',{skip:!process.env.TESTLAB_DART_BIN},async()=>{
 const pin=await registerDartSemanticToolchain(),run=files=>observeClosedDartSemantics({...request,files,expectedToolchainSha256:pin.toolchainSha256});
 const bad=await run([sources[0],{path:'main.dart',source:"import 'lib/math.dart';\nint run() => twice(true);\n"}]);
 assert.equal(bad.status,'COMPILER_REJECTED',JSON.stringify(bad));assert.ok(bad.observation.diagnostics.some(d=>d.code==='ARGUMENT_TYPE_NOT_ASSIGNABLE'));
 const missing=await run([{path:'main.dart',source:'int run() => missing(1);'}]);
 assert.equal(missing.status,'COMPILER_REJECTED',JSON.stringify(missing));assert.ok(missing.observation.diagnostics.some(d=>d.code==='UNDEFINED_FUNCTION'));
 for(const source of ['void run(int x) { print(x); }','double run(int x) => x.toDouble();']){
  const r=await run([{path:'main.dart',source}]);
  assert.equal(r.reason,'UNSUPPORTED_SOURCE',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);
 }
});
