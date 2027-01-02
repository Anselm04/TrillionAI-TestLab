import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerDynamicNativeStaticToolchain,observeDynamicNativeStatic,observeFixedOctaveTypeFixture} from '../src/dynamic-native-static.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const enabled={
 php:process.env.TESTLAB_PHP_STATIC_BIN||process.env.TESTLAB_SCRIPT_INTERPRETERS==='1',
 ruby:process.env.TESTLAB_RUBY_STATIC_BIN||process.env.TESTLAB_SCRIPT_INTERPRETERS==='1',
 lua:process.env.TESTLAB_LUAC_STATIC_BIN||process.env.TESTLAB_SCRIPT_INTERPRETERS==='1',
 matlab:process.env.TESTLAB_OCTAVE_STATIC_BIN||process.env.TESTLAB_SPECIALIZED_LANGUAGES?.split(',').includes('matlab'),
};
const fixtures={
 php:{path:'fixture.php',source:'<?php\nfunction twice(int $a): int { $sum = $a + 2; return $sum; }\nfunction probe(float $a): float { return $a + 0.5; }\n',
  negative:'<?php\nfunction probe(int $a): void { return $a + 1; }\n',outside:'<?php\nfunction probe(int $a): int { return shell_exec($a); }\n'},
 ruby:{path:'fixture.rb',source:'def fixture(a)\n  whole = 7\n  decimal = 2.5\n  word = "abc"\n  flag = true\n  total = whole + a\n  total\nend\n',
  negative:'def fixture(a)\n  whole = 7 8\n  total = whole + a\n  total\nend\n',outside:'def fixture(a)\n  whole = system(a)\n  whole\nend\n'},
 lua:{path:'fixture.lua',source:'local a = 7\nlocal b = 2.5\nlocal c = "abc"\nlocal d = true\nlocal e = a + 1\nreturn e\n',
  negative:'local a = \nreturn a\n',outside:'local a = os.execute("x")\nreturn a\n'},
 matlab:{path:'fixture.m',source:'function y = fixture(a,b)\n  total = a + b;\n  y = total + 1;\nendfunction\n',
  negative:'function y = fixture(a,b)\n  total = ;\n  y = total + 1;\nendfunction\n',outside:'function y = fixture(a,b)\n  y = system(a);\nendfunction\n'},
};
const req=(language,source,tool)=>({language,path:fixtures[language].path,source,sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:tool.toolchainSha256});
for(const [language,f] of Object.entries(fixtures))test('actual native static '+language+' compiler/parser binds source and reports scoped semantics without body invocation',{skip:!enabled[language]},async()=>{
 const tool=await registerDynamicNativeStaticToolchain({language}),r=await observeDynamicNativeStatic(req(language,f.source,tool));
 assert.equal(r.status,'STATIC_NATIVE_OBSERVED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);assert.equal(r.invokedCustomerFunctions,false);
 const o=r.observation;
 if(language==='php'){
  assert.deepEqual(o.functions.map(x=>[x.parameterType,x.returnType,x.nativeLiteralType]),[['int','int','integer'],['float','float','float']]);
  assert.equal(o.functions[0].nativeLocalBinding,'ASSIGN');
  for(const x of o.functions)assert.equal(f.source.slice(x.literalRange.startByte,x.literalRange.endByte),x.literal);
 }else if(language==='matlab'){
  assert.equal(o.inputArity,2);assert.equal(o.outputArity,1);assert.equal(f.source.slice(o.declarationRange.startByte,o.declarationRange.endByte),'fixture');
 }else{
  assert.deepEqual(o.literals.map(x=>x.type),['integer','float','string','boolean']);
  for(const x of o.bindings)assert.equal(f.source.slice(x.range.startByte,x.range.endByte),x.name);
  if(language==='ruby'){assert.equal(o.references.length,3);assert.equal(o.operators.length,1);}
  if(language==='lua')assert.deepEqual(o.literals.map(x=>x.nativeConstantKind),[null,'F','S',null]);
 }
 assert.deepEqual(await observeDynamicNativeStatic(req(language,f.source,tool)),r);
 const rejected=await observeDynamicNativeStatic(req(language,f.negative,tool));
 assert.equal(rejected.status,'NATIVE_REJECTED',JSON.stringify(rejected));
 assert.equal((await observeDynamicNativeStatic(req(language,f.outside,tool))).reason,'SOURCE_ADMISSION_REJECTED');
 assert.equal((await observeDynamicNativeStatic({...req(language,f.source,tool),expectedToolchainSha256:'b'.repeat(64)})).reason,'TOOLCHAIN_MISMATCH');
});

test('native dynamic literal/signature evidence advances only exact scoped language requirements',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const e=row.evidence.find(p=>p.profileId==='submitted-dynamic-native-static');
  assert.equal(Boolean(e),Object.hasOwn(fixtures,l.id)&&(l.id==='matlab'?['LANG-06','LANG-21']:['LANG-05','LANG-06','LANG-21']).includes(row.id));
  if(e){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(e.qualification,'PARTIAL');}
 }
});

test('actual GNU Octave native classes and dimensions match fixed trusted scalar oracle and reject a wrong oracle',{skip:!enabled.matlab},async()=>{
 const pin=await registerDynamicNativeStaticToolchain({language:'matlab'});const input={fixtureId:'scalar-types-v1',revisionSha256,expectedToolchainSha256:pin.toolchainSha256};
 const r=await observeFixedOctaveTypeFixture(input);assert.equal(r.status,'FIXED_TYPE_ORACLE_MATCHED',JSON.stringify(r));assert.equal(r.executedTrustedFixture,true);assert.equal(r.executed,true);assert.equal(r.executedCustomerSource,false);
 assert.deepEqual(r.observation.observations.map(x=>x.nativeType),['double','int32','single','logical','char','double']);
 assert.deepEqual(await observeFixedOctaveTypeFixture(input),r);
 const wrong=await observeFixedOctaveTypeFixture({...input,fixtureId:'wrong-oracle-v1'});assert.equal(wrong.status,'FIXED_TYPE_ORACLE_MISMATCH');
 assert.deepEqual(wrong.observation,r.observation);assert.notEqual(wrong.scope.oracleSha256,r.scope.oracleSha256);
 assert.equal((await observeFixedOctaveTypeFixture({...input,source:'system(\"x\")'})).reason,'INVALID_FIXED_FIXTURE');
});

test('fixed native Octave runtime type evidence advances scoped MATLAB-compatible type and reporting rows only',()=>{for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(p=>p.profileId==='registered-octave-native-types');assert.equal(Boolean(e),l.id==='matlab'&&['LANG-05','LANG-21'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}});
