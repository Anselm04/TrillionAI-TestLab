import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerJavaBindingToolchain,observeRegisteredJavaBindings} from '../src/java-compiler-bindings.js';
const digest=value=>createHash('sha256').update(value).digest('hex');
const enabled=process.env.TESTLAB_SYSTEMS_COMPILERS==='1'||process.env.TESTLAB_JAVA_BINDINGS==='1';
const revisionSha256=digest('java-registered-fixture');
const binary=process.env.TESTLAB_JAVA_BIN;
const input={fixtureId:'overload-int',revisionSha256,expectedToolchainSha256:digest('wrong'),binary};
test('Java binding worker refuses unknown fixtures, arbitrary source and cancelled input',async()=>{
 for(const value of [{...input,fixtureId:'constructor'},{...input,source:'class Untrusted {}'},{...input,revisionSha256:1}]){
  const result=await observeRegisteredJavaBindings(value);
  assert.equal(result.reason,'UNREGISTERED_INPUT');assert.equal(result.compilerInvoked,false);
 }
 assert.equal((await observeRegisteredJavaBindings({...input,signal:AbortSignal.abort()})).reason,'CANCELLED');
 await assert.rejects(registerJavaBindingToolchain({binary:'/usr/bin/echo'}),/Unregistered Java launcher/);
});
test('actual javac attribution resolves static overloads, declaration spans and return types; fixture never executes',{skip:!enabled},async()=>{
 const pin=await registerJavaBindingToolchain({binary});
 assert.deepEqual(pin.components.map(c=>c.role),['launcher','modules','jvm','probe']);
 assert.ok(pin.components.every(c=>/^[0-9a-f]{64}$/.test(c.sha256)));
 const enrolled={...input,expectedToolchainSha256:pin.toolchainSha256};
 const [a,b,c]=await Promise.all([
  observeRegisteredJavaBindings(enrolled),observeRegisteredJavaBindings(enrolled),
  observeRegisteredJavaBindings({...enrolled,fixtureId:'overload-long'}),
 ]);
 for(const result of [a,b,c]){assert.equal(result.status,'BINDINGS_OBSERVED',JSON.stringify(result));assert.equal(result.executed,false);assert.equal(result.productionReady,false);}
 assert.deepEqual(a,b);
 assert.equal(a.bindings.calls[0].targetStartByte,17);assert.equal(a.bindings.calls[0].signature,'(int)int');
 assert.equal(c.bindings.calls[0].targetStartByte,64);assert.equal(c.bindings.calls[0].signature,'(long)long');
 assert.equal(a.bindings.calls[0].resultType,'int');assert.equal(c.bindings.calls[0].resultType,'long');
 assert.equal(a.bindings.variables.find(v=>v.name==='selected').type,'int');assert.equal(c.bindings.variables.find(v=>v.name==='selected').type,'long');
 assert.deepEqual(a.bindings.methods.map(m=>[m.name,m.signature,m.startByte,m.endByte]),[['choose','(int)int',17,62],['choose','(long)long',64,111],['run','(int)int',113,183]]);
 assert.equal(a.bindingsSha256,digest(JSON.stringify(a.bindings)));assert.notEqual(a.bindingsSha256,c.bindingsSha256);
 assert.notEqual(a.scope.sourceSha256,c.scope.sourceSha256);
 const rejected=await observeRegisteredJavaBindings({...enrolled,fixtureId:'invalid-type'});
 assert.equal(rejected.status,'COMPILER_REJECTED',JSON.stringify(rejected));assert.equal(rejected.bindings,undefined);
 const wrong=await observeRegisteredJavaBindings(input);
 assert.equal(wrong.reason,'TOOLCHAIN_MISMATCH');assert.equal(wrong.compilerInvoked,false);
});
