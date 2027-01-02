import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerNativeObjectToolchain,observeRegisteredNativeBindings} from '../src/native-object-replay.js';
import {decodeNativeBindingDump} from '../src/native-compiler-binding-evidence.js';
const digest=value=>createHash('sha256').update(value).digest('hex');
const revisionSha256=digest('native-binding-fixture');
const enabled=process.env.TESTLAB_SYSTEMS_COMPILERS==='1';

test('compiler binding observation refuses unregistered input and cancellation without invoking compiler',async()=>{
 const input={language:'c',fixtureId:'direct-call',revisionSha256,expectedToolchainSha256:digest('wrong')};
 for(const altered of [{...input,source:'int injected;'}, {...input,language:'__proto__'},{...input,fixtureId:'constructor'},{...input,revisionSha256:1}]){
  const result=await observeRegisteredNativeBindings(altered);
  assert.equal(result.reason,'UNREGISTERED_BINDING_INPUT');assert.equal(result.compilerInvoked,false);
 }
 const cancelled=await observeRegisteredNativeBindings({...input,signal:AbortSignal.abort()});
 assert.equal(cancelled.reason,'CANCELLED');assert.equal(cancelled.compilerInvoked,false);
});
test('malformed, duplicate, unresolved and over-budget tree records fail closed',()=>{
 for(const dump of ['', 'unrecognized', ';; Function run (null)\n@1 bind_expr type: @9\n@1 integer_type name: @2\n',';; Function run (null)\n@1 function_decl name: @9 type: @2 srcp: fixture.c:1\n','x'.repeat(1024*1024+1)]){
  assert.throws(()=>decodeNativeBindingDump(Buffer.from(dump),'fixture.c'));
 }
});
test('real C compiler resolves scalar declarations and direct call target; replays normalized evidence', {skip:!enabled},async()=>{
 const toolchain=await registerNativeObjectToolchain('c');
 const input={language:'c',fixtureId:'direct-call',revisionSha256,expectedToolchainSha256:toolchain.toolchainSha256};
 const [a,b]=await Promise.all([observeRegisteredNativeBindings(input),observeRegisteredNativeBindings(input)]);
 assert.equal(a.status,'BINDINGS_OBSERVED',JSON.stringify(a));assert.equal(b.status,'BINDINGS_OBSERVED');
 assert.deepEqual(a,b);assert.equal(a.executed,false);assert.equal(a.productionReady,false);
 assert.deepEqual(a.bindings.functions,[{name:'choose',line:1,returns:'int',parameters:['int']},{name:'run',line:2,returns:'int',parameters:['int']}]);
 assert.deepEqual(a.bindings.calls,[{caller:a.bindings.functions[1],target:a.bindings.functions[0],resultType:'int'}]);
 assert.deepEqual(a.bindings.declarations,[{functionLine:1,kind:'parameter',name:'value',line:1,type:'int'},{functionLine:2,kind:'parameter',name:'input',line:2,type:'int'},{functionLine:2,kind:'local',name:'selected',line:2,type:'int'}]);
 assert.equal(a.bindingsSha256,digest(JSON.stringify(a.bindings)));
 const rejected=await observeRegisteredNativeBindings({...input,fixtureId:'invalid-type'});
 assert.equal(rejected.status,'COMPILER_REJECTED');assert.equal(rejected.bindings,undefined);
 const wrong=await observeRegisteredNativeBindings({...input,expectedToolchainSha256:digest('wrong')});
 assert.equal(wrong.reason,'TOOLCHAIN_MISMATCH');assert.equal(wrong.compilerInvoked,false);
});
test('real C++ overload binding changes with argument type, not only function name', {skip:!enabled},async()=>{
 const toolchain=await registerNativeObjectToolchain('cpp');
 const input={language:'cpp',fixtureId:'overload-long',revisionSha256,expectedToolchainSha256:toolchain.toolchainSha256};
 const [a,b,c]=await Promise.all([observeRegisteredNativeBindings(input),observeRegisteredNativeBindings(input),observeRegisteredNativeBindings({...input,fixtureId:'overload-int'})]);
 for(const item of [a,b,c])assert.equal(item.status,'BINDINGS_OBSERVED',JSON.stringify(item));
 assert.deepEqual(a,b);assert.equal(a.bindings.calls.length,1);assert.equal(c.bindings.calls.length,1);
 assert.deepEqual(a.bindings.calls[0].target,{name:'choose',line:2,returns:'long int',parameters:['long int']});
 assert.deepEqual(c.bindings.calls[0].target,{name:'choose',line:1,returns:'int',parameters:['int']});
 assert.equal(a.bindings.declarations.find(d=>d.name==='selected').type,'long int');
 assert.equal(c.bindings.declarations.find(d=>d.name==='selected').type,'int');
 assert.notEqual(a.bindingsSha256,c.bindingsSha256);assert.notEqual(a.scope.sourceSha256,c.scope.sourceSha256);
 assert.equal((await observeRegisteredNativeBindings({...input,fixtureId:'invalid-type'})).status,'COMPILER_REJECTED');
});
