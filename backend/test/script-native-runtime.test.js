import assert from 'node:assert/strict';
import {test} from 'node:test';
import {registerScriptNativeToolchain, observeRegisteredScriptNative} from '../src/script-native-runtime.js';
import {executeRegisteredScriptModel} from '../src/scripting-language-frontends.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const sha = 'a'.repeat(64), wrong = 'b'.repeat(64);
const input = {runtime:'lua', fixtureId:'lua-add', revisionSha256:sha, expectedToolchainSha256:wrong};

test('registered script runtime refuses caller source, command, arguments, oracles, and cross-language fixtures', async () => {
  for (const extra of [{source:'print(1)'},{binary:'/usr/bin/true'},{args:['x']},{expected:10},{fixtureId:'__proto__'},{revisionSha256:1},{fixtureId:{}}]) {
    const result = await observeRegisteredScriptNative({...input,...extra});
    assert.equal(result.reason,'UNREGISTERED_INPUT');
    assert.equal(result.invoked,false);
  }
  assert.equal((await observeRegisteredScriptNative({...input,runtime:'ruby'})).reason,'RUNTIME_LANGUAGE_MISMATCH');
  assert.equal((await observeRegisteredScriptNative({...input,signal:AbortSignal.abort()})).reason,'CANCELLED');
  await assert.rejects(registerScriptNativeToolchain({runtime:'constructor'}),/Unregistered/);
});

async function nativeCases(language,runtime) {
  const pin=await registerScriptNativeToolchain({runtime});
  assert.match(pin.toolchainSha256,/^[a-f0-9]{64}$/);
  assert.match(pin.binarySha256,/^[a-f0-9]{64}$/);
  assert.ok(pin.version);
  const request={runtime,fixtureId:language+'-add',revisionSha256:sha,expectedToolchainSha256:pin.toolchainSha256};
  const [a,b,zero,negative,comparison,logical] = await Promise.all([
    observeRegisteredScriptNative(request), observeRegisteredScriptNative(request),
    observeRegisteredScriptNative({...request,fixtureId:language+'-zero-branch'}),
    observeRegisteredScriptNative({...request,fixtureId:language+'-wrong-oracle'}),
    observeRegisteredScriptNative({...request,fixtureId:language+'-comparison-false'}),
    observeRegisteredScriptNative({...request,fixtureId:language+'-zero-or'}),
  ]);
  assert.deepEqual(a,b);
  assert.equal(a.status,'FIXTURE_MATCHED',JSON.stringify(a));
  assert.equal(a.observed,10);
  assert.equal(a.resultType,'INTEGER');
  assert.equal(a.executed,true);
  assert.equal(a.executedCustomerSource,false);
  assert.equal(a.productionReady,false);
  assert.equal(a.scope.revisionSha256,sha);
  assert.equal(a.scope.toolchainSha256,pin.toolchainSha256);
  assert.equal(zero.status,'FIXTURE_MATCHED',JSON.stringify(zero));
  assert.equal(zero.observed,language==='php'?0:1);
  assert.notEqual(a.scope.sourceSha256,zero.scope.sourceSha256);
  for(const observed of [zero,comparison,logical]){
    assert.equal(observed.status,'FIXTURE_MATCHED',JSON.stringify(observed));
    const model=executeRegisteredScriptModel(observed.fixtureId);
    assert.equal(model.matched,true);
    assert.equal(model.observed,observed.observed);
    assert.equal(model.sourceSha256,observed.scope.sourceSha256);
    assert.equal(model.invocationSha256,observed.scope.invocationSha256);
    assert.equal(model.nativeExecution,'NOT_PERFORMED');
  }
  assert.equal(comparison.observed,0);
  assert.equal(logical.observed,language==='php'?1:0);
  assert.equal(negative.status,'FIXTURE_MISMATCHED',JSON.stringify(negative));
  assert.equal(negative.observed,10);
  assert.equal(negative.expected,11);
  assert.equal(negative.outputSha256,a.outputSha256);
  assert.equal(negative.scope.executableFixtureSha256,a.scope.executableFixtureSha256);
  assert.notEqual(negative.scope.configurationSha256,a.scope.configurationSha256);
  const unpinned=await observeRegisteredScriptNative({...request,expectedToolchainSha256:wrong});
  assert.equal(unpinned.reason,'TOOLCHAIN_MISMATCH');
  assert.equal(unpinned.invoked,false);
}

for (const language of ['php','ruby','lua']) test('actual '+language+' CLI fixed runtime execution, zero truthiness and wrong oracle', {skip:process.env.TESTLAB_SCRIPT_INTERPRETERS!=='1'},()=>nativeCases(language,language));
test('actual LuaTeX embedded Lua fixture separately labeled; not a standalone Lua qualification', {skip:process.env.TESTLAB_EMBEDDED_LUA!=='1'},async()=>{
  await nativeCases('lua','lua-embedded-tex');
  assert.equal((await registerScriptNativeToolchain({runtime:'lua-embedded-tex'})).family,'LUATEX_EMBEDDED_LUA');
});

test('requirement trace adds scoped runtime evidence without full language closure',()=>{
  for (const languageId of ['php','ruby','lua']) {
    const {languages}=languageRequirementTrace({languageId});
    for (const id of ['LANG-04','LANG-16','LANG-39','LANG-47']) {
      const row=languages[0].requirements.find(r=>r.id===id);
      assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
      assert.ok(row.evidence.some(e=>e.profileId==='registered-script-native-runtime'&&e.qualification==='FIXTURE_QUALIFIED'));
    }
    assert.ok(languages[0].requirements.find(r=>r.id==='LANG-04').evidence.some(e=>e.profileId==='script-interpreter-observation'));
    assert.equal(languages[0].customerRunStatus,'NOT_EXECUTED');
  }
});
