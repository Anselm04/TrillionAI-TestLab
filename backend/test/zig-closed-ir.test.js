import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerZigClosedToolchain,observeClosedZigIr} from '../src/zig-closed-ir.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const digest=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const request=(source,pin)=>({path:'fixture.zig',source,sourceSha256:digest(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('actual pinned Zig LLVM IR attributes submitted function types, locals and direct symbol calls',{skip:!process.env.TESTLAB_ZIG_BIN},async()=>{
 const pin=await registerZigClosedToolchain();
 const source='noinline fn twice(x: i32) i32 { return x + x; }\nexport fn run(x: i32) i32 { const local: i32 = twice(x); return local; }\nexport fn widen(x: i64) i64 { return x + 1; }\n';
 const r=await observeClosedZigIr(request(source,pin));
 assert.equal(r.status,'IR_OBSERVED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);
 const byName=new Map(r.observation.functions.map(f=>[f.name,f]));
 assert.equal(byName.get('twice').returnType,'i32');assert.equal(byName.get('widen').returnType,'i64');
 assert.equal(r.observation.calls.length,1);
 const call=r.observation.calls[0];assert.equal(call.caller,'run');assert.equal(call.target,'twice');assert.equal(call.returnType,'i32');
 assert.deepEqual(call.parameterTypes,['i32']);
 assert.equal(call.line,2);assert.ok(call.column>0);
 assert.ok(r.observation.locals.some(l=>l.function==='run'&&l.name==='local'&&l.type==='i32'));
 assert.match(r.normalizedIrSha256,/^[a-f0-9]{64}$/);
 assert.deepEqual(await observeClosedZigIr(request(source,pin)),r);
});
test('native Zig rejects mismatched type; closed grammar refuses compiler-time and external mechanisms',{skip:!process.env.TESTLAB_ZIG_BIN},async()=>{
 const pin=await registerZigClosedToolchain();
 const bad='export fn bad(x: i64) i32 { return x; }';
 const rejected=await observeClosedZigIr(request(bad,pin));
 assert.equal(rejected.status,'COMPILER_REJECTED',JSON.stringify(rejected));assert.ok(rejected.diagnostics.length);
 for(const source of ['export fn run(x: i32) i32 { return @import("foo").f(x); }','comptime { @compileError("bad"); }','export fn bad(x: i32) i32 { return missing(x); }']){
  assert.equal((await observeClosedZigIr(request(source,pin))).reason,'SOURCE_ADMISSION_REJECTED');
 }
 const wrong=request('export fn run(x: i32) i32 { return x; }',pin);wrong.sourceSha256='b'.repeat(64);
 assert.equal((await observeClosedZigIr(wrong)).reason,'INVALID_SOURCE_REQUEST');
});

test('native Zig compiler IR adds scoped typed binding and reporting evidence only to Zig',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const p=row.evidence.find(e=>e.profileId==='submitted-zig-native-closed-ir');
  assert.equal(Boolean(p),l.id==='zig'&&['LANG-05','LANG-06','LANG-21'].includes(row.id));
  if(p){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(p.qualification,'PARTIAL');}
 }
});
