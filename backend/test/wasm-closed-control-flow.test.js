import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerWasmControlFlow,observeClosedWasmControlFlow} from '../src/wasm-closed-control-flow.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const source=`(module
  (func (export "probe") (param i32) (result i32)
    block
      loop
        local.get 0
        i32.eqz
        br_if 1
        local.get 0
        i32.const 1
        i32.sub
        local.set 0
        br 0
      end
    end
    local.get 0
    if (result i32)
      i32.const 1
    else
      i32.const 0
    end
  ))
`;
const req=(source,pin)=>({source,path:'fixture.wat',sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('actual WABT/V8-validated structured WebAssembly binary resolves block loop and if branch edges without execution',async()=>{
 const pin=await registerWasmControlFlow(),r=await observeClosedWasmControlFlow(req(source,pin));assert.equal(r.status,'CONTROL_FLOW_OBSERVED',JSON.stringify(r));assert.equal(r.instantiated,false);
 const o=r.observation,find=op=>o.instructions.find(x=>x.op===op),frames=o.controlFrames;
 const loop=frames.find(f=>f.kind==='loop'),block=frames.find(f=>f.kind==='block'),iff=frames.find(f=>f.kind==='if'),next=offset=>o.instructions.find(x=>x.startByte>offset)?.startByte??o.exitByte;
 assert.equal(o.edges.find(e=>e.fromByte===find('br').startByte&&e.kind==='BRANCH').toByte,next(loop.startByte));
 assert.equal(o.edges.find(e=>e.fromByte===find('br_if').startByte&&e.kind==='BRANCH_TAKEN').toByte,next(block.endByte));
 assert.equal(o.edges.find(e=>e.fromByte===find('if').startByte&&e.kind==='IF_FALSE').toByte,next(iff.elseByte));
 assert.ok(o.instructions.every(x=>x.endByte>x.startByte));
 assert.equal(source.slice(find('br').sourceRange.startByte,find('br').sourceRange.endByte),'br 0');
 assert.deepEqual(await observeClosedWasmControlFlow(req(source,pin)),r);
});
test('native validator rejects out-of-scope branch and stack mismatch; foreign instructions and imports refused',async()=>{
 const pin=await registerWasmControlFlow();
 for(const s of [source.replace('br 0','br 9'),source.replace('i32.sub','i32.add\n        i32.add')]){
  const r=await observeClosedWasmControlFlow(req(s,pin));assert.equal(r.status,'NATIVE_VALIDATION_REJECTED',JSON.stringify(r));assert.ok(r.diagnostics.length);
 }
 for(const s of [source.replace('local.get 0','call 0'),source.replace('(module','(module\n  (import "x" "f" (func))')]){
  assert.equal((await observeClosedWasmControlFlow(req(s,pin))).reason,'SOURCE_ADMISSION_REJECTED');
 }
});


test('native structured Wasm control-flow evidence only advances its scoped flow/reporting rows',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const e=row.evidence.find(p=>p.profileId==='submitted-wasm-native-control-flow');
  assert.equal(Boolean(e),l.id==='webassembly'&&['LANG-07','LANG-21'].includes(row.id));
  if(e){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(e.qualification,'PARTIAL');}
 }
});
