import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerProtobufCrossRuntimeToolchain,observeProtobufCrossRuntime} from '../src/protobuf-cross-runtime.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const enabled=process.env.TESTLAB_PROTO_CROSS_NATIVE==='1'||process.env.TESTLAB_PROTOC_BIN;
test('actual protoc Java/Python generated implementations and protobufjs cross-decode exact independent wire, schema drift and invalid data',{skip:!enabled,timeout:300000},async()=>{
 const pin=await registerProtobufCrossRuntimeToolchain(),req={fixtureId:'compatible',revisionSha256:'a'.repeat(64),expectedToolchainSha256:pin.toolchainSha256};
 const a=await observeProtobufCrossRuntime(req);assert.equal(a.status,'CROSS_RUNTIME_WIRE_MATCHED',JSON.stringify(a));
 assert.equal(a.wires.node,a.wires.python);assert.equal(a.wires.node,a.wires.java);assert.equal(a.wires.node,a.wires.oracle);assert.equal(a.executedCustomerSource,false);
 assert.deepEqual(a.observation.fieldFlows.node,a.observation.fieldFlows.python);assert.deepEqual(a.observation.fieldFlows.node,a.observation.fieldFlows.java);assert.deepEqual(a.observation.fieldFlows.node,a.observation.fieldFlows.oracle);
 const alternate=await observeProtobufCrossRuntime({...req,fixtureId:'alternate'});assert.equal(alternate.status,'CROSS_RUNTIME_WIRE_MATCHED',JSON.stringify(alternate));
 const drift=await observeProtobufCrossRuntime({...req,fixtureId:'schema-drift'});assert.equal(drift.status,'CROSS_RUNTIME_WIRE_MISMATCH',JSON.stringify(drift));
 assert.equal(drift.observation.python.NODE,'7|ann|1|x,y|-4');assert.equal(drift.observation.java.NODE,'7|ann|1|x,y|-4');
 assert.equal(drift.observation.nodeFromPython.delta,14);assert.equal(drift.observation.nodeFromJava.delta,14);assert.equal(drift.observation.fieldFlows.node.fields.at(-1).rawValue,7);assert.equal(drift.observation.fieldFlows.python.fields.at(-1).rawValue,14);assert.equal(drift.observation.fieldFlows.java.fields.at(-1).rawValue,14);
 const wrong=await observeProtobufCrossRuntime({...req,fixtureId:'wrong-oracle'});assert.equal(wrong.status,'CROSS_RUNTIME_WIRE_MISMATCH',JSON.stringify(wrong));
 const invalid=await observeProtobufCrossRuntime({...req,fixtureId:'invalid-wire'});assert.equal(invalid.status,'MALFORMED_WIRE_REJECTED',JSON.stringify(invalid));assert.equal(invalid.observation.fieldFlowRejected,true);
 assert.equal((await observeProtobufCrossRuntime({...req,schema:'external'})).reason,'UNREGISTERED_INPUT');
 assert.deepEqual(await observeProtobufCrossRuntime(req),a);
});

test('protobuf cross-runtime wire evidence remains scoped to exact participating language criteria',()=>{for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(p=>p.profileId==='registered-protobuf-cross-runtime');assert.equal(Boolean(e),['protobuf','javascript','python','java'].includes(l.id)&&(['LANG-09','LANG-49'].includes(row.id)||(l.id==='protobuf'&&row.id==='LANG-16')));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}});
