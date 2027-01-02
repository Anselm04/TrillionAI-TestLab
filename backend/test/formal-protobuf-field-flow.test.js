import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {fixedProtobufFieldFlowModel,fixedProtobufFlowMutations} from '../src/formal-protobuf-field-flow.js';
import {observeFixedProtobufFieldFlow} from '../src/protobuf-wire-dataflow.js';
import {checkReachability,normalizeFormalModel} from '../src/formal-model.js';
import {checkFormalTransitionWitnesses} from '../src/formal-transition-witnesses.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';
import {TLC_SHA256} from '../src/tlc-formal-verification.js';
const hash=v=>createHash('sha256').update(v).digest('hex');
const revision=hash(JSON.stringify(['protobuf-wire-dataflow.js','formal-protobuf-field-flow.js'].map(p=>[p,hash(readFileSync(new URL('../src/'+p,import.meta.url)))])));
const standard='08071203616e6e18012201782201792807',alternate='08ac021203626f62180122017a280b';
const samples={valid:standard,alternate,duplicate:'080708071203616e6e18012201782201792807',truncated:'080712ff',overlong:'0887001203616e6e18012201782201792807',unknownField:'08071203616e6e18012201782201793007',wrongOracle:'08071203616e6e18012201782201792808'};
const empty=()=>({accepted:false,complete:false,ordered:false,oracleMatches:false,qualified:false});
function observe(action){
 if(action==='reset'||action===null)return empty();
 const data=Buffer.from(samples[action],'hex'),report=observeFixedProtobufFieldFlow(data);
 if(report.status!=='FIELD_FLOW_OBSERVED')return empty();
 const rows=report.fields,accepted=true,complete=[1,2,3,4,5].every(n=>rows.some(r=>r.fieldNumber===n));
 const ordered=rows.every((r,i)=>r.startByte===(i?rows[i-1].endByte:0)&&r.startByte<r.tagEndByte&&r.tagEndByte<=r.payloadStartByte&&r.payloadStartByte<r.endByte&&r.endByte<=data.length)&&rows.at(-1).endByte===data.length;
 const expected=action==='alternate'?[300,'bob',1,'z',11]:[7,'ann',1,'x','y',7],oracleMatches=JSON.stringify(rows.map(r=>r.rawValue))===JSON.stringify(expected);
 return {accepted,complete,ordered,oracleMatches,qualified:accepted&&complete&&ordered&&oracleMatches};
}
const projection={id:'fixed-protobuf-field-flow-actual-decoder',definitionSha256:hash(readFileSync(new URL(import.meta.url))),maxTransitions:64,async observe({trace,action,revisionSha256}){
 assert.equal(revisionSha256,revision);let state=observe(null);assert.deepEqual(state,trace[0].state);
 for(const step of trace.slice(1)){state=observe(step.action);assert.deepEqual(state,step.state);}
 return {before:state,enabled:true,state:observe(action)};
}};
test('finite protobuf flow property matches actual byte decoder across every bounded transition',async()=>{
 const model=normalizeFormalModel(fixedProtobufFieldFlowModel(revision));
 const result=await checkFormalTransitionWitnesses(model,projection);assert.equal(result.checked?.status,'FIXED_POINT',JSON.stringify(result));assert.equal(result.implementation.transitionsChecked,24);
 for(const mutation of fixedProtobufFlowMutations){const altered=normalizeFormalModel(fixedProtobufFieldFlowModel(revision,mutation));assert.equal(checkReachability(altered).status,'COUNTEREXAMPLE');assert.equal((await checkFormalTransitionWitnesses(altered,projection)).reason,'IMPLEMENTATION_TRANSITION_MISMATCH');}
});
for(const config of [
 {kind:'z3',library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION},
 {kind:'tlc',library:process.env.TESTLAB_TLC_LIBRARY,java:process.env.TESTLAB_TLC_JAVA,librarySha256:TLC_SHA256,version:'1.7.4'}
])test(config.kind+' proves fixed protobuf field flow within stated assumptions and rejects three faulty policies',{skip:!config.library},async()=>{
 const result=await createRegisteredFormalVerifier(config,projection).evaluate(fixedProtobufFieldFlowModel(revision));assert.equal(result.status,'PROVEN_WITHIN_STATED_ASSUMPTIONS',JSON.stringify(result));assert.equal(result.implementation.transitionsChecked,24);
 for(const mutation of fixedProtobufFlowMutations)assert.equal((await createRegisteredFormalVerifier(config).evaluate(fixedProtobufFieldFlowModel(revision,mutation))).status,'DISPROVEN_WITH_COUNTEREXAMPLE');
});
