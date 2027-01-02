import {test} from 'node:test';
import assert from 'node:assert/strict';
import {observeFixedProtobufFieldFlow} from '../src/protobuf-wire-dataflow.js';
test('fixed protobuf wire field flow preserves actual tags, lengths, scalar and repeated payload spans',()=>{
 const input=Buffer.from('08071203616e6e18012201782201792807','hex'),r=observeFixedProtobufFieldFlow(input);
 assert.equal(r.status,'FIELD_FLOW_OBSERVED');assert.equal(r.bytes,input.length);
 assert.deepEqual(r.fields.map(x=>[x.field,x.occurrence,x.startByte,x.tagEndByte,x.payloadStartByte,x.endByte,x.rawValue]),[
  ['id',0,0,1,1,2,7],['name',0,2,3,4,7,'ann'],['active',0,7,8,8,9,1],['tags',0,9,10,11,12,'x'],['tags',1,12,13,14,15,'y'],['delta',0,15,16,16,17,7]
 ]);
 assert.equal(observeFixedProtobufFieldFlow(Buffer.from('08071203616e6e1801220178220179280e','hex')).fields.at(-1).rawValue,14);
 assert.equal(observeFixedProtobufFieldFlow(Buffer.from('08071203efbbbf18012201782201792807','hex')).fields[1].rawValue,'\uFEFF');
 assert.equal(observeFixedProtobufFieldFlow(Buffer.from('08071203616e6e180122017822017928ffffffff0f','hex')).status,'FIELD_FLOW_REJECTED');
 for(const wire of ['80','080708071203616e6e18012201782201792807','0887001203616e6e18012201782201792807','080712ff','08071203616e6e18022201782201792807','08071203616e6e18012201782201793007','08071203616e6e1801220178220179','08071201ff18012201782807']){
  assert.equal(observeFixedProtobufFieldFlow(Buffer.from(wire,'hex')).status,'FIELD_FLOW_REJECTED',wire);
 }
});

import {languageRequirementTrace} from '../src/language-requirement-trace.js';
test('exact trace records fixed data-flow only for protobuf and catalog registration for all 47',()=>{
 for(const l of languageRequirementTrace().languages){
  const formal=l.requirements.find(r=>r.id==='LANG-17'),flow=l.requirements.find(r=>r.id==='LANG-07'),adapter=l.requirements.find(r=>r.id==='LANG-19');
  assert.equal(Boolean(flow.evidence.some(e=>e.profileId==='registered-protobuf-fixed-wire-dataflow')),l.id==='protobuf');
  assert.equal(Boolean(formal.evidence.some(e=>e.profileId==='registered-protobuf-formal-field-flow')),l.id==='protobuf');
  if(l.id==='protobuf'){assert.equal(flow.status,'PARTIALLY_IMPLEMENTED');assert.equal(formal.status,'PARTIALLY_IMPLEMENTED');}
  assert.equal(adapter.status,'PARTIALLY_IMPLEMENTED');assert.ok(adapter.evidence.some(e=>e.profileId==='governed-fixed-adapter-registration'));
 }
});
