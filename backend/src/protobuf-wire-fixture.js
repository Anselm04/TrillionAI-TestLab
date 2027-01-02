import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {readFileSync} from 'node:fs';
import {analyzeProtobufSchema} from './protobuf-schema-analysis.js';
const require=createRequire(import.meta.url);
const digest=value=>createHash('sha256').update(value).digest('hex');
const sha=/^[a-f0-9]{64}$/;
const schema='syntax = "proto3"; package lab; message Account { uint32 id = 1; string name = 2; bool active = 3; repeated string tags = 4; }';
// These wire bytes come from the declared field numbers, wire types and
// lengths, not from the encoder under test. Only registered local data.
const fixtures=Object.freeze({
 positive:{value:{id:7,name:'ann',active:true,tags:['x','y']},wire:'08071203616e6e1801220178220179'},
 alternate:{value:{id:300,name:'bob',active:false,tags:['z']},wire:'08ac021203626f6222017a'},
 'wrong-oracle':{value:{id:7,name:'ann',active:true,tags:['x','y']},wire:'08081203616e6e1801220178220179'},
 'invalid-value':{value:{id:'invalid',name:'ann',active:true,tags:[]},invalidValue:true},
 'invalid-wire':{invalidWire:'80'}
});
export function observeRegisteredProtobufWire({fixtureId,revisionSha256,...extra}={}){
 if(Object.keys(extra).length||typeof fixtureId!=='string'||!Object.hasOwn(fixtures,fixtureId)||typeof revisionSha256!=='string'||!sha.test(revisionSha256))return {status:'BLOCKED',reason:'UNREGISTERED_INPUT',executed:false,productionReady:false,deploymentAuthorized:false};
 const fixture=fixtures[fixtureId],protobuf=require('protobufjs');
 const version=require('protobufjs/package.json').version;
 if(version!=='8.8.1')return {status:'BLOCKED',reason:'TOOLCHAIN_VERSION_MISMATCH',executed:false,productionReady:false,deploymentAuthorized:false};
 const analysis=analyzeProtobufSchema('fixture.proto',schema);
 if(analysis.status!=='PARSED'||analysis.imports.length)return {status:'BLOCKED',reason:'PROTECTED_SCHEMA_UNAVAILABLE',executed:false,productionReady:false,deploymentAuthorized:false};
 const root=protobuf.parse(schema,{keepCase:true}).root.resolveAll(),type=root.lookupType('lab.Account');
 const scope={revisionSha256,schemaSha256:digest(schema),fixtureSha256:digest(JSON.stringify(fixture)),engine:'protobufjs@'+version,engineSha256:digest(readFileSync(require.resolve('protobufjs'))),lockSha256:digest(readFileSync(new URL('../package-lock.json',import.meta.url)))};
 const base={scope,fixtureId,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
 if(fixture.invalidValue)return {...base,status:type.verify(fixture.value)?'VALUE_REJECTED':'INVALID_VALUE_ACCEPTED',executed:false};
 if(fixture.invalidWire){
  try{type.decode(Buffer.from(fixture.invalidWire,'hex'));return {...base,status:'MALFORMED_WIRE_ACCEPTED',executed:true};}
  catch{return {...base,status:'MALFORMED_WIRE_REJECTED',executed:false};}
 }
 if(type.verify(fixture.value))return {...base,status:'BLOCKED',reason:'VALUE_UNCONFIRMED',executed:false};
 const wire=Buffer.from(type.encode(type.create(fixture.value)).finish());
 const decoded=type.toObject(type.decode(wire),{defaults:true,arrays:true});
 const canonical={id:decoded.id,name:decoded.name,active:decoded.active,tags:decoded.tags};
 // Decode the independently specified wire too; a shared wrong result is
 // not enough to pass the exact independent byte and value oracle.
 const independent=type.toObject(type.decode(Buffer.from(fixture.wire,'hex')),{defaults:true,arrays:true});
 const oracle={id:independent.id,name:independent.name,active:independent.active,tags:independent.tags};
 const matched=wire.toString('hex')===fixture.wire&&JSON.stringify(canonical)===JSON.stringify(fixture.value)&&JSON.stringify(oracle)===JSON.stringify(fixture.value);
 return {...base,status:matched?'FIXTURE_MATCHED':'FIXTURE_MISMATCHED',executed:true,wireSha256:digest(wire),oracleWireSha256:digest(Buffer.from(fixture.wire,'hex')),observed:canonical,expected:fixture.value,
  limitations:['Fixed scalar and repeated-field wire fixture only','No external service calls, arbitrary schema execution or general protocol compatibility qualification']};
}
