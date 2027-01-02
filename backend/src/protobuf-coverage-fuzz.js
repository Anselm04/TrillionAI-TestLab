import {Session} from 'node:inspector';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {readFile} from 'node:fs/promises';
import {observeFixedProtobufFieldFlow} from './protobuf-wire-dataflow.js';
const require=createRequire(import.meta.url),protobuf=require('protobufjs');
const hash=x=>createHash('sha256').update(x).digest('hex');
const url=new URL('./protobuf-wire-dataflow.js',import.meta.url);
const schema='syntax = "proto3"; package lab; message Account { uint32 id = 1; string name = 2; bool active = 3; repeated string tags = 4; int32 delta = 5; }';
const fixtures=['08071203616e6e18012201782201792807','08ac021203626f62180122017a280b','80','080708071203616e6e18012201782201792807','0887001203616e6e18012201782201792807','080712ff','08071203616e6e18022201782201792807','08071203616e6e18012201782201793007','08071201ff18012201782807','08071203efbbbf18012201782201792807','08071204f09fa7aa18012201782807','08071203616e6e180122017822017928ffffffff0f','08071203616e6e180122017822017928ffffffffffffffffff01'];
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const block=reason=>({status:'BLOCKED',reason,...flags});
function mutate(input,next){
 const a=Array.from(input),mode=next()%5,i=next()%Math.max(1,a.length),byte=next()%256;
 if(mode===0&&a.length)a[i]^=1<<(next()%8);
 else if(mode===1&&a.length)a.splice(i,1);
 else if(mode===2&&a.length<128)a.splice(i,0,byte);
 else if(mode===3&&a.length)a[i]=[0,1,2,0x7f,0x80,0xff][next()%6];
 else if(a.length<128)a.push(byte);
 return Buffer.from(a);
}
const canonical=message=>({id:message.id,name:message.name,active:message.active,tags:[...message.tags],delta:message.delta});
function independent(type,wire){
 try{return {status:'DECODED',value:canonical(type.toObject(type.decode(wire),{defaults:true,arrays:true}))};}
 catch{return {status:'DECODER_REJECTED'};}
}
function verifyFlow(report,wire,reference){
 if(reference.status!=='DECODED'||report.bytes!==wire.length||report.wireSha256!==hash(wire))return false;
 const fields=report.fields,raw=name=>fields.find(f=>f.field===name)?.rawValue,actual={id:raw('id'),name:raw('name'),active:raw('active')===1,tags:fields.filter(f=>f.field==='tags').map(f=>f.rawValue),delta:raw('delta')|0};
 return JSON.stringify(actual)===JSON.stringify(reference.value)&&fields.every((f,i)=>f.startByte===(i?fields[i-1].endByte:0)&&f.startByte<f.tagEndByte&&f.tagEndByte<=f.payloadStartByte&&f.payloadStartByte<=f.endByte&&f.endByte<=wire.length&&f.payloadSha256===hash(wire.subarray(f.payloadStartByte,f.endByte)))&&fields.at(-1)?.endByte===wire.length;
}
// Actual V8 precise block coverage steers a fixed bounded synthetic
// mutation campaign. No customer code, schema or byte input is accepted.
export async function runFixedProtobufCoverageFuzz(input={}){
 if(!input||Object.keys(input).some(k=>!['seed','maxCases','signal'].includes(k))||!Number.isSafeInteger(input.seed)||input.seed<1||input.seed>0xffffffff||
 !Number.isSafeInteger(input.maxCases)||input.maxCases<fixtures.length||input.maxCases>256||input.signal?.aborted)return block('UNREGISTERED_FUZZ_CONFIGURATION');
 const {seed,maxCases,signal}=input;let state=seed>>>0;
 const next=()=>{state^=state<<13;state^=state>>>17;state^=state<<5;return state>>>0;};
 const session=new Session(),post=(method,params={})=>new Promise((resolve,reject)=>session.post(method,params,(e,r)=>e?reject(e):resolve(r)));
 const corpus=[],covered=new Set(),observations=[],seen=new Set();
 let accepted=0,rejected=0,referenceRejected=0,outsideProfile=0,mismatch=0,coverageAdditions=0;
 try{
  if(require('protobufjs/package.json').version!=='8.8.1')return block('REFERENCE_UNREGISTERED');
  const type=protobuf.parse(schema,{keepCase:true}).root.lookupType('lab.Account');
  session.connect();await post('Profiler.enable');await post('Profiler.startPreciseCoverage',{callCount:true,detailed:true});
  for(let i=0;i<maxCases;i++){
   if(signal?.aborted)return block('CANCELLED');
   let wire;
   if(i<fixtures.length)wire=Buffer.from(fixtures[i],'hex');
   else{
    let attempts=0;do{wire=mutate(corpus[next()%corpus.length],next);}while(seen.has(hash(wire))&&++attempts<32);
    if(seen.has(hash(wire)))continue;
   }
   const wireSha256=hash(wire);seen.add(wireSha256);
   const report=observeFixedProtobufFieldFlow(wire);
   const result=await post('Profiler.takePreciseCoverage'),script=result.result.find(s=>s.url===url.href);
   if(!script)return block('COVERAGE_UNAVAILABLE');
   const reached=new Set(script.functions.flatMap(f=>f.ranges.filter(r=>r.count>0).map(r=>f.functionName+':'+r.startOffset+':'+r.endOffset)));
   const added=[...reached].filter(k=>!covered.has(k));
   if(added.length||corpus.length===0){corpus.push(wire);for(const k of added)covered.add(k);coverageAdditions++;}
   const reference=independent(type,wire);
   let status;
   if(report.status==='FIELD_FLOW_OBSERVED'){
    accepted++;status=verifyFlow(report,wire,reference)?'ACCEPTED_REFERENCE_MATCHED':'ACCEPTED_REFERENCE_MISMATCH';
    if(status.endsWith('MISMATCH'))mismatch++;
   }else{
    rejected++;
    if(reference.status==='DECODER_REJECTED'){referenceRejected++;status='BOTH_REJECTED';}
    else{outsideProfile++;status='REFERENCE_DECODED_OUTSIDE_BOUNDED_PROFILE';}
   }
   observations.push({wireSha256,bytes:wire.length,status,coverageGain:added.length});
  }
  if(covered.size<=10||coverageAdditions<2||observations.length<fixtures.length||!accepted||!rejected)return block('INSUFFICIENT_OBSERVED_COVERAGE');
  return {status:mismatch?'FUZZ_REFERENCE_MISMATCH':'FIXED_FUZZ_CAMPAIGN_MATCHED',seed,maxCases,cases:observations.length,accepted,rejected,referenceRejected,outsideProfile,mismatch,coverageAdditions,coveredRanges:covered.size,
   corpusCount:corpus.length,scope:{sourceSha256:hash(await readFile(url)),schemaSha256:hash(schema),node:process.version,v8:process.versions.v8,reference:'protobufjs@8.8.1'},observations,...flags};
 }catch{return block('FUZZ_OBSERVATION_UNCONFIRMED');}
 finally{try{await post('Profiler.stopPreciseCoverage');await post('Profiler.disable');}catch{}session.disconnect();}
}
