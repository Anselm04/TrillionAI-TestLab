import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {registerWasmControlFlow} from './wasm-closed-control-flow.js';
const require=createRequire(import.meta.url),wabtFactory=require('wabt');
const sha=/^[a-f0-9]{64}$/,hash=x=>createHash('sha256').update(x).digest('hex');
const flags={executedCustomerSource:false,externalServiceCalled:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,executed:false,...flags});
// This is a fixed repository-owned module; no caller WAT, binary or JS callbacks.
const source=`(module
 (import "host" "scale" (func $scale (param i32) (result i32)))
 (import "host" "identity" (func $identity (param i64) (result i64)))
 (memory (export "memory") 1 2)
 (func (export "probe") (result i32)
  i32.const 0
  i32.const 6
  call $scale
  i64.const 9
  call $identity
  i32.wrap_i64
  i32.add
  i32.store
  i32.const 0
  i32.load)
 (func (export "grow") (result i32) i32.const 1 memory.grow)
 (func (export "read") (param i32) (result i32) local.get 0 i32.load)
)`;
const cases=Object.freeze({compatible:{result:27},'missing-import':{},'wrong-import-kind':{},'wrong-oracle':{result:28},'host-exception':{},'out-of-bounds':{}});
export async function registerWasmHostContract({signal}={}){
 if(signal?.aborted)throw Error('Wasm host registration cancelled');
 const tool=await registerWasmControlFlow(),body={schemaVersion:1,tool,sourceSha256:hash(source),casesSha256:hash(JSON.stringify(cases))};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
export async function observeWasmHostContract(input={}){
 if(!input||Object.keys(input).some(k=>!['fixtureId','revisionSha256','expectedToolchainSha256','signal'].includes(k))||typeof input.fixtureId!=='string'||!Object.hasOwn(cases,input.fixtureId)||
 typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256)||input.signal?.aborted)return blocked('UNREGISTERED_INPUT');
 const {fixtureId,revisionSha256,expectedToolchainSha256,signal}=input;
 let tool;try{tool=await registerWasmHostContract({signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 let parsed;
 try{
  const wabt=await wabtFactory();parsed=wabt.parseWat('fixed-host.wat',source);parsed.resolveNames();parsed.validate();
  const binary=Buffer.from(parsed.toBinary({canonicalize_lebs:true,write_debug_names:false}).buffer);
  if(binary.length<8||binary.length>65536||!WebAssembly.validate(binary)||signal?.aborted)return blocked('MODULE_UNCONFIRMED');
  const module=new WebAssembly.Module(binary),imports=WebAssembly.Module.imports(module),exports=WebAssembly.Module.exports(module);
  if(JSON.stringify(imports)!==JSON.stringify([{module:'host',name:'scale',kind:'function'},{module:'host',name:'identity',kind:'function'}])||
   JSON.stringify(exports)!==JSON.stringify([{name:'memory',kind:'memory'},{name:'probe',kind:'function'},{name:'grow',kind:'function'},{name:'read',kind:'function'}]))return blocked('INTERFACE_MISMATCH');
  const scope={fixtureId,revisionSha256,sourceSha256:tool.sourceSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify({fixtureId,imports,exports})),oracleSha256:hash(JSON.stringify(cases[fixtureId]))};
  const calls=[],hostError=new Error('fixed host failure');
  const host={scale:value=>{if(typeof value!=='number'||!Number.isInteger(value))throw Error('Unexpected i32 host argument');calls.push({kind:'i32',value});if(fixtureId==='host-exception')throw hostError;return value*3;},
   identity:value=>{if(typeof value!=='bigint')throw Error('Unexpected i64 host argument');calls.push({kind:'i64',value:String(value)});return value;}};
  if(fixtureId==='missing-import')delete host.identity;
  if(fixtureId==='wrong-import-kind')host.identity=7;
  let instance,status,observation,executed=false;
  try{instance=new WebAssembly.Instance(module,{host});}catch(e){if(!(e instanceof WebAssembly.LinkError)||!['missing-import','wrong-import-kind'].includes(fixtureId))return blocked('UNEXPECTED_LINK_FAILURE');status='HOST_LINK_REJECTED';observation={calls,linked:false};}
  if(instance){
   if(['missing-import','wrong-import-kind'].includes(fixtureId))return blocked('BAD_IMPORT_LINKED');
   const {memory,probe,grow,read}=instance.exports;
   if(!(memory instanceof WebAssembly.Memory)||memory.buffer.byteLength!==65536)return blocked('MEMORY_BOUNDARY_UNCONFIRMED');
   if(fixtureId==='host-exception'){
    executed=true;try{probe();return blocked('HOST_EXCEPTION_SWALLOWED');}catch(e){if(e!==hostError)return blocked('UNEXPECTED_HOST_EXCEPTION');}
    status='HOST_EXCEPTION_PROPAGATED';observation={calls,exceptionPropagated:true,memoryValue:new DataView(memory.buffer).getInt32(0,true)};
   }else{
    executed=true;const result=probe(),memoryValue=new DataView(memory.buffer).getInt32(0,true);
    const growFirst=grow(),growSecond=grow(),pages=memory.buffer.byteLength/65536;
    if(fixtureId==='out-of-bounds'){
     try{read(memory.buffer.byteLength-3);return blocked('OUT_OF_BOUNDS_READ_SUCCEEDED');}catch(e){if(!(e instanceof WebAssembly.RuntimeError))return blocked('UNEXPECTED_MEMORY_FAILURE');}
     status='HOST_MEMORY_TRAP';observation={calls,result,memoryValue,growFirst,growSecond,pages,outOfBoundsTrapped:true};
    }else{
     observation={calls,result,memoryValue,growFirst,growSecond,pages};
     status=result===cases[fixtureId].result&&memoryValue===cases[fixtureId].result&&growFirst===1&&growSecond===-1&&pages===2&&JSON.stringify(calls)==='[{"kind":"i32","value":6},{"kind":"i64","value":"9"}]'?'HOST_CONTRACT_MATCHED':'HOST_CONTRACT_MISMATCH';
    }
   }
  }
  if(signal?.aborted||(await registerWasmHostContract({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  return {status,scope,binarySha256:hash(binary),imports,exports,observation,executed,...flags};
 }catch{return blocked('HOST_OBSERVATION_UNCONFIRMED');}finally{parsed?.destroy();}
}
