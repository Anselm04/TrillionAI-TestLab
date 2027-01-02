import {nativeIntegerModelLanguages,integerModelExtensions,integerModelPipelineLimit} from './integer-model-language-registry.js';
import {verifyRubyIntegerInterval} from './ruby-interval-analysis.js';
import {verifyPhpIntegerInterval} from './php-interval-analysis.js';
import {verifyLuaIntegerInterval} from './lua-interval-analysis.js';
import {verifyNativeSingleIntegerInterval} from './native-single-integer-interval.js';
import {verifyScalaIntegerInterval} from './scala-interval-analysis.js';
import {verifyKotlinIntegerInterval} from './kotlin-interval-analysis.js';
import {PINNED_TYPESCRIPT_VERSION,PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256} from './typescript-syntax.js';
import {verifySwiftIntegerInterval} from './swift-interval-analysis.js';
import {verifyRustIntegerInterval} from './rust-interval-analysis.js';
import {verifyDartIntegerInterval} from './dart-interval-analysis.js';
import {verifyCSharpIntegerInterval} from './csharp-interval-analysis.js';
import {verifyJavaIntegerInterval} from './java-interval-analysis.js';
import {verifyNativeCIntegerInterval} from './native-c-interval-analysis.js';
import {createHash} from 'node:crypto';
import {verifyClosedIntegerInterval} from './closed-interval-symbolic.js';
import {verifyPythonIntegerInterval} from './python-interval-analysis.js';
import {verifyGoIntegerInterval} from './go-interval-analysis.js';
const sha=/^[a-f0-9]{64}$/,ident=/^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const hash=x=>createHash('sha256').update(x).digest('hex'),digest=x=>hash(JSON.stringify(x));
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===k;
const interval=x=>exact(x,'max,min')&&Number.isSafeInteger(x.min)&&Number.isSafeInteger(x.max)&&x.min<=x.max;
const contains=(outer,inner)=>outer.min<=inner.min&&outer.max>=inner.max;
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const suffix=integerModelExtensions;
const flags={executedCustomerSource:false,sourceProved:false,terminationProved:false,interfaceRuntimeQualified:false,productionReady:false,deploymentAuthorized:false};
const blocked=(reason,extra={})=>({status:'PIPELINE_INCONCLUSIVE',reason,...extra,...flags});
export const closedScriptModelToolchainSha256=digest({version:PINNED_TYPESCRIPT_VERSION,implementationSha256:PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256});
// Model identity is source/interface data; proof identity includes every
// actual verified compiler, solver, normalization and result. Keep them
// distinct so the same model cannot masquerade as the same qualification.
export function integerComponentProofIdentity(revisionSha256,o){
 const {language,path,sourceSha256,inputs,returnInterval,querySha256,solver,toolchainSha256,normalizationSha256}=o;
 return digest({revisionSha256,language,path,sourceSha256,inputs,returnInterval,querySha256,solver,toolchainSha256,...(normalizationSha256?{normalizationSha256}:{})});
}
export function integerPipelineProofIdentity(modelSha256,observations,interfaces){
 return digest({modelSha256,components:observations.map(o=>({id:o.id,proofIdentitySha256:o.proofIdentitySha256})),interfaces});
}

// Closed linear integer interface composition. Every interface is an
// explicitly declared value transfer from the previous component; no
// generated glue, foreign function call, dynamic import, or customer
// execution occurs. General graph/cyclic dependencies remain unsupported.
export function canonicalClosedIntegerPipeline(input){
 if(!exact(input,'components,revisionSha256')||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||!Array.isArray(input.components)||input.components.length<2||input.components.length>integerModelPipelineLimit)throw Error('INVALID_PIPELINE_SCOPE');
 const ids=new Set();let total=0;
 const components=input.components.map((c,i)=>{
  if(!exact(c,i?'from,id,inputs,language,path,source,sourceSha256':'id,inputs,language,path,source,sourceSha256')||typeof c.id!=='string'||!ident.test(c.id)||ids.has(c.id)||!Object.hasOwn(suffix,c.language)||
     typeof c.path!=='string'||c.path.length>256||!new RegExp('^(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\\.'+suffix[c.language]+'$').test(c.path)||typeof c.source!=='string'||c.source.length<1||Buffer.byteLength(c.source)>32768||typeof c.sourceSha256!=='string'||hash(c.source)!==c.sourceSha256)throw Error('INVALID_PIPELINE_COMPONENT');
  total+=Buffer.byteLength(c.source);if(total>128*1024)throw Error('PIPELINE_SOURCE_BUDGET');ids.add(c.id);
  if(!c.inputs||typeof c.inputs!=='object'||Array.isArray(c.inputs))throw Error('INVALID_PIPELINE_INPUTS');
  const names=Object.keys(c.inputs).sort();if(names.length<1||names.length>16||names.some(n=>!ident.test(n)||!interval(c.inputs[n])))throw Error('INVALID_PIPELINE_INPUTS');
  const inputs=Object.fromEntries(names.map(n=>[n,{min:c.inputs[n].min,max:c.inputs[n].max}]));
  // Subsequent stages have exactly one declared input, avoiding unbound
  // independent parameters and implicit correlation assumptions.
  if(i&&(!exact(c.from,'component,parameter')||c.from.component!==input.components[i-1].id||names.length!==1||c.from.parameter!==names[0]))throw Error('UNSUPPORTED_PIPELINE_EDGE');
  return {id:c.id,language:c.language,path:c.path,source:c.source,sourceSha256:c.sourceSha256,inputs,...(i?{from:{component:c.from.component,parameter:c.from.parameter}}:{})};
 });
 return {revisionSha256:input.revisionSha256,components};
}
// A single source component uses precisely the same bounded native/solver
// dispatch as a declared pipeline, without an artificial interface stage.
export async function verifyClosedIntegerComponentModel(input,{solver,toolchains={},signal}={}){
 if(!exact(input,'inputs,language,path,revisionSha256,source,sourceSha256')||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||!Object.hasOwn(suffix,input.language)||
 typeof input.path!=='string'||input.path.length>256||!new RegExp('^(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\\.'+suffix[input.language]+'$').test(input.path)||
 typeof input.source!=='string'||input.source.length<1||Buffer.byteLength(input.source)>32768||typeof input.sourceSha256!=='string'||hash(input.source)!==input.sourceSha256||
 !input.inputs||typeof input.inputs!=='object'||Array.isArray(input.inputs)||signal?.aborted||!solver||!toolchains||typeof toolchains!=='object'||Array.isArray(toolchains)||Object.keys(toolchains).some(k=>!nativeIntegerModelLanguages.includes(k)))return blocked('INVALID_COMPONENT_SCOPE');
 const names=Object.keys(input.inputs).sort();
 if(!names.length||names.length>16||names.some(n=>!ident.test(n)||!interval(input.inputs[n])))return blocked('INVALID_COMPONENT_INPUTS');
 const {revisionSha256,...raw}=input,c={...raw,inputs:Object.fromEntries(names.map(n=>[n,{min:input.inputs[n].min,max:input.inputs[n].max}]))};
  const request={source:c.source,path:c.path,sourceSha256:c.sourceSha256,revisionSha256,inputs:c.inputs};
  let result,expectedStatus;
  if(nativeIntegerModelLanguages.includes(c.language)){
   const pin=toolchains[c.language];if(!((!['kotlin','scala'].includes(c.language)&&exact(pin,'binary,toolchainSha256')||['kotlin','scala'].includes(c.language)&&exact(pin,'binary,javaBinary,toolchainSha256')&&typeof pin.javaBinary==='string')||['c','cpp'].includes(c.language)&&exact(pin,'binary,library,toolchainSha256'))||typeof pin.binary!=='string'||!sha.test(pin.toolchainSha256??''))return blocked('PINNED_COMPONENT_TOOLCHAIN_REQUIRED');
   const native={...request,expectedToolchainSha256:pin.toolchainSha256,signal};
   if(c.language==='go'){expectedStatus='CLOSED_GO_INTERVAL_MODEL_VERIFIED';result=await verifyGoIntegerInterval(native,solver,{workerPath:pin.binary});}
   else if(c.language==='python'){expectedStatus='CLOSED_PYTHON_INTERVAL_MODEL_VERIFIED';result=await verifyPythonIntegerInterval(native,solver,{pythonPath:pin.binary});}
   else if(c.language==='ruby'){expectedStatus='CLOSED_RUBY_INTERVAL_MODEL_VERIFIED';result=await verifyRubyIntegerInterval(native,solver,{binary:pin.binary});}
   else if(c.language==='php'){expectedStatus='CLOSED_PHP_INTERVAL_MODEL_VERIFIED';result=await verifyPhpIntegerInterval(native,solver,{binary:pin.binary});}
   else if(c.language==='lua'){expectedStatus='CLOSED_LUA_INTERVAL_MODEL_VERIFIED';result=await verifyLuaIntegerInterval(native,solver,{binary:pin.binary});}
   else if(['zig','fortran'].includes(c.language)){expectedStatus='CLOSED_'+c.language.toUpperCase()+'_INTERVAL_MODEL_VERIFIED';result=await verifyNativeSingleIntegerInterval({...native,language:c.language},solver,{binary:pin.binary});}
   else if(c.language==='scala'){expectedStatus='CLOSED_SCALA_INTERVAL_MODEL_VERIFIED';result=await verifyScalaIntegerInterval(native,solver,{distribution:pin.binary,javaPath:pin.javaBinary});}
   else if(c.language==='kotlin'){expectedStatus='CLOSED_KOTLIN_INTERVAL_MODEL_VERIFIED';result=await verifyKotlinIntegerInterval(native,solver,{kotlinPath:pin.binary,javaPath:pin.javaBinary});}
   else if(c.language==='swift'){expectedStatus='CLOSED_SWIFT_INTERVAL_MODEL_VERIFIED';result=await verifySwiftIntegerInterval(native,solver,{swiftPath:pin.binary});}
   else if(c.language==='rust'){expectedStatus='CLOSED_RUST_INTERVAL_MODEL_VERIFIED';result=await verifyRustIntegerInterval(native,solver,{rustcPath:pin.binary});}
   else if(c.language==='dart'){expectedStatus='CLOSED_DART_INTERVAL_MODEL_VERIFIED';result=await verifyDartIntegerInterval(native,solver,{dartPath:pin.binary});}
   else if(c.language==='csharp'){expectedStatus='CLOSED_CSHARP_INTERVAL_MODEL_VERIFIED';result=await verifyCSharpIntegerInterval(native,solver,{dotnetPath:pin.binary});}
   else if(c.language==='java'){expectedStatus='CLOSED_JAVA_INTERVAL_MODEL_VERIFIED';result=await verifyJavaIntegerInterval(native,solver,{javaPath:pin.binary});}
   else {expectedStatus='CLOSED_NATIVE_C_INTERVAL_MODEL_VERIFIED';result=await verifyNativeCIntegerInterval({...native,language:c.language},solver,{compilerPath:pin.binary,libraryPath:pin.library});}
  }else{expectedStatus='CLOSED_INTERVAL_MODEL_VERIFIED';result=await verifyClosedIntegerInterval(request,solver,{signal});}
  const s=result?.scope;
  if(result?.status!==expectedStatus||result.sourceProved!==false||result.executedCustomerSource!==false||!interval(result.returnInterval)||!sha.test(result.querySha256??'')||result.solver?.status!=='unsat'||
    s?.sourceSha256!==c.sourceSha256||s.revisionSha256!==revisionSha256||s.path!==c.path||!same(s.inputIntervals,c.inputs))return blocked('COMPONENT_MODEL_UNCONFIRMED',{componentReason:result?.reason??'MODEL_UNCONFIRMED'});
  const toolchainSha256=['javascript','typescript'].includes(c.language)?closedScriptModelToolchainSha256:toolchains[c.language].toolchainSha256;
  if(!['javascript','typescript'].includes(c.language)&&s.toolchainSha256!==toolchainSha256)return blocked('COMPONENT_TOOLCHAIN_UNCONFIRMED');
  const observation={language:c.language,path:c.path,sourceSha256:c.sourceSha256,inputs:c.inputs,returnInterval:result.returnInterval,querySha256:result.querySha256,solver:result.solver,toolchainSha256,...(s.generatedSourceSha256?{normalizationSha256:s.generatedSourceSha256}:{})};
  observation.proofIdentitySha256=integerComponentProofIdentity(revisionSha256,observation);
  return {status:'COMPONENT_MODEL_VERIFIED',observation,scope:s,...flags};
}

export async function verifyClosedIntegerPipeline(input,{solver,toolchains={},signal}={}){
 let model;try{model=canonicalClosedIntegerPipeline(input);}catch(e){return blocked(e.message);}
 if(signal?.aborted||!solver||!toolchains||typeof toolchains!=='object'||Array.isArray(toolchains)||Object.keys(toolchains).some(k=>!nativeIntegerModelLanguages.includes(k)))return blocked('INVALID_PIPELINE_TOOLCHAIN');
 const modelSha256=digest({revisionSha256:model.revisionSha256,components:model.components.map(({source,...c})=>c)});
 const observations=[],interfaces=[];let previous=null;
 for(const c of model.components){
  if(signal?.aborted)return blocked('CANCELLED',{modelSha256,observations,interfaces});
  if(previous){
   const expected=c.inputs[c.from.parameter],observed=previous.returnInterval;
   if(!contains(expected,observed))return blocked('INTERFACE_BOUND_UNCONFIRMED',{modelSha256,observations,interfaces:[...interfaces,{from:previous.id,to:c.id,parameter:c.from.parameter,produced:observed,admitted:expected,status:'UNRESOLVED'}]});
   interfaces.push({from:previous.id,to:c.id,parameter:c.from.parameter,produced:observed,admitted:expected,status:'DECLARED_INTEGER_BOUND_CONTAINED'});
  }
  const check=await verifyClosedIntegerComponentModel({language:c.language,path:c.path,source:c.source,sourceSha256:c.sourceSha256,revisionSha256:model.revisionSha256,inputs:c.inputs},{solver,toolchains,signal});
  if(check.status!=='COMPONENT_MODEL_VERIFIED'){
   if(check.reason==='PINNED_COMPONENT_TOOLCHAIN_REQUIRED')return blocked(check.reason,{modelSha256,observations,interfaces});
   return blocked('COMPONENT_MODEL_UNCONFIRMED',{modelSha256,observations,interfaces,componentId:c.id,componentReason:check.componentReason??check.reason});
  }
  previous={id:c.id,...check.observation};
  observations.push(previous);
 }
 return {status:'CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED',modelSha256,proofIdentitySha256:integerPipelineProofIdentity(modelSha256,observations,interfaces),revisionSha256:model.revisionSha256,observations,interfaces,returnInterval:previous.returnInterval,assumptions:['Each component receives only declared safe-integer values.','The declared interface transfers exactly the preceding result with no transformation.','Native normalization and each closed loop-free integer model are scoped evidence, not a source or runtime proof.'],...flags};
}
