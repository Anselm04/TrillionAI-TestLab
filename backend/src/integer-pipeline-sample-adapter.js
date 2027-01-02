import {nativeIntegerModelLanguages} from './integer-model-language-registry.js';
import {createHash} from 'node:crypto';
import {isAbsolute} from 'node:path';
import {canonicalClosedIntegerPipeline,verifyClosedIntegerPipeline,closedScriptModelToolchainSha256,integerComponentProofIdentity,integerPipelineProofIdentity} from './closed-integer-pipeline.js';
const sha=/^[a-f0-9]{64}$/,hash=x=>createHash('sha256').update(x).digest('hex'),digest=x=>hash(JSON.stringify(x));
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===k;
const interval=x=>exact(x,'max,min')&&Number.isSafeInteger(x.min)&&Number.isSafeInteger(x.max)&&x.min<=x.max;
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const contains=(outer,inner)=>outer.min<=inner.min&&outer.max>=inner.max;
const allowedPath=v=>typeof v==='string'&&isAbsolute(v)&&!v.includes('\0')&&!v.split('/').includes('..');
const reasons=/^[A-Z][A-Z0-9_]{0,79}$/;
export function createIntegerPipelineSampleAdapter(options={}){
 if(!exact(options,'solver,toolchains')||!exact(options.solver,'library,librarySha256,version')||!allowedPath(options.solver.library)||!sha.test(options.solver.librarySha256??'')||typeof options.solver.version!=='string'||!/^4\.\d{1,3}\.\d{1,3}\.\d{1,5}$/.test(options.solver.version)||!options.toolchains||typeof options.toolchains!=='object'||Array.isArray(options.toolchains))throw Error('Pinned configured pipeline solver required');
 const solver=structuredClone(options.solver),toolchains={};
 for(const l of Object.keys(options.toolchains).sort()){
  const v=options.toolchains[l];if(!nativeIntegerModelLanguages.includes(l)||!((!['kotlin','scala'].includes(l)&&exact(v,'binary,toolchainSha256')||['kotlin','scala'].includes(l)&&exact(v,'binary,javaBinary,toolchainSha256')&&allowedPath(v.javaBinary))||['c','cpp'].includes(l)&&exact(v,'binary,library,toolchainSha256')&&allowedPath(v.library))||!allowedPath(v.binary)||!sha.test(v.toolchainSha256??''))throw Error('Pinned configured pipeline native tool required');
  toolchains[l]={binary:v.binary,toolchainSha256:v.toolchainSha256,...(v.library?{library:v.library}:{}),...(['kotlin','scala'].includes(l)?{javaBinary:v.javaBinary}:{})};
 }
 const configurationSha256=digest({solver,toolchains});
 const bind=sample=>{
  if(!sample||sample.path!=='closed-pipeline.json'||typeof sample.revisionSha256!=='string'||!sha.test(sample.revisionSha256)||!(sample.source instanceof Uint8Array)||sample.source.length<1||sample.source.length>256*1024)throw Error('Invalid immutable pipeline sample');
  const source=Buffer.from(sample.source);if(!Buffer.from(source.toString('utf8')).equals(source))throw Error('Invalid pipeline UTF-8');
  const model=canonicalClosedIntegerPipeline(JSON.parse(source.toString('utf8')));
  if(model.revisionSha256!==sample.revisionSha256)throw Error('Pipeline revision mismatch');
  return {path:sample.path,revisionSha256:sample.revisionSha256,sourceSha256:hash(source),source};
 };
 const modelOf=bound=>canonicalClosedIntegerPipeline(JSON.parse(Buffer.from(bound.source).toString('utf8')));
 const modelDigest=model=>digest({revisionSha256:model.revisionSha256,components:model.components.map(({source,...c})=>c)});
 const evidence=(bound,status,observation,reason)=>({schemaVersion:1,status,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,configurationSha256,scope:'DECLARED_LINEAR_CLOSED_INTEGER_MODEL_COMPOSITION',executed:false,sourceProved:false,interfaceRuntimeQualified:false,observation,reason});
 function positive(report,bound){
  const model=modelOf(bound),components=model.components;
  if(!report||report.modelSha256!==modelDigest(model)||!Array.isArray(report.observations)||report.observations.length!==components.length||!Array.isArray(report.interfaces)||report.interfaces.length!==components.length-1||!interval(report.returnInterval))return null;
  const checks=[];
  for(let i=0;i<components.length;i++){
   const c=components[i],r=report.observations[i];
   if(!r||r.id!==c.id||r.language!==c.language||r.path!==c.path||r.sourceSha256!==c.sourceSha256||!same(r.inputs,c.inputs)||!interval(r.returnInterval)||!sha.test(r.querySha256??'')||r.solver?.name!=='Z3'||r.solver.version!==solver.version||r.solver.librarySha256!==solver.librarySha256||r.solver.status!=='unsat'||(nativeIntegerModelLanguages.includes(c.language)?!sha.test(r.normalizationSha256??''):r.normalizationSha256!==undefined))return null;
   const toolchainSha256=['javascript','typescript'].includes(c.language)?closedScriptModelToolchainSha256:toolchains[c.language]?.toolchainSha256;
   if(!toolchainSha256||r.toolchainSha256!==toolchainSha256)return null;
   const check={id:c.id,language:c.language,path:c.path,sourceSha256:c.sourceSha256,inputs:c.inputs,returnInterval:r.returnInterval,querySha256:r.querySha256,solver:{name:'Z3',version:solver.version,librarySha256:solver.librarySha256,status:'unsat'},toolchainSha256,...(nativeIntegerModelLanguages.includes(c.language)?{normalizationSha256:r.normalizationSha256}:{})};
   check.proofIdentitySha256=integerComponentProofIdentity(model.revisionSha256,check);if(r.proofIdentitySha256!==check.proofIdentitySha256)return null;checks.push(check);
  }
  if(!same(report.returnInterval,checks.at(-1).returnInterval))return null;
  const interfaces=[];
  for(let i=1;i<components.length;i++){
   const c=components[i],left=checks[i-1],right=c.inputs[c.from.parameter];
   if(!contains(right,left.returnInterval))return null;
   const edge={from:left.id,to:c.id,parameter:c.from.parameter,produced:left.returnInterval,admitted:right,status:'DECLARED_INTEGER_BOUND_CONTAINED'};
   if(!same(report.interfaces[i-1],edge))return null;interfaces.push(edge);
  }
  const proofIdentitySha256=integerPipelineProofIdentity(report.modelSha256,checks,interfaces);if(report.proofIdentitySha256!==proofIdentitySha256)return null;
  return {modelSha256:report.modelSha256,proofIdentitySha256,observations:checks,interfaces,returnInterval:checks.at(-1).returnInterval};
 }
 return {
  id:'isolated-closed-integer-pipeline-model',language:'closed-integer-pipeline',mode:'declared-integer-model-composition',toolchain:'pipeline:'+configurationSha256,passingStatuses:Object.freeze(['PIPELINE_MODELS_COMPOSED']),bind,
  canonicalize(report,bound){
   if(!report||!['PIPELINE_MODELS_COMPOSED','INCONCLUSIVE'].includes(report.status))return null;
   const ok=report.status==='PIPELINE_MODELS_COMPOSED',observation=ok?positive(report.observation,bound):null;
   if(ok?!observation:!reasons.test(report.reason??''))return null;
   const canonical=evidence(bound,report.status,observation,ok?null:report.reason);
   return same(report,canonical)?canonical:null;
  },
  async observe(bound){
   const model=modelOf(bound),r=await verifyClosedIntegerPipeline(model,{solver,toolchains});
   if(r.executedCustomerSource!==false||r.sourceProved!==false||r.interfaceRuntimeQualified!==false||r.productionReady!==false||r.deploymentAuthorized!==false)throw Error('Unbound pipeline observation');
   if(r.status!=='CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED')return evidence(bound,'INCONCLUSIVE',null,reasons.test(r.reason??'')?r.reason:'PIPELINE_UNCONFIRMED');
   const observation=positive(r,bound);if(!observation)throw Error('Unconfirmed pipeline composition');
   return evidence(bound,'PIPELINE_MODELS_COMPOSED',observation,null);
  }
 };
}
