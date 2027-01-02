import {integerModelExtensions} from './integer-model-language-registry.js';
import {createHash,createPublicKey,sign,verify} from 'node:crypto';
import {assessFiniteSpecification,finiteSpecificationAssignments,verifyFiniteSpecification,compareFiniteSpecificationObservations} from './finite-specification-coverage.js';
import {verifyClosedIntegerComponentModel} from './closed-integer-pipeline.js';
import {registeredScriptIntervalToolchainSha256} from './integer-interval-sample-adapter.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===k;
const suffix=integerModelExtensions;
export const finiteSourceSpecificationLanguages=Object.freeze(Object.keys(suffix));
const flags={sourceProved:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,completeness:'NO_GENERAL_COMPLETENESS_CLAIM'};
const blocked=(reason,extra={})=>({status:'SOURCE_SPECIFICATION_INCONCLUSIVE',reason,...extra,...flags});
const keyDigest=k=>hash(k.export({type:'spki',format:'der'}));
const sig=/^[A-Za-z0-9+/]{86}==$/;
function keys(author,reviewer){
 if(author?.type!=='public'||reviewer?.type!=='public'||author.asymmetricKeyType!=='ed25519'||reviewer.asymmetricKeyType!=='ed25519'||keyDigest(author)===keyDigest(reviewer))throw Error('Distinct source specification authority keys required');
}
export function finiteSourceSolverIdentitySha256(solver){
 if(!solver||typeof solver.librarySha256!=='string'||!sha.test(solver.librarySha256)||typeof solver.version!=='string'||!/^4\.\d{1,3}\.\d{1,3}\.\d{1,5}$/.test(solver.version))throw Error('Exact solver identity required');
 return hash(JSON.stringify({name:'Z3',version:solver.version,librarySha256:solver.librarySha256}));
}
function scope(input){
 if(!(exact(input,'expectedToolchainSha256,language,path,revisionSha256,source,sourceSha256,specification')||exact(input,'expectedSolverIdentitySha256,expectedToolchainSha256,language,path,revisionSha256,source,sourceSha256,specification')&&typeof input.expectedSolverIdentitySha256==='string'&&sha.test(input.expectedSolverIdentitySha256))||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.sourceSha256!=='string'||!sha.test(input.sourceSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256)||
 !Object.hasOwn(suffix,input.language)||typeof input.path!=='string'||input.path.length>256||!new RegExp('^(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\\.'+suffix[input.language]+'$').test(input.path)||
 typeof input.source!=='string'||!input.source.length||Buffer.byteLength(input.source)>32768||hash(input.source)!==input.sourceSha256||input.specification?.revisionSha256!==input.revisionSha256)throw Error('Invalid source specification scope');
 const report=assessFiniteSpecification(input.specification);
 if(input.specification.domain.some(d=>!/^[_A-Za-z][_A-Za-z0-9]{0,63}$/.test(d.name))||input.specification.clauses.some(c=>typeof c.expect!=='number'))throw Error('Exact integer output clauses required');
 return {revisionSha256:input.revisionSha256,sourceSha256:input.sourceSha256,path:input.path,language:input.language,toolchainSha256:input.expectedToolchainSha256,specificationSha256:report.specificationSha256,scope:'EXACT_FINITE_CLOSED_INTEGER_RETURN_VALUES',...(input.expectedSolverIdentitySha256?{solverIdentitySha256:input.expectedSolverIdentitySha256}:{})};
}
function payload(input,author,reviewer){
 keys(author,reviewer);
 return Buffer.from((input.expectedSolverIdentitySha256?'TestLab bound source specification authority v2\0':'TestLab bound source specification authority v1\0')+JSON.stringify({...scope(input),authorKeySha256:keyDigest(author),reviewerKeySha256:keyDigest(reviewer)}));
}
export function signBoundSourceSpecificationRole(input,{role,privateKey,authorPublicKey,reviewerPublicKey}={}){
 if(!['author','reviewer'].includes(role)||privateKey?.type!=='private'||privateKey.asymmetricKeyType!=='ed25519')throw Error('Source specification authority role required');
 const expected=role==='author'?authorPublicKey:reviewerPublicKey,p=payload(input,authorPublicKey,reviewerPublicKey);
 if(keyDigest(createPublicKey(privateKey))!==keyDigest(expected))throw Error('Source specification role key mismatch');
 return sign(null,p,privateKey).toString('base64');
}
export function verifyBoundSourceSpecificationAuthority(input,approval,{authorPublicKey:author,reviewerPublicKey:reviewer}={}){
 try{
  const p=payload(input,author,reviewer);
  if(!exact(approval,'authorSignature,reviewerSignature'))return false;
  return [['authorSignature',author],['reviewerSignature',reviewer]].every(([name,key])=>typeof approval[name]==='string'&&sig.test(approval[name])&&Buffer.from(approval[name],'base64').toString('base64')===approval[name]&&verify(null,p,key,Buffer.from(approval[name],'base64')));
 }catch{return false;}
}
// The specification is independently approved both as a finite predicate
// model and as an exact source binding. Each observed value is obtained by
// a singleton independently checked source model, not by evaluating user
// code or reusing the specification's expected outputs.
export async function verifyBoundFiniteSourceSpecification(input,{solver,toolchains={},specificationApproval,sourceApproval,authorPublicKey,reviewerPublicKey,signal}={}){
 let req,binding,tools,solverConfig;
 try{req=structuredClone(input);binding=scope(req);tools=structuredClone(toolchains);solverConfig=structuredClone(solver);}catch{return blocked('INVALID_SOURCE_SPECIFICATION');}
 if(signal?.aborted||!verifyBoundSourceSpecificationAuthority(req,sourceApproval,{authorPublicKey,reviewerPublicKey}))return blocked('BOUND_SOURCE_AUTHORITY_UNCONFIRMED',{scope:binding});
 let solverIdentity;
 try{solverIdentity=finiteSourceSolverIdentitySha256(solverConfig);}catch{return blocked('PINNED_SOURCE_SOLVER_REQUIRED',{scope:binding});}
 if(req.expectedSolverIdentitySha256!==undefined&&req.expectedSolverIdentitySha256!==solverIdentity)return blocked('PINNED_SOURCE_SOLVER_MISMATCH',{scope:binding});
 const script=['javascript','typescript'].includes(req.language);
 if(script?req.expectedToolchainSha256!==registeredScriptIntervalToolchainSha256:tools?.[req.language]?.toolchainSha256!==req.expectedToolchainSha256)return blocked('PINNED_SOURCE_TOOLCHAIN_REQUIRED',{scope:binding});
 const reviewed=await verifyFiniteSpecification(req.specification,solverConfig,{approval:specificationApproval,authorPublicKey,reviewerPublicKey,signal});
 if(reviewed.status!=='FINITE_SPECIFICATION_COVERED'||reviewed.authority!=='DISTINCT_SIGNED_KEYS_VERIFIED'||reviewed.solver?.librarySha256!==solverConfig.librarySha256||reviewed.solver?.version!==solverConfig.version)return blocked('REVIEWED_SPECIFICATION_UNCONFIRMED',{scope:binding,reviewed});
 let assignments;try{({assignments}=finiteSpecificationAssignments(req.specification,{maxAssignments:16}));}catch{return blocked('FINITE_SOURCE_ASSIGNMENT_BUDGET',{scope:binding,reviewed});}
 const observations=[],modelQueries=[];
 for(const env of assignments){
  if(signal?.aborted)return blocked('CANCELLED',{scope:binding,reviewed});
  const inputs=Object.fromEntries(Object.entries(env).map(([k,v])=>[k,{min:v,max:v}]));
  const check=await verifyClosedIntegerComponentModel({language:req.language,path:req.path,source:req.source,sourceSha256:req.sourceSha256,revisionSha256:req.revisionSha256,inputs},{solver:solverConfig,toolchains:tools,signal});
  const o=check.observation;
  if(check.status!=='COMPONENT_MODEL_VERIFIED'||!o||o.solver?.version!==solverConfig.version||o.solver?.librarySha256!==solverConfig.librarySha256||o.solver?.name!=='Z3'||o.solver?.status!=='unsat'||o.returnInterval.min!==o.returnInterval.max||!Number.isSafeInteger(o.returnInterval.min)||Math.abs(o.returnInterval.min)>1000||(!script&&check.scope?.toolchainSha256!==req.expectedToolchainSha256))return blocked('SOURCE_SINGLETON_MODEL_UNCONFIRMED',{scope:binding,reviewed,unresolvedInput:env,observedAssignments:observations.length});
  observations.push({input:env,value:o.returnInterval.min});modelQueries.push({input:env,querySha256:o.querySha256,proofIdentitySha256:o.proofIdentitySha256,...(o.normalizationSha256?{normalizationSha256:o.normalizationSha256}:{})});
 }
 if(signal?.aborted)return blocked('CANCELLED',{scope:binding,reviewed});
 const conformance=compareFiniteSpecificationObservations(req.specification,observations);
 const status=conformance.status==='FINITE_IMPLEMENTATION_OBSERVATIONS_MATCH'?'BOUND_FINITE_SOURCE_SPECIFICATION_MATCHED':conformance.status==='FINITE_IMPLEMENTATION_MISMATCH'?'BOUND_FINITE_SOURCE_SPECIFICATION_MISMATCH':'SOURCE_SPECIFICATION_INCONCLUSIVE';
 return {status,scope:binding,reviewed,conformance,observations,modelQueries,modelQuerySha256:hash(JSON.stringify(modelQueries)),sourceAuthority:'DISTINCT_SIGNED_KEYS_VERIFIED',...flags};
}
