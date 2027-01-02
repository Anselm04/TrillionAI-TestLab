import {integerModelExtensions} from './integer-model-language-registry.js';
import {integerComponentProofIdentity} from './closed-integer-pipeline.js';
import {createHash,createPublicKey} from 'node:crypto';
import {isAbsolute} from 'node:path';
import {assessFiniteSpecification,compareFiniteSpecificationObservations,finiteSpecificationAssignments,verifyFiniteSpecificationAuthority} from './finite-specification-coverage.js';
import {finiteSourceSpecificationLanguages,finiteSourceSolverIdentitySha256,verifyBoundFiniteSourceSpecification,verifyBoundSourceSpecificationAuthority} from './finite-source-specification.js';
import {registeredScriptIntervalToolchainSha256} from './integer-interval-sample-adapter.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),digest=x=>hash(JSON.stringify(x)),sha=/^[a-f0-9]{64}$/;
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===k;
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b),reason=/^[A-Z][A-Z0-9_]{0,79}$/;
const allowedPath=x=>typeof x==='string'&&isAbsolute(x)&&!x.includes('\0')&&!x.split('/').includes('..');
const suffix=integerModelExtensions;
const signature=x=>typeof x==='string'&&/^[A-Za-z0-9+/]{86}==$/.test(x)&&Buffer.from(x,'base64').toString('base64')===x;
function publicKey(pem){
 if(typeof pem!=='string'||pem.length>4096||!pem.startsWith('-----BEGIN PUBLIC KEY-----'))throw Error('Public authority key required');
 const key=createPublicKey(pem);if(key.asymmetricKeyType!=='ed25519')throw Error('Ed25519 public authority required');return key;
}
export function createFiniteSourceSpecificationSampleAdapter(options={}){
 if(!(exact(options,'authorPublicKeyPem,expectedToolchainSha256,language,reviewerPublicKeyPem,solver,sourceApproval,specification,specificationApproval,toolchains')||exact(options,'authorPublicKeyPem,expectedSolverIdentitySha256,expectedToolchainSha256,language,reviewerPublicKeyPem,solver,sourceApproval,specification,specificationApproval,toolchains')&&typeof options.expectedSolverIdentitySha256==='string'&&sha.test(options.expectedSolverIdentitySha256))||
 !finiteSourceSpecificationLanguages.includes(options.language)||!sha.test(options.expectedToolchainSha256??'')||!exact(options.solver,'library,librarySha256,version')||!allowedPath(options.solver.library)||!sha.test(options.solver.librarySha256??'')||!/^4\.\d{1,3}\.\d{1,3}\.\d{1,5}$/.test(options.solver.version??'')||
 ![options.sourceApproval,options.specificationApproval].every(x=>exact(x,'authorSignature,reviewerSignature')&&Object.values(x).every(signature))||!options.toolchains||typeof options.toolchains!=='object'||Array.isArray(options.toolchains))throw Error('Invalid protected finite source configuration');
 const {language,expectedToolchainSha256,expectedSolverIdentitySha256}=options,script=['javascript','typescript'].includes(language),specification=structuredClone(options.specification),solver=structuredClone(options.solver),toolchains=structuredClone(options.toolchains),sourceApproval=structuredClone(options.sourceApproval),specificationApproval=structuredClone(options.specificationApproval);
 if(expectedSolverIdentitySha256!==undefined&&finiteSourceSolverIdentitySha256(solver)!==expectedSolverIdentitySha256)throw Error('Pinned source solver mismatch');
 const authorPublicKey=publicKey(options.authorPublicKeyPem),reviewerPublicKey=publicKey(options.reviewerPublicKeyPem);
 if(authorPublicKey.equals(reviewerPublicKey))throw Error('Distinct specification authority keys required');
 const specReport=assessFiniteSpecification(specification);
 if(specification.clauses.some(c=>typeof c.expect!=='number')||specification.domain.some(d=>!/^[_A-Za-z][_A-Za-z0-9]{0,63}$/.test(d.name)))throw Error('Exact integer return clauses required');
 const names=Object.keys(toolchains);
 if(script?names.length!==0||expectedToolchainSha256!==registeredScriptIntervalToolchainSha256:names.length!==1||names[0]!==language||!allowedPath(toolchains[language]?.binary)||toolchains[language]?.toolchainSha256!==expectedToolchainSha256||!((!['kotlin','scala'].includes(language)&&exact(toolchains[language],'binary,toolchainSha256')||['kotlin','scala'].includes(language)&&exact(toolchains[language],'binary,javaBinary,toolchainSha256')&&allowedPath(toolchains[language].javaBinary))||['c','cpp'].includes(language)&&exact(toolchains[language],'binary,library,toolchainSha256')&&allowedPath(toolchains[language].library)))throw Error('Invalid configured native source pin');
 const authority={author:hash(authorPublicKey.export({type:'spki',format:'der'})),reviewer:hash(reviewerPublicKey.export({type:'spki',format:'der'}))};
 const configurationSha256=digest({language,expectedToolchainSha256,specificationSha256:specReport.specificationSha256,solver,toolchains,sourceApproval,specificationApproval,authority,...(expectedSolverIdentitySha256?{expectedSolverIdentitySha256}:{})});
 const pathPattern=new RegExp('^(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\\.'+suffix[language]+'$');
 const bind=sample=>{
  if(!sample||typeof sample.path!=='string'||sample.path.length>256||!pathPattern.test(sample.path)||sample.revisionSha256!==specification.revisionSha256||!(sample.source instanceof Uint8Array)||sample.source.length<1||sample.source.length>32768)throw Error('Exact finite source sample required');
  const source=Buffer.from(sample.source);if(!Buffer.from(source.toString('utf8')).equals(source))throw Error('Invalid finite source UTF-8');
  return {path:sample.path,revisionSha256:sample.revisionSha256,sourceSha256:hash(source),source};
 };
 const inputOf=bound=>({language,path:bound.path,revisionSha256:bound.revisionSha256,sourceSha256:bound.sourceSha256,source:Buffer.from(bound.source).toString('utf8'),expectedToolchainSha256,specification,...(expectedSolverIdentitySha256?{expectedSolverIdentitySha256}:{})});
 const trusted={authorPublicKey,reviewerPublicKey};
 const evidence=(bound,status,observation,why)=>({schemaVersion:1,status,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,configurationSha256,scope:'EXACT_REVIEWED_FINITE_SOURCE_RETURN_VALUES',executed:false,sourceProved:false,observation,reason:why});
 function observed(o,bound,status){
  if(!o||!exact(o,'authority,modelQueries,observations,solverChecks,specificationSha256')||o.specificationSha256!==specReport.specificationSha256||!same(o.authority,authority)||
   !verifyBoundSourceSpecificationAuthority(inputOf(bound),sourceApproval,trusted)||!verifyFiniteSpecificationAuthority(specification,specificationApproval,trusted)||!Array.isArray(o.modelQueries)||!Array.isArray(o.observations)||!Array.isArray(o.solverChecks))return null;
  let assignments,conformance;try{assignments=finiteSpecificationAssignments(specification,{maxAssignments:16}).assignments;conformance=compareFiniteSpecificationObservations(specification,o.observations);}catch{return null;}
  if((status==='FINITE_SOURCE_SPEC_MATCHED'?conformance.status!=='FINITE_IMPLEMENTATION_OBSERVATIONS_MATCH':conformance.status!=='FINITE_IMPLEMENTATION_MISMATCH')||o.modelQueries.length!==assignments.length||o.observations.length!==assignments.length||o.solverChecks.length!==specification.clauses.length+3)return null;
  const models=[];
  for(let i=0;i<assignments.length;i++){
   const r=o.modelQueries[i],value=o.observations[i];
   if(!same(r?.input,assignments[i])||!same(value?.input,assignments[i])||!sha.test(r.querySha256??'')||(!script?!sha.test(r.normalizationSha256??''):r.normalizationSha256!==undefined))return null;
   const inputs=Object.fromEntries(Object.keys(assignments[i]).sort().map(k=>[k,{min:assignments[i][k],max:assignments[i][k]}]));
   const proofIdentitySha256=integerComponentProofIdentity(bound.revisionSha256,{language,path:bound.path,sourceSha256:bound.sourceSha256,inputs,returnInterval:{min:value.value,max:value.value},querySha256:r.querySha256,solver:{name:'Z3',version:solver.version,librarySha256:solver.librarySha256,status:'unsat'},toolchainSha256:expectedToolchainSha256,...(!script?{normalizationSha256:r.normalizationSha256}:{})});
   if(r.proofIdentitySha256!==proofIdentitySha256)return null;
   models.push({input:assignments[i],querySha256:r.querySha256,proofIdentitySha256,...(!script?{normalizationSha256:r.normalizationSha256}:{})});
  }
  const checks=[],ids=['assumption','uncovered','contradictory',...specification.clauses.map(c=>'clause:'+c.id)];
  const expected=['sat','unsat','unsat',...specification.clauses.map(()=> 'sat')];
  for(let i=0;i<ids.length;i++){const c=o.solverChecks[i];if(c?.id!==ids[i]||c.expected!==expected[i]||c.actual!==expected[i]||!sha.test(c.querySha256??''))return null;checks.push({id:c.id,expected:c.expected,actual:c.actual,querySha256:c.querySha256});}
  return {authority,modelQueries:models,observations:o.observations.map((r,i)=>({input:assignments[i],value:r.value})),solverChecks:checks,specificationSha256:specReport.specificationSha256};
 }
 return {id:'isolated-finite-source-specification:'+language,language,mode:'finite-source-specification',toolchain:'finite-source:'+configurationSha256,passingStatuses:Object.freeze(['FINITE_SOURCE_SPEC_MATCHED']),bind,
  canonicalize(report,bound){
   if(!report||!['FINITE_SOURCE_SPEC_MATCHED','FINITE_SOURCE_SPEC_MISMATCH','INCONCLUSIVE'].includes(report.status))return null;
   const ok=report.status!=='INCONCLUSIVE',o=ok?observed(report.observation,bound,report.status):null;
   if(ok?!o:!reason.test(report.reason??''))return null;
   const canonical=evidence(bound,report.status,o,ok?null:report.reason);return same(report,canonical)?canonical:null;
  },
  async observe(bound){
   const r=await verifyBoundFiniteSourceSpecification(inputOf(bound),{solver,toolchains,sourceApproval,specificationApproval,...trusted});
   if(r.executedCustomerSource!==false||r.sourceProved!==false||r.productionReady!==false||r.deploymentAuthorized!==false)throw Error('Unbound finite source observation');
   if(!['BOUND_FINITE_SOURCE_SPECIFICATION_MATCHED','BOUND_FINITE_SOURCE_SPECIFICATION_MISMATCH'].includes(r.status))return evidence(bound,'INCONCLUSIVE',null,reason.test(r.reason??'')?r.reason:'FINITE_SOURCE_UNCONFIRMED');
   if(r.reviewed?.solver?.librarySha256!==solver.librarySha256||r.reviewed.solver.version!==solver.version||r.sourceAuthority!=='DISTINCT_SIGNED_KEYS_VERIFIED'||r.reviewed.authority!=='DISTINCT_SIGNED_KEYS_VERIFIED'||!same(r.reviewed.authorityKeys,authority))throw Error('Unbound finite source authority');
   const status=r.status==='BOUND_FINITE_SOURCE_SPECIFICATION_MATCHED'?'FINITE_SOURCE_SPEC_MATCHED':'FINITE_SOURCE_SPEC_MISMATCH',o=observed({authority,modelQueries:r.modelQueries,observations:r.observations,solverChecks:r.reviewed.solver.checks,specificationSha256:r.scope.specificationSha256},bound,status);
   if(!o)throw Error('Finite source observation unconfirmed');return evidence(bound,status,o,null);
  }
 };
}
