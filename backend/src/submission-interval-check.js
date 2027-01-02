import {integerModelExtensions,integerModelPipelineLimit} from './integer-model-language-registry.js';
import {createHash} from 'node:crypto';
import {identifySourceLanguage} from './language-intelligence.js';
import {sampleAssuranceAdapter} from './sample-assurance-adapters.js';
import {validateSubmissionManifest} from './submission-manifest.js';
const maxBytes=1024*1024,hash=x=>createHash('sha256').update(x).digest('hex');
const suffixes=Object.freeze(Object.fromEntries(Object.entries(integerModelExtensions).map(([l,e])=>[l,'.'+e])));
// Select a single operator-approved source from the exact immutable staged
// manifest. Never accept a replacement source or parameter range from a
// customer file. No host execution and no execution authorization.
function boundStagedFiles({admission,tenantId,submissionId,files}){
 const row=admission?.get(tenantId,submissionId);
 if(row?.state!=='STAGED'||row.tenantId!==tenantId||!Array.isArray(files)||files.length!==row.fileCount||files.length>100)throw Error('Staged submission and approved interval component required');
 let total=0;const byPath=new Map();
 const entries=files.map(file=>{
  if(!(file?.source instanceof Uint8Array)||file.source.length>maxBytes-total)throw Error('Interval check source budget exceeded');
  const source=Buffer.from(file.source);total+=source.length;byPath.set(file.path,source);
  return {type:'file',path:file.path,sha256:hash(source),bytes:source.length};
 });
 const manifest=validateSubmissionManifest({tenantId,entries,maxFiles:100,maxTotalBytes:maxBytes});
 if(manifest.revisionSha256!==row.revisionSha256||manifest.totalBytes!==row.totalBytes)throw Error('Submission source integrity mismatch');
 return {row,byPath};
}
export function prepareSubmittedIntegerIntervalCheck(input={}){
 return prepareSingleClosedCheck(input,'closed-integer-interval');
}
export function prepareSubmittedLoopProgressCheck(input={}){
 return prepareSingleClosedCheck(input,'closed-loop-progress');
}
function prepareSingleClosedCheck({admission,tenantId,submissionId,files,componentPath,approvedAdapters,adapterOptions}={},mode){
 if(typeof componentPath!=='string'||!Array.isArray(approvedAdapters)||!adapterOptions)throw Error('Staged submission and approved interval component required');
 const {row,byPath}=boundStagedFiles({admission,tenantId,submissionId,files});
 const selected=byPath.get(componentPath);if(!selected)throw Error('Interval component missing from submission');
 const language=identifySourceLanguage({path:componentPath,bytes:selected}),{revisionSha256}=row;
 if(language.status!=='IDENTIFIED'||!Object.hasOwn(suffixes,language.language)||!componentPath.endsWith(suffixes[language.language])||selected.length<1||selected.length>32768)return {status:'UNSUPPORTED_COMPONENT',revisionSha256};
 if(['swift','kotlin','scala','zig','fortran','lua','php','ruby'].includes(language.language)&&mode==='closed-loop-progress')return {status:'UNSUPPORTED_COMPONENT',revisionSha256};
 const adapterName=language.language+'-'+mode;
 if(!approvedAdapters.includes(adapterName))return {status:'NO_APPROVED_ADAPTER',revisionSha256};
 const adapter=sampleAssuranceAdapter(adapterName,adapterOptions),sample={path:componentPath,revisionSha256,source:selected};
 try{adapter.bind(sample);}catch{return {status:'UNSUPPORTED_COMPONENT',revisionSha256};}
 return {status:'SELECTED',revisionSha256,adapterName,adapter,sample,executed:false,executionAuthorized:false};
}

// Bind the explicit operator-declared linear component interface to the
// exact staged inventory. No submitted metadata chooses its own adapter,
// language, dependency relation or solver.
export function prepareSubmittedIntegerPipelineCheck({admission,tenantId,submissionId,files,components,approvedAdapters,adapterOptions}={}){
 if(!Array.isArray(components)||components.length<2||components.length>integerModelPipelineLimit||!Array.isArray(approvedAdapters)||!adapterOptions)throw Error('Approved staged integer pipeline required');
 const {row,byPath}=boundStagedFiles({admission,tenantId,submissionId,files}),revisionSha256=row.revisionSha256;
 if(!approvedAdapters.includes('closed-integer-pipeline'))return {status:'NO_APPROVED_ADAPTER',revisionSha256};
 const paths=new Set(),bound=[];
 for(let i=0;i<components.length;i++){
  const c=components[i];
  if(!c||Object.keys(c).sort().join(',')!==(i?'from,id,inputs,path':'id,inputs,path')||typeof c.path!=='string'||paths.has(c.path))throw Error('Invalid selected pipeline components');
  paths.add(c.path);const bytes=byPath.get(c.path);if(!bytes)throw Error('Pipeline component missing from submission');
  const found=identifySourceLanguage({path:c.path,bytes});
  if(found.status!=='IDENTIFIED'||!Object.hasOwn(suffixes,found.language)||!c.path.endsWith(suffixes[found.language])||bytes.length<1||bytes.length>32768)return {status:'UNSUPPORTED_COMPONENT',revisionSha256};
  let source;try{source=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);}catch{return {status:'UNSUPPORTED_COMPONENT',revisionSha256};}
  bound.push({id:c.id,path:c.path,language:found.language,source,sourceSha256:hash(bytes),inputs:structuredClone(c.inputs),...(i?{from:structuredClone(c.from)}:{})});
 }
 const adapterName='closed-integer-pipeline',adapter=sampleAssuranceAdapter(adapterName,adapterOptions),sample={path:'closed-pipeline.json',revisionSha256,source:Buffer.from(JSON.stringify({revisionSha256,components:bound}))};
 try{adapter.bind(sample);}catch{return {status:'UNSUPPORTED_COMPONENT',revisionSha256};}
 return {status:'SELECTED',revisionSha256,adapterName,adapter,sample,executed:false,executionAuthorized:false};
}


// Select the precise staged source for a separate independently approved
// finite specification. The source/requirement authority must be bound
// after selection; this step authorizes neither proof nor execution.
export function prepareSubmittedFiniteSourceSpecification({admission,tenantId,submissionId,files,componentPath,approvedAdapters,expectedToolchainSha256,expectedSolverIdentitySha256,specification}={}){
 if(expectedSolverIdentitySha256!==undefined&&(typeof expectedSolverIdentitySha256!=='string'||!/^[a-f0-9]{64}$/.test(expectedSolverIdentitySha256))||typeof componentPath!=='string'||!Array.isArray(approvedAdapters)||!specification||typeof expectedToolchainSha256!=='string'||!/^[a-f0-9]{64}$/.test(expectedToolchainSha256))throw Error('Approved staged finite source specification required');
 const {row,byPath}=boundStagedFiles({admission,tenantId,submissionId,files}),revisionSha256=row.revisionSha256;
 if(!approvedAdapters.includes('closed-finite-source-specification'))return {status:'NO_APPROVED_ADAPTER',revisionSha256};
 if(specification.revisionSha256!==revisionSha256)throw Error('Finite specification revision mismatch');
 const bytes=byPath.get(componentPath);if(!bytes)throw Error('Specification component missing from submission');
 const found=identifySourceLanguage({path:componentPath,bytes});
 if(found.status!=='IDENTIFIED'||!Object.hasOwn(suffixes,found.language)||!componentPath.endsWith(suffixes[found.language])||bytes.length<1||bytes.length>32768)return {status:'UNSUPPORTED_COMPONENT',revisionSha256};
 let source;try{source=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);}catch{return {status:'UNSUPPORTED_COMPONENT',revisionSha256};}
 return {status:'SELECTED',revisionSha256,authorityRequired:true,executionAuthorized:false,input:{language:found.language,path:componentPath,source,sourceSha256:hash(bytes),revisionSha256,expectedToolchainSha256,specification:structuredClone(specification),...(expectedSolverIdentitySha256?{expectedSolverIdentitySha256}:{})}};
}
