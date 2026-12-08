import {createHash} from 'node:crypto';
import {constants} from 'node:fs';
import {open} from 'node:fs/promises';
import {join} from 'node:path';

const sha=/^[a-f0-9]{64}$/;
const id=/^[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}$/;
const hash=value=>createHash('sha256').update(value).digest('hex');
const integer=(value,min,max)=>Number.isSafeInteger(value)&&value>=min&&value<=max;
const text=(value,max=256)=>typeof value==='string'&&value.trim().length>0&&value.length<=max;
function deepFreeze(value){if(value&&typeof value==='object'&&!Object.isFrozen(value)){Object.freeze(value);for(const child of Object.values(value))deepFreeze(child);}return value;}

/**
 * Chunk an immutable source file at independently reviewed top-level grammar
 * boundaries where possible. Byte fallback is explicit and remains bounded.
 * This consumes parser output; it does not parse or authenticate that output.
 */
export async function describeGrammarSourceChunks({
 store,entry,revisionSha256,parserEvidence,verifyParserEvidence,
 maxChunkBytes=16384,maxChunks=100000,signal,checkCapacity,onChunk
}={}){
 if(typeof store?.root!=='function'||typeof entry?.path!=='string'||!entry.path||entry.path.length>4096||
    entry.path.includes('\\')||entry.path.includes('\0')||entry.path.startsWith('/')||
    entry.path.split('/').some(part=>!part||part==='.'||part==='..')||
    entry.status!=='INDEXED'||typeof entry.sha256!=='string'||!sha.test(entry.sha256)||
    !integer(entry.bytes,0,2147483648)||typeof revisionSha256!=='string'||!sha.test(revisionSha256)||
    !integer(maxChunkBytes,1,65536)||!integer(maxChunks,1,1000000)||
    typeof verifyParserEvidence!=='function'||typeof onChunk!=='function'||typeof checkCapacity!=='function'){
  throw Error('Invalid grammar-aware chunk configuration');
 }
 const guard=async()=>{if(signal?.aborted||await checkCapacity()!==true||signal?.aborted)throw Error('GRAMMAR_CHUNKING_PAUSED');};
 if(!parserEvidence||parserEvidence.schemaVersion!==1||
    parserEvidence.revisionSha256!==revisionSha256||parserEvidence.sourcePath!==entry.path||
    parserEvidence.sourceSha256!==entry.sha256||!text(parserEvidence.language,64)||
    !text(parserEvidence.languageVersion,128)||!sha.test(parserEvidence.analyzerSha256??'')||
    !sha.test(parserEvidence.runtimeSha256??'')||
    !sha.test(parserEvidence.grammarSha256??'')||!Array.isArray(parserEvidence.topLevelNodes)||
    parserEvidence.topLevelNodes.length>1000000){
  throw Error('Parser evidence does not match immutable source scope');
 }
 const nodeIds=new Set();let previousEnd=0;
 const nodes=parserEvidence.topLevelNodes.map(node=>{
  if(!node||!id.test(node.nodeId??'')||nodeIds.has(node.nodeId)||!text(node.kind,128)||
     !integer(node.startByte,previousEnd,entry.bytes)||!integer(node.endByte,node.startByte+1,entry.bytes)||
     !integer(node.startLine,1,Number.MAX_SAFE_INTEGER)||!integer(node.endLine,node.startLine,Number.MAX_SAFE_INTEGER)){
   throw Error('Invalid or overlapping top-level grammar node');
  }
  nodeIds.add(node.nodeId);previousEnd=node.endByte;
  return {nodeId:node.nodeId,kind:node.kind,startByte:node.startByte,endByte:node.endByte,startLine:node.startLine,endLine:node.endLine};
 });
 const normalizedEvidence={
  schemaVersion:1,revisionSha256,sourcePath:entry.path,sourceSha256:entry.sha256,
  language:parserEvidence.language,languageVersion:parserEvidence.languageVersion,
  analyzerSha256:parserEvidence.analyzerSha256,runtimeSha256:parserEvidence.runtimeSha256,
  grammarSha256:parserEvidence.grammarSha256,
  topLevelNodes:nodes
 };
 const parserEvidenceSha256=hash(JSON.stringify(normalizedEvidence));
 if(signal?.aborted)throw Error('GRAMMAR_CHUNKING_PAUSED');
 const reviewer=await verifyParserEvidence({
  scope:Object.freeze({revisionSha256,sourcePath:entry.path,sourceSha256:entry.sha256,parserEvidenceSha256}),
  parserEvidence:deepFreeze(normalizedEvidence),parserEvidenceSha256,signal
 });
 if(signal?.aborted||reviewer?.accepted!==true||reviewer.parserEvidenceSha256!==parserEvidenceSha256||
    !id.test(reviewer.reviewerId??'')||!sha.test(reviewer.reviewerDefinitionSha256??'')){
  throw Error('Independent parser evidence review rejected');
 }
 await guard();
 const root=await store.root();
 const fd=await open(join(root,entry.sha256),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
 const fileHash=createHash('sha256'),manifestHash=createHash('sha256');
 const boundaries=new Set(nodes.map(node=>node.endByte));
 let offset=0,line=1,count=0,grammarBoundaryChunks=0,byteFallbackChunks=0;
 try{
  const before=await fd.stat({bigint:true});
  if(!before.isFile()||before.size!==BigInt(entry.bytes))throw Error('SOURCE_SIZE_MISMATCH');
  while(offset<entry.bytes){
   await guard();
   if(count>=maxChunks)throw Error('CHUNK_BUDGET');
   const limit=Math.min(entry.bytes,offset+maxChunkBytes);
   let endByte=0;
   for(const boundary of boundaries)if(boundary>offset&&boundary<=limit&&boundary>endByte)endByte=boundary;
   const partitionMode=endByte>offset?'AST_BOUNDARY':'BYTE_FALLBACK';
   if(partitionMode==='BYTE_FALLBACK')endByte=limit;
   const length=endByte-offset;
   if(!integer(length,1,maxChunkBytes))throw Error('INVALID_GRAMMAR_PARTITION');
   const data=Buffer.alloc(length);let filled=0;
   while(filled<length){const {bytesRead}=await fd.read(data,filled,length-filled,offset+filled);if(!bytesRead)throw Error('SOURCE_TRUNCATED');filled+=bytesRead;}
   const startLine=line;let endLine=line;
   for(const byte of data){endLine=line;if(byte===10)line++;}
   fileHash.update(data);
   const body={
    revisionSha256,sourcePath:entry.path,sourceHash:entry.sha256,index:count,
    startByte:offset,endByte, startLine,endLine,chunkSha256:hash(data),
    partitionMode,parserEvidenceSha256,runtimeSha256:parserEvidence.runtimeSha256,
    grammarSha256:parserEvidence.grammarSha256,
    language:parserEvidence.language,languageVersion:parserEvidence.languageVersion,
    parserReviewerId:reviewer.reviewerId,
    parserReviewerDefinitionSha256:reviewer.reviewerDefinitionSha256
   };
   const descriptor={...body,id:hash(JSON.stringify(body))};
   manifestHash.update(JSON.stringify(descriptor)+'\n');
   await onChunk(Object.freeze(descriptor));
   if(partitionMode==='AST_BOUNDARY')grammarBoundaryChunks++;else byteFallbackChunks++;
   offset=endByte;count++;
  }
  const after=await fd.stat({bigint:true});
  if(signal?.aborted||before.dev!==after.dev||before.ino!==after.ino||before.size!==after.size||
     before.mtimeNs!==after.mtimeNs||before.ctimeNs!==after.ctimeNs||fileHash.digest('hex')!==entry.sha256){
   throw Error('SOURCE_INTEGRITY_FAILED');
  }
  return {
   status:'CHUNKS_VERIFIED',revisionSha256,sourcePath:entry.path,sourceHash:entry.sha256,
   bytes:entry.bytes,chunkCount:count,chunkManifestSha256:manifestHash.digest('hex'),
   partitioning:'GRAMMAR_AWARE_WITH_BOUNDED_BYTE_FALLBACK',parserEvidenceSha256,runtimeSha256:parserEvidence.runtimeSha256,
   grammarSha256:parserEvidence.grammarSha256,language:parserEvidence.language,
   languageVersion:parserEvidence.languageVersion,grammarBoundaryChunks,byteFallbackChunks,
   analysisComplete:false,testingComplete:false
  };
 }finally{await fd.close();}
}
