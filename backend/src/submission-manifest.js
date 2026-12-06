import {createHash} from 'node:crypto';
import {sourceManifestDigest} from './immutable-node-runner.js';

const tenantPattern=/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/;
// Validate untrusted file manifests before materialization. Archive parsing,
// authorization and durable admission belong to separate trusted boundaries.
export function validateSubmissionManifest({tenantId,entries,maxFiles=10000,maxFileBytes=16*1024*1024,maxTotalBytes=256*1024*1024}={}){
 if(typeof tenantId!=='string'||!tenantPattern.test(tenantId)||
 ![maxFiles,maxFileBytes,maxTotalBytes].every(x=>Number.isSafeInteger(x)&&x>0)||
 !Array.isArray(entries)||!entries.length||entries.length>Math.min(maxFiles,100000))
  throw Error('Invalid submission admission');
 const paths=new Map(),directories=new Map();let total=0;
 const rows=[];
 for(const entry of entries){
  if(!entry||Object.keys(entry).sort().join(',')!=='bytes,path,sha256,type'||entry.type!=='file'||
   typeof entry.path!=='string'||Buffer.byteLength(entry.path)>4096||
   !Number.isSafeInteger(entry.bytes)||entry.bytes<0||entry.bytes>maxFileBytes||
   typeof entry.sha256!=='string'||!/^[a-f0-9]{64}$/.test(entry.sha256))
   throw Error('Unsupported submission entry');
  const parts=entry.path.split('/');
  if(parts.length>64||parts.some(p=>!p||p==='.'||p==='..'||Buffer.byteLength(p)>255||
    /[\\:\x00-\x1f\x7f]/.test(p)||/[. ]$/.test(p)||p.normalize('NFC')!==p||Buffer.from(p,'utf8').toString('utf8')!==p||
    /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(p)))
   throw Error('Unsafe submission path');
  const canonical=entry.path.toLowerCase();
  if(paths.has(canonical)||directories.has(canonical))throw Error('Conflicting submission path');
  for(let i=1;i<parts.length;i++){
   const spelling=parts.slice(0,i).join('/'),parent=spelling.toLowerCase();
   if(paths.has(parent)||(directories.has(parent)&&directories.get(parent)!==spelling))throw Error('Conflicting submission path');
   directories.set(parent,spelling);
  }
  paths.set(canonical,entry.path);
  if(entry.bytes>maxTotalBytes-total)throw Error('Submission byte budget exceeded');
  total+=entry.bytes;
  rows.push({path:entry.path,sha256:entry.sha256,bytes:entry.bytes});
 }
 const revisionSha256=sourceManifestDigest(rows);
 const submissionKey=createHash('sha256').update(JSON.stringify(['testlab-submission-v1',tenantId,revisionSha256])).digest('hex');
 return {tenantId,revisionSha256,submissionKey,fileCount:rows.length,totalBytes:total,entries:rows};
}
