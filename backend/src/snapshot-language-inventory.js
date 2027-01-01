import {createHash} from 'node:crypto';
import {constants} from 'node:fs';
import {open, realpath} from 'node:fs/promises';
import {isAbsolute, join} from 'node:path';
import {sourceManifestDigest} from './immutable-node-runner.js';
import {identifySourceLanguage, listLanguageCatalog} from './language-intelligence.js';

const registered = new Set(listLanguageCatalog().map(({id})=>id));
const limit = 4 * 1024 * 1024;
const boundedCount = n => Number.isSafeInteger(n) && n >= 0 && n <= 100000;
const fields = ['schemaVersion','scope','revisionSha256','inventorySha256','fileCount',
  'languages','conflicts','unidentified','excluded','semanticAnalysis'].sort().join();

export function validLanguageInventory(value, sourceRevision) {
  if (!value || Object.keys(value).sort().join() !== fields ||
      value.schemaVersion !== 1 || value.scope !== 'SOURCE_IDENTIFICATION_ONLY' ||
      value.semanticAnalysis !== 'NOT_PERFORMED' || value.revisionSha256 !== sourceRevision?.sha ||
      ![value.inventorySha256,value.revisionSha256].every(x=>typeof x==='string' && /^[a-f0-9]{64}$/.test(x)) ||
      ![value.fileCount,value.conflicts,value.unidentified,value.excluded].every(boundedCount) ||
      !value.fileCount || value.fileCount !== sourceRevision.fileCount ||
      !Array.isArray(value.languages) || value.languages.length > registered.size) return false;
  let count=value.conflicts+value.unidentified+value.excluded;
  let previous='';
  for (const row of value.languages) {
    if (!row || Object.keys(row).sort().join() !== 'files,id' ||
        !registered.has(row.id) || row.id <= previous || !boundedCount(row.files) || !row.files) return false;
    count+=row.files;
    previous=row.id;
  }
  return count===value.fileCount;
}

// Invoked only inside withImmutableSource, on its private read-only copy.
// Hash the ordered per-file observations without publishing paths or content.
export async function inventorySnapshot({sourcePath,entries,sourceRevision}, {signal,checkCapacity}={}) {
  if (!isAbsolute(sourcePath) || !Array.isArray(entries) || !boundedCount(entries.length) ||
      entries.length!==sourceRevision?.fileCount || sourceManifestDigest(entries)!==sourceRevision.sha ||
      await realpath(sourcePath)!==sourcePath) throw Error('Invalid snapshot inventory scope');
  const digest=createHash('sha256').update('testlab-source-identification-v1\n');
  const counts=new Map();
  let conflicts=0,unidentified=0,excluded=0;
  const rows=[...entries].sort((a,b)=>Buffer.compare(Buffer.from(a.path),Buffer.from(b.path)));
  for (const entry of rows) {
    signal?.throwIfAborted();
    if (await checkCapacity()!==true) throw Error('Language inventory paused');
    signal?.throwIfAborted();
    const {path,bytes,sha256}=entry;
    if (bytes>limit || path.length>4096) {
      excluded++;
      digest.update(JSON.stringify([path,sha256,bytes,'EXCLUDED_BY_LIMIT'])+'\n');
      continue;
    }
    const file=join(sourcePath,path);
    if (await realpath(file)!==file) throw Error('Unexpected snapshot path');
    const handle=await open(file,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
    try {
      const stat=await handle.stat();
      if (!stat.isFile() || stat.size!==bytes || (stat.mode&0o222)) throw Error('Unexpected snapshot file');
      const data=Buffer.alloc(bytes);
      let offset=0;
      while (offset<bytes) {
        signal?.throwIfAborted();
        const {bytesRead}=await handle.read(data,offset,bytes-offset,offset);
        if (!bytesRead) throw Error('Incomplete snapshot read');
        offset+=bytesRead;
      }
      const result=identifySourceLanguage({path,bytes:data});
      if (result.sourceSha256!==sha256) throw Error('Snapshot language source mismatch');
      digest.update(JSON.stringify(result)+'\n');
      if (result.status==='CONFLICT') conflicts++;
      else if (result.status==='UNIDENTIFIED') unidentified++;
      else if (result.status==='IDENTIFIED') counts.set(result.language,(counts.get(result.language)??0)+1);
      else throw Error('Unknown language identification outcome');
    } finally {
      await handle.close();
    }
  }
  signal?.throwIfAborted();
  const result={schemaVersion:1,scope:'SOURCE_IDENTIFICATION_ONLY',revisionSha256:sourceRevision.sha,
    inventorySha256:digest.digest('hex'),fileCount:rows.length,
    languages:[...counts.keys()].sort().map(id=>({id,files:counts.get(id)})),
    conflicts,unidentified,excluded,semanticAnalysis:'NOT_PERFORMED'};
  if (!validLanguageInventory(result,sourceRevision)) throw Error('Incomplete language inventory');
  return result;
}
