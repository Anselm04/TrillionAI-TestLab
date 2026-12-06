import {createHash,randomUUID} from 'node:crypto';
import {mkdir,open,lstat,realpath,rename,rm} from 'node:fs/promises';
import {resolve,join,dirname} from 'node:path';
import {validateSubmissionManifest} from './submission-manifest.js';

// Trusted intake service only: root must not be writable by customer processes.
// No archive extraction, links, executable metadata or client-selected paths.
export async function stageSubmission({root,tenantId,entries,readChunks,signal,checkCapacity=async()=>true,limits={}}={}){
 if(typeof root!=='string'||resolve(root)!==root||typeof readChunks!=='function'||typeof checkCapacity!=='function')throw Error('Protected intake configuration required');
 const manifest=validateSubmissionManifest({...limits,tenantId,entries});
 const stat=await lstat(root);
 if(!stat.isDirectory()||await realpath(root)!==root||stat.uid!==process.getuid?.()||(stat.mode&0o077)!==0)throw Error('Private intake root required');
 const id=randomUUID(),temporary=join(root,'.'+id),destination=join(root,id);
 const guard=async()=>{signal?.throwIfAborted();if(await checkCapacity()!==true)throw Error('Intake capacity unavailable');signal?.throwIfAborted();};
 await guard();await mkdir(temporary,{mode:0o700});
 try{
  const source=join(temporary,'source');await mkdir(source,{mode:0o700});
  for(const entry of manifest.entries){
   await guard();
   const target=join(source,entry.path);await mkdir(dirname(target),{recursive:true,mode:0o700});
   const fd=await open(target,'wx',0o600);
   try{
    const hash=createHash('sha256');let count=0;
    for await(const chunk of await readChunks(entry.path,signal)){
     await guard();
     if(!(chunk instanceof Uint8Array)||chunk.byteLength>1024*1024||chunk.byteLength>entry.bytes-count)throw Error('Submission content limit');
     const bytes=Buffer.from(chunk);hash.update(bytes);count+=bytes.length;
     let offset=0;while(offset<bytes.length){const w=await fd.write(bytes,offset,bytes.length-offset,null);if(!w.bytesWritten)throw Error('Submission write failed');offset+=w.bytesWritten;}
    }
    if(count!==entry.bytes||hash.digest('hex')!==entry.sha256)throw Error('Submission digest mismatch');
    await fd.chmod(0o400);await fd.sync();
   }finally{await fd.close();}
  }
  const metadata=await open(join(temporary,'manifest.json'),'wx',0o600);
  try{await metadata.writeFile(JSON.stringify({...manifest,id}));await metadata.sync();}finally{await metadata.close();}
  await guard();
  // Sync each directory before publishing the complete tree.
  const dirs=new Set([temporary,source]);
  for(const entry of manifest.entries){let dir=dirname(join(source,entry.path));while(dir!==temporary){dirs.add(dir);dir=dirname(dir);}}
  for(const dir of [...dirs].sort((a,b)=>b.length-a.length)){const fd=await open(dir,'r');try{await fd.sync();}finally{await fd.close();}}
  await rename(temporary,destination);
  const parent=await open(root,'r');try{await parent.sync();}finally{await parent.close();}
  return {id,tenantId,revisionSha256:manifest.revisionSha256,submissionKey:manifest.submissionKey,fileCount:manifest.fileCount,totalBytes:manifest.totalBytes};
 }finally{await rm(temporary,{recursive:true,force:true});}
}
