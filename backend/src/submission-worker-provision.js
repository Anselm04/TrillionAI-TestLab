import {mkdir,lstat,realpath,open,rm,rename,copyFile} from 'node:fs/promises';
import {join,resolve,relative,isAbsolute,sep,dirname} from 'node:path';
import {randomUUID} from 'node:crypto';
import {HcieSourceStore,snapshotSource} from './hcie-source-store.js';
import {sourceManifestDigest} from './immutable-node-runner.js';
import {nodeProfileDefinition} from './node-execution-review.js';
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const inside=(a,b)=>{const r=relative(a,b);return !r||(!isAbsolute(r)&&r!=='..'&&!r.startsWith('..'+sep));};
async function privateRoot(p){
 if(typeof p!=='string'||resolve(p)!==p||await realpath(p)!==p)throw Error('Canonical provisioning root required');
 const s=await lstat(p);
 if(!s.isDirectory()||s.uid!==process.getuid?.()||(s.mode&0o077)!==0)throw Error('Private provisioning root required');
}
async function syncDir(path){const fd=await open(path,'r');try{await fd.sync();}finally{await fd.close();}}
// Trusted operator provisioning only. This does not modify running worker
// registries or authorize customer requests. All three roots are private and
// must have no concurrent untrusted writers.
export async function provisionSubmissionProject({admission,tenantId,submissionId,intakeRoot,workspaceRoot,scratchRoot,guestPolicy,checkCapacity,signal}={}){
 if(!uuid.test(submissionId??'')||typeof admission?.get!=='function'||typeof checkCapacity!=='function')throw Error('Invalid provisioning request');
 const row=admission.get(tenantId,submissionId);
 if(!row||row.tenantId!==tenantId||row.state!=='STAGED'||!uuid.test(row.stagedId??''))throw Error('Verified submission required');
 const profile={id:'submission-'+row.stagedId,project:row.stagedId,revisionSha256:row.revisionSha256,kernelSha256:guestPolicy?.kernelSha256,initrdSha256:guestPolicy?.initrdSha256,acceleration:guestPolicy?.acceleration??'tcg',testTimeoutMs:guestPolicy?.testTimeoutMs??30000};
 nodeProfileDefinition(profile);
 const guard=async()=>{signal?.throwIfAborted();if(await checkCapacity()!==true)throw Error('Provisioning capacity unavailable');signal?.throwIfAborted();};
 const roots=[intakeRoot,workspaceRoot,scratchRoot];
 for(const p of roots)await privateRoot(p);
 for(let i=0;i<roots.length;i++)for(let j=i+1;j<roots.length;j++)if(inside(roots[i],roots[j])||inside(roots[j],roots[i]))throw Error('Separate provisioning roots required');
 await guard();
 const src=join(intakeRoot,row.stagedId,'source'),dest=join(workspaceRoot,row.stagedId),temp=join(workspaceRoot,'.provision-'+randomUUID()),scratch=join(scratchRoot,randomUUID());
 if(await realpath(src)!==src)throw Error('Canonical staged source required');
 // No replacement of existing projects, including empty directories.
 try{await lstat(dest);throw Error('Worker project already exists');}catch(e){if(e.code!=='ENOENT')throw e;}
 await mkdir(temp,{mode:0o700});
 try{
  await mkdir(scratch,{mode:0o700});
  const store=new HcieSourceStore(scratch),entries=[],dirs=new Set([temp]);let bytes=0;
  for await(const entry of snapshotSource({sourceRoot:src,store,maxFiles:10000,maxDirectories:100000,maxFileBytes:16*1024*1024,maxTotalBytes:256*1024*1024,signal,checkCaptureCapacity:async()=>{await guard();return true;}})){
   if(entry.status!=='INDEXED')throw Error('Complete staged source required');
   await guard();entries.push(entry);bytes+=entry.bytes;
   const target=join(temp,entry.path);await mkdir(dirname(target),{recursive:true,mode:0o700});
   await copyFile(join(scratch,entry.sha256),target);
   const fd=await open(target,'r+');try{await fd.chmod(0o400);await fd.sync();}finally{await fd.close();}
   let dir=dirname(target);while(dir!==temp){dirs.add(dir);dir=dirname(dir);}
  }
  if(entries.length!==row.fileCount||bytes!==row.totalBytes||sourceManifestDigest(entries)!==row.revisionSha256)throw Error('Staged source integrity mismatch');
  for(const dir of [...dirs].sort((a,b)=>b.length-a.length))await syncDir(dir);
  await guard();
  const current=admission.get(tenantId,submissionId);
  if(!current||current.state!=='STAGED'||current.stagedId!==row.stagedId||current.revisionSha256!==row.revisionSha256)throw Error('Submission changed before provisioning');
  // Single trusted provisioning writer per workspace is required.
  try{await lstat(dest);throw Error('Worker project already exists');}catch(e){if(e.code!=='ENOENT')throw e;}
  await rename(temp,dest);await syncDir(workspaceRoot);
  return {tenantId,submissionId,stagedId:row.stagedId,profile};
 }finally{await rm(temp,{recursive:true,force:true});await rm(scratch,{recursive:true,force:true});}
}
