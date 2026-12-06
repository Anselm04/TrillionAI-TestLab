import {createHash,randomUUID} from 'node:crypto';
import {mkdir,copyFile,chmod,rm,lstat,realpath} from 'node:fs/promises';
import {resolve,join,dirname,relative,isAbsolute,sep} from 'node:path';
import {HcieSourceStore,snapshotSource} from './hcie-source-store.js';
import {executeRun,resolveProject} from './core.js';
const sha=/^[a-f0-9]{64}$/;
const pinnedImage=/^[a-zA-Z0-9][a-zA-Z0-9./:_-]{0,200}@sha256:[a-f0-9]{64}$/;
export function sourceManifestDigest(entries){
 const rows=entries.map(e=>{
  if(typeof e.path!=='string'||!e.path||e.path.includes('\\')||e.path.includes('\0')||e.path.split('/').some(p=>!p||p==='.'||p==='..')||!sha.test(e.sha256??'')||!Number.isSafeInteger(e.bytes)||e.bytes<0)throw Error('Invalid source manifest');
  return {path:e.path,sha256:e.sha256,bytes:e.bytes};
 }).sort((a,b)=>Buffer.compare(Buffer.from(a.path),Buffer.from(b.path)));
 if(!rows.length||new Set(rows.map(x=>x.path)).size!==rows.length)throw Error('Empty or duplicate source manifest');
 const hash=createHash('sha256').update('testlab-source-manifest-v1\n');
 for(const row of rows)hash.update(JSON.stringify(row)+'\n');
 return hash.digest('hex');
}
// Trusted operator-prepared projects only. This establishes immutable input
// identity; it does not upgrade Docker to isolation for hostile submissions.
export async function withImmutableSource({workspaceRoot,snapshotRoot,project,revisionSha256,limits={},checkCapacity=async()=>true}={},use){
 if(!sha.test(revisionSha256??'')||typeof snapshotRoot!=='string'||!isAbsolute(snapshotRoot)||typeof use!=='function')throw Error('Pinned revision and private snapshot root required');
 const source=await resolveProject(workspaceRoot,project),root=resolve(snapshotRoot);
 await mkdir(root,{recursive:true,mode:0o700});
 const stat=await lstat(root);
 const rel=relative(source,root),inverse=relative(root,source);
 const within=p=>!p||p!=='..'&&!p.startsWith('..'+sep)&&!isAbsolute(p);
 if(!stat.isDirectory()||(stat.mode&0o077)!==0||await realpath(root)!==root||within(rel)||within(inverse))throw Error('Separate private canonical snapshot root required');
 const temp=join(root,randomUUID()),objects=join(temp,'objects'),work=join(temp,'source');
 await mkdir(work,{recursive:true,mode:0o700});
 const store=new HcieSourceStore(objects),entries=[],directories=new Set([work]);
 try{
  for await(const entry of snapshotSource({maxTotalBytes:256*1024*1024,...limits,sourceRoot:source,store,checkCaptureCapacity:checkCapacity})){
   if(entry.status!=='INDEXED')throw Error('Complete source snapshot required');
   entries.push(entry);
   const dest=join(work,entry.path);
   await mkdir(dirname(dest),{recursive:true,mode:0o700});
   await copyFile(join(objects,entry.sha256),dest);
   // The private snapshot parent remains 0700 on the host. Within the
   // read-only bind mount, Docker's unprivileged UID must be able to read.
   await chmod(dest,0o444);
   let dir=dirname(dest);while(dir!==temp){directories.add(dir);if(dir===work)break;dir=dirname(dir);}
  }
  const actual=sourceManifestDigest(entries);
  if(actual!==revisionSha256)throw Error('Submitted revision does not match the approved manifest');
  for(const dir of directories)await chmod(dir,0o555);
  if(await checkCapacity()!==true)throw Error('Source execution resource budget unavailable');
  return await use({workspaceRoot:temp,sourcePath:work,entries:structuredClone(entries),
   sourceRevision:{status:'SNAPSHOT_VERIFIED',sha:actual,algorithm:'sha256',manifestVersion:1,fileCount:entries.length,bytes:entries.reduce((n,e)=>n+e.bytes,0)}});
 }finally{
  for(const dir of directories)await chmod(dir,0o700).catch(()=>{});
  await rm(temp,{recursive:true,force:true});
 }
}
export async function executeImmutableNodeRun(options={}){
 if(!pinnedImage.test(options.image??''))throw Error('Pinned revision, image and private snapshot root required');
 return withImmutableSource(options,({workspaceRoot,sourceRevision})=>executeRun({workspaceRoot,reportRoot:options.reportRoot,project:'source',displayProject:options.project,image:options.image,runner:options.runner,sourceRevision}));
}
