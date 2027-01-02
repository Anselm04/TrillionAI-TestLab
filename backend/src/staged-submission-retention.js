import {createHash} from 'node:crypto';
import {constants} from 'node:fs';
import {lstat,open,opendir,realpath} from 'node:fs/promises';
import {join,relative,isAbsolute,sep} from 'node:path';
import {requirePrivateDirectory,readProtectedConfig} from './protected-config.js';
import {validateSubmissionManifest} from './submission-manifest.js';
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const sha=/^[0-9a-f]{64}$/;
const flag=constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK;
const metadataKeys=['dev','ino','size','mtimeNs','ctimeNs','mode','nlink','uid'];
const equal=(a,b)=>metadataKeys.every(k=>a[k]===b[k]);
const inside=(parent,path)=>{const r=relative(parent,path);return !r||(!isAbsolute(r)&&r!=='..'&&!r.startsWith('..'+sep));};
const requireCustody=condition=>{if(!condition)throw Error('Staged submission custody not confirmed');};
const digest=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
export function stagedSubmissionRows(database,tenantId){
 const rows=database.prepare('SELECT id,tenant,revision,bytes,files,state,staged_id AS stagedId FROM submissions WHERE tenant=? ORDER BY id COLLATE BINARY LIMIT 1001').all(tenantId);
 requireCustody(rows.length<=1000);
 return rows.map(row=>({...row}));
}
async function observeDir(path,seen){
 const info=await lstat(path,{bigint:true});
 requireCustody(info.isDirectory()&&info.uid===BigInt(process.getuid())&&(info.mode&0o077n)===0n&&await realpath(path)===path);
 if(seen.has(path))requireCustody(equal(seen.get(path),info));else seen.set(path,info);
}
async function verifyFile(path,expected,seen){
 const fd=await open(path,flag);
 try{
  const before=await fd.stat({bigint:true});
  requireCustody(before.isFile()&&before.uid===BigInt(process.getuid())&&before.nlink===1n&&(before.mode&0o377n)===0n&&before.size===BigInt(expected.bytes));
  const hash=createHash('sha256'),buf=Buffer.alloc(65536);let offset=0;
  while(offset<expected.bytes){const {bytesRead}=await fd.read(buf,0,Math.min(buf.length,expected.bytes-offset),offset);requireCustody(bytesRead>0);hash.update(buf.subarray(0,bytesRead));offset+=bytesRead;}
  requireCustody(hash.digest('hex')===expected.sha256&&equal(before,await fd.stat({bigint:true}))&&equal(before,await lstat(path,{bigint:true})));
  seen.set(path,before);
 }finally{await fd.close();}
}
// Read-only bounded review of known tenant-owned staged paths on an inactive
// operator-protected restore. Does not enumerate other tenants' source.
export async function observeStagedSubmissionCustody({root,workspaceRoot,tenantId,rows}={}){
 try{
  await requirePrivateDirectory(root);
  const workspace=await realpath(workspaceRoot);
  requireCustody(!inside(workspace,root)&&!inside(root,workspace)&&Array.isArray(rows)&&rows.length<=1000);
  const seen=new Map(),ids=new Set(),staged=new Set(),projection=[];
  await observeDir(root,seen);
  let retainedBytes=0,retainedFiles=0,pending=0;
  for(const row of rows){
   requireCustody(row.tenant===tenantId&&uuid.test(row.id)&&!ids.has(row.id)&&sha.test(row.revision)&&Number.isSafeInteger(row.bytes)&&row.bytes>=0&&Number.isSafeInteger(row.files)&&row.files>=1&&['RESERVED','STAGED','UNCERTAIN'].includes(row.state));
   ids.add(row.id);
   if(row.state!=='STAGED'){requireCustody(row.stagedId===null);pending++;continue;}
   requireCustody(uuid.test(row.stagedId)&&!staged.has(row.stagedId)&&row.bytes<=256*1024*1024&&row.files<=10000);
   staged.add(row.stagedId);retainedBytes+=row.bytes;retainedFiles+=row.files;
   requireCustody(retainedBytes<=512*1024*1024&&retainedFiles<=20000);
   const dir=join(root,row.stagedId),source=join(dir,'source'),metadata=join(dir,'manifest.json');
   await observeDir(dir,seen);await observeDir(source,seen);
   const before=await lstat(metadata,{bigint:true});
   const m=await readProtectedConfig(metadata,{maximumBytes:1024*1024});
   requireCustody(equal(before,await lstat(metadata,{bigint:true}))&&Object.keys(m).sort().join(',')==='entries,fileCount,id,revisionSha256,submissionKey,tenantId,totalBytes');
   seen.set(metadata,before);
   requireCustody(Array.isArray(m.entries)&&m.entries.every(e=>e&&Object.keys(e).sort().join(',')==='bytes,path,sha256'));
   const actual=validateSubmissionManifest({tenantId,entries:m.entries.map(e=>({...e,type:'file'}))});
   requireCustody(m.id===row.stagedId&&m.tenantId===tenantId&&m.revisionSha256===row.revision&&actual.revisionSha256===row.revision&&m.submissionKey===actual.submissionKey&&m.totalBytes===row.bytes&&m.fileCount===row.files&&actual.totalBytes===row.bytes&&actual.fileCount===row.files);
   const entries=new Map(actual.entries.map(e=>[e.path,e])),dirs=new Set(['']);
   for(const e of actual.entries){const parts=e.path.split('/');for(let i=1;i<parts.length;i++)dirs.add(parts.slice(0,i).join('/'));}
   const remaining=new Set(entries.keys()),remainingDirs=new Set(dirs);
   async function walk(path,rel){
    requireCustody(remainingDirs.delete(rel));await observeDir(path,seen);
    for await(const child of await opendir(path)){
     const name=rel?rel+'/'+child.name:child.name,target=join(path,child.name);
     if(child.isDirectory())await walk(target,name);
     else{requireCustody(child.isFile()&&remaining.delete(name));await verifyFile(target,entries.get(name),seen);}
    }
   }
   // Ignore neither additional files nor unknown subdirectories in this stage.
   const top=[];for await(const child of await opendir(dir))top.push(child.name);
   requireCustody(top.sort().join(',')==='manifest.json,source');
   await walk(source,'');requireCustody(remaining.size===0&&remainingDirs.size===0);
   projection.push([row.id,row.stagedId,row.revision,row.bytes,row.files]);
  }
  for(const [path,before] of seen)requireCustody(equal(before,await lstat(path,{bigint:true})));
  return {status:'STAGED_SUBMISSION_FILES_MATCHED',custodySha256:digest(['testlab-staged-submission-retention-v1',tenantId,projection]),stagedCount:staged.size,retainedFiles,retainedBytes,pendingReservations:pending,disposition:'RETAIN_TENANT_CUSTODY',deletionAuthorized:false};
 }catch{throw Error('Staged submission custody not confirmed');}
}
