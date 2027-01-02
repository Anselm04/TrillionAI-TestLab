import {createCipheriv,createDecipheriv,createHash,createPublicKey,randomBytes,randomUUID,sign,verify} from 'node:crypto';
import {constants,createWriteStream} from 'node:fs';
import {mkdir,mkdtemp,open,lstat,realpath,rename,rm,writeFile,statfs} from 'node:fs/promises';
import {join,isAbsolute,dirname,relative,resolve,sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {Transform} from 'node:stream';
import {pipeline} from 'node:stream/promises';
import {runGuestProcess} from './guest-sandbox.js';
const hash=b=>createHash('sha256').update(b).digest('hex');
const sha=/^[a-f0-9]{64}$/;
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const flags=constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK;
const inside=(root,path)=>{const p=relative(root,path);return !p||p!=='..'&&!p.startsWith('..'+sep)&&!isAbsolute(p);};
async function ensureStorage(path,bytes,reserveBytes=64*1024*1024){const s=await statfs(path,{bigint:true});if(s.bavail<0n||s.bsize<=0n||s.bavail*s.bsize<BigInt(bytes)+BigInt(reserveBytes))throw Error('Insufficient backup/restore storage');}
const logical=p=>typeof p==='string'&&p&&Buffer.byteLength(p)<=1024&&Buffer.from(p).toString('utf8')===p&&!isAbsolute(p)&&!p.includes('\\')&&!(/[\u0000-\u001f\u007f]/).test(p)&&p.split('/').length<=32&&!p.split('/').some(x=>!x||Buffer.byteLength(x)>255||x==='.'||x==='..')&&!p.startsWith('.testlab-restore');
function validateHierarchy(names,entries){
 const directories=new Set();
 for(const name of names){let i=name.lastIndexOf('/');while(i>0){const parent=name.slice(0,i);if(names.has(parent))throw Error('Conflicting file/directory paths');directories.add(parent);if(directories.size>20000)throw Error('Directory budget exceeded');i=name.lastIndexOf('/',i-1);}}
 // A restored SQLite database must open exactly as snapshotted. Reserving
 // both files and directory names prevents replay of an unrelated journal.
 for(const entry of entries){
  if(entry.kind!=='sqlite')continue;
  const path=entry.path;
  for(const suffix of ['-journal','-wal','-shm']){
   if(names.has(path+suffix)||directories.has(path+suffix))throw Error('SQLite sidecar conflicts with restored snapshot');
  }
 }
}
function deadlineSignal(signal,maxDurationMs){
 if(!Number.isSafeInteger(maxDurationMs)||maxDurationMs<1000||maxDurationMs>900000)throw Error('Invalid backup deadline');
 const deadline=AbortSignal.timeout(maxDurationMs);return signal?AbortSignal.any([signal,deadline]):deadline;
}
const signerId=k=>hash(k.export({type:'spki',format:'der'}));
const same=(a,b)=>a.dev===b.dev&&a.ino===b.ino&&a.size===b.size&&a.mtimeNs===b.mtimeNs&&a.ctimeNs===b.ctimeNs;
async function privateRoot(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Absolute private root required');
 try{await mkdir(path,{mode:0o700});}catch(e){if(e.code!=='EEXIST')throw e;}
 const s=await lstat(path);
 if(!s.isDirectory()||(s.mode&0o077)!==0||s.uid!==process.getuid?.()||await realpath(path)!==path)throw Error('Private canonical root required');
 for(const entry of [path,dirname(path)]){const fd=await open(entry,'r');try{await fd.sync();}finally{await fd.close();}}
 return path;
}
async function smallFile(path,limit){
 const fd=await open(path,flags);
 try{
  const s=await fd.stat({bigint:true});if(!s.isFile()||s.size>BigInt(limit))throw Error('Backup metadata limit');
  const size=Number(s.size),bytes=Buffer.alloc(size+1);let offset=0;
  while(offset<bytes.length){const {bytesRead}=await fd.read(bytes,offset,bytes.length-offset,offset);if(!bytesRead)break;offset+=bytesRead;}
  if(offset!==size||!same(s,await fd.stat({bigint:true})))throw Error('Backup metadata changed');
  return bytes.subarray(0,size);
 }finally{await fd.close();}
}
const aad=(backupId,path,digest)=>Buffer.from('testlab-backup-file-v1\0'+backupId+'\0'+path+'\0'+digest);
async function encryptFile(source,destination,{key,backupId,path,maxBytes,signal,kind}){
 if(await realpath(source)!==source)throw Error('Canonical source file required');
 const input=await open(source,flags);let output;
 try{
  const before=await input.stat({bigint:true});if(!before.isFile()||before.size>BigInt(maxBytes))throw Error('File budget exceeded');
  if(kind==='file'){
   const header=Buffer.alloc(16),read=await input.read(header,0,16,0);
   if(read.bytesRead===16&&header.equals(Buffer.from('SQLite format 3\0')))throw Error('SQLite sources require an online database snapshot');
  }
  // First establish an immutable-byte digest. The second pass must match the
  // same descriptor metadata and content before any backup is published.
  const plainHash=createHash('sha256'),buffer=Buffer.alloc(65536);let position=0;
  while(position<Number(before.size)){if(signal?.aborted)throw Error('Cancelled');const {bytesRead}=await input.read(buffer,0,Math.min(buffer.length,Number(before.size)-position),position);if(!bytesRead)throw Error('Short source read');plainHash.update(buffer.subarray(0,bytesRead));position+=bytesRead;}
  const plainSha256=plainHash.digest('hex'),nonce=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,nonce);
  cipher.setAAD(aad(backupId,path,plainSha256));
  const actualPlain=createHash('sha256'),cipherHash=createHash('sha256');let bytes=0;
  await pipeline(input.createReadStream({autoClose:true,start:0}),new Transform({transform(chunk,encoding,done){bytes+=chunk.length;if(bytes>maxBytes)return done(Error('File budget exceeded'));actualPlain.update(chunk);done(null,chunk);}}),cipher,new Transform({transform(chunk,encoding,done){cipherHash.update(chunk);done(null,chunk);}}),createWriteStream(destination,{flags:'wx',mode:0o600}),{signal});
  if(bytes!==Number(before.size)||actualPlain.digest('hex')!==plainSha256||!same(before,await lstat(source,{bigint:true})))throw Error('Source changed during backup');
  output=await open(destination,'r');
  await output.sync();
  return {path,bytes,sha256:plainSha256,cipherSha256:cipherHash.digest('hex'),nonce:nonce.toString('hex'),tag:cipher.getAuthTag().toString('hex')};
 }finally{await input.close().catch(()=>{});await output?.close();}
}
function validateKeys(key,publicKey){if(!Buffer.isBuffer(key)||key.length!==32||publicKey?.type!=='public'||publicKey.asymmetricKeyType!=='ed25519')throw Error('Independent AES-256 and Ed25519 trust material required');}
// Explicit operator-selected paths only. SQLite is snapshotted through its
// online backup API; copying a live main DB without its WAL is never accepted.
export async function createProtectedBackup({files=[],databases=[],backupRoot,encryptionKey,signingKey,maxBytes=512*1024*1024,maxFileBytes=128*1024*1024,maxDurationMs=300000,sqliteStagingRoot='/dev/shm',signal}={}){
 signal=deadlineSignal(signal,maxDurationMs);
 if(signingKey?.type!=='private'||signingKey.asymmetricKeyType!=='ed25519')throw Error('Backup signer required');
 const publicKey=createPublicKey(signingKey);validateKeys(encryptionKey,publicKey);
 if(!Array.isArray(files)||!Array.isArray(databases)||!files.length&&!databases.length||files.length+databases.length>10000||!Number.isSafeInteger(maxBytes)||maxBytes<1||maxBytes>1024*1024*1024||!Number.isSafeInteger(maxFileBytes)||maxFileBytes<4096||maxFileBytes>512*1024*1024)throw Error('Invalid backup budget');
 const configured=[...files.map(x=>({...x,kind:'file'})),...databases.map(x=>({...x,kind:'sqlite'}))],names=new Set();
 for(const item of configured){if(!logical(item?.name)||names.has(item.name)||typeof item.path!=='string'||!isAbsolute(item.path))throw Error('Invalid backup source');names.add(item.name);}
 validateHierarchy(names,configured.map(({name,kind})=>({path:name,kind})));
 const root=await privateRoot(backupRoot),backupId=randomUUID(),stage=join(root,'.stage-'+backupId),final=join(root,backupId);
 await ensureStorage(root,maxBytes+32*1024*1024+configured.length*4096);
 await mkdir(join(stage,'objects'),{recursive:true,mode:0o700});let committed=false,plaintextStage=null;
 try{
  const entries=[];let totalBytes=0;
  for(const item of configured){
   if(signal?.aborted)throw Error('Cancelled');
   await ensureStorage(root,maxBytes-totalBytes+32*1024*1024+(configured.length-entries.length)*4096);
   let source=item.path;
   if(item.kind==='sqlite'){
    if(!plaintextStage){
     if(typeof sqliteStagingRoot!=='string'||!isAbsolute(sqliteStagingRoot)||inside(root,sqliteStagingRoot)||inside(sqliteStagingRoot,root)||await realpath(sqliteStagingRoot)!==sqliteStagingRoot||!(await lstat(sqliteStagingRoot)).isDirectory()||(await statfs(sqliteStagingRoot,{bigint:true})).type!==0x01021994n)throw Error('SQLite plaintext staging requires separate canonical Linux tmpfs');
     plaintextStage=await mkdtemp(join(sqliteStagingRoot,'testlab-sqlite-'));
    }
    await ensureStorage(plaintextStage,Math.min(maxFileBytes,maxBytes-totalBytes),8*1024*1024);
    source=join(plaintextStage,'sqlite-'+randomUUID());
    const result=await runGuestProcess(process.execPath,[fileURLToPath(new URL('./sqlite-snapshot-child.mjs',import.meta.url)),item.path,source,String(Math.min(maxFileBytes,maxBytes-totalBytes))],{timeoutMs:30000,outputLimit:8192,signal});
    if(result.exitCode!==0||result.error||result.timedOut||result.truncated||result.cleanupVerified!==true||result.stdout.trim()!=='SQLITE_SNAPSHOT_VERIFIED')throw Error('SQLite snapshot unavailable');
   }
   const objectId=randomUUID(),entry=await encryptFile(source,join(stage,'objects',objectId+'.enc'),{key:encryptionKey,backupId,path:item.name,maxBytes:Math.min(maxFileBytes,maxBytes-totalBytes),signal,kind:item.kind});
   totalBytes+=entry.bytes;entries.push({...entry,objectId,kind:item.kind});
   if(item.kind==='sqlite')await rm(source);
  }
  const index=Buffer.from(JSON.stringify({version:1,backupId,entries}));if(index.length>32*1024*1024)throw Error('Backup index limit');
  const nonce=randomBytes(12),cipher=createCipheriv('aes-256-gcm',encryptionKey,nonce);cipher.setAAD(Buffer.from('testlab-backup-index-v1\0'+backupId));
  const encrypted=Buffer.concat([cipher.update(index),cipher.final()]);
  await writeFile(join(stage,'index.enc'),encrypted,{flag:'wx',mode:0o600});
  const body={version:1,backupId,createdAt:new Date().toISOString(),signerKeyId:signerId(publicKey),encryptionKeyId:hash(encryptionKey),fileCount:entries.length,totalBytes,
   consistency:'PER_DATABASE_SNAPSHOT_AND_STABLE_FILES',index:{bytes:encrypted.length,sha256:hash(encrypted),nonce:nonce.toString('hex'),tag:cipher.getAuthTag().toString('hex')}};
  const envelope={body,signature:sign(null,Buffer.from(JSON.stringify(body)),signingKey).toString('base64')},serialized=Buffer.from(JSON.stringify(envelope));
  await writeFile(join(stage,'manifest.json'),serialized,{flag:'wx',mode:0o600});
  for(const path of [join(stage,'index.enc'),join(stage,'manifest.json'),join(stage,'objects'),stage]){const fd=await open(path,'r');try{await fd.sync();}finally{await fd.close();}}
  if(plaintextStage){await rm(plaintextStage,{recursive:true,force:true});plaintextStage=null;}
  await rename(stage,final);committed=true;const directory=await open(root,'r');try{await directory.sync();}finally{await directory.close();}
  return {backupId,path:final,manifestSha256:hash(serialized),signerKeyId:body.signerKeyId,encryptionKeyId:body.encryptionKeyId,fileCount:entries.length,totalBytes,consistency:body.consistency};
 }finally{if(plaintextStage)await rm(plaintextStage,{recursive:true,force:true});if(!committed)await rm(stage,{recursive:true,force:true});}
}
// Check the synchronized file itself, not only the stream sent to the writer.
async function verifyRestoredFile(destination,entry,signal){
 const path=join(destination,entry.path);
 if(await realpath(path)!==path)throw Error('Restored path changed');
 const fd=await open(path,flags);
 try{
  const before=await fd.stat({bigint:true});
  if(!before.isFile()||before.nlink!==1n||before.uid!==BigInt(process.getuid())||
     (before.mode&0o077n)!==0n||before.size!==BigInt(entry.bytes))throw Error('Restored file changed');
  const hash=createHash('sha256'),buffer=Buffer.alloc(Math.min(entry.bytes,65536));
  let offset=0;
  while(offset<entry.bytes){
   signal.throwIfAborted();
   const {bytesRead}=await fd.read(buffer,0,Math.min(buffer.length,entry.bytes-offset),offset);
   if(!bytesRead)throw Error('Short restored file read');
   hash.update(buffer.subarray(0,bytesRead));offset+=bytesRead;
  }
  if(hash.digest('hex')!==entry.sha256||!same(before,await lstat(path,{bigint:true})))throw Error('Restored file changed');
 }finally{await fd.close();}
}

async function authenticatedBackupIndex({backupPath,encryptionKey,signerPublicKey,expectedManifestSha256,maxBytes=1024*1024*1024}={}){
 validateKeys(encryptionKey,signerPublicKey);
 if(typeof backupPath!=='string'||!isAbsolute(backupPath)||!sha.test(expectedManifestSha256??'')||!Number.isSafeInteger(maxBytes)||maxBytes<1||maxBytes>1024*1024*1024)throw Error('Pinned backup receipt and bounded restore required');
 if(await realpath(backupPath)!==backupPath||!(await lstat(backupPath)).isDirectory())throw Error('Canonical backup required');
 const bytes=await smallFile(join(backupPath,'manifest.json'),65536);
 if(hash(bytes)!==expectedManifestSha256)throw Error('Backup receipt mismatch');
 const envelope=JSON.parse(bytes),b=envelope.body;
 if(!b||b.version!==1||b.consistency!=='PER_DATABASE_SNAPSHOT_AND_STABLE_FILES'||!uuid.test(b.backupId??'')||b.signerKeyId!==signerId(signerPublicKey)||b.encryptionKeyId!==hash(encryptionKey)||typeof envelope.signature!=='string'||!(/^[A-Za-z0-9+/]{86}==$/).test(envelope.signature)||!verify(null,Buffer.from(JSON.stringify(b)),signerPublicKey,Buffer.from(envelope.signature,'base64'))||!Number.isInteger(b.fileCount)||b.fileCount<1||b.fileCount>10000||!Number.isSafeInteger(b.totalBytes)||b.totalBytes<0||b.totalBytes>maxBytes||!Number.isInteger(b.index?.bytes)||b.index.bytes<1||b.index.bytes>32*1024*1024||!sha.test(b.index.sha256??'')||!(/^[a-f0-9]{24}$/).test(b.index.nonce??'')||!(/^[a-f0-9]{32}$/).test(b.index.tag??''))throw Error('Backup signature, key or budget rejected');
 const encrypted=await smallFile(join(backupPath,'index.enc'),b.index.bytes);
 if(encrypted.length!==b.index.bytes||hash(encrypted)!==b.index.sha256)throw Error('Backup index mismatch');
 const decipher=createDecipheriv('aes-256-gcm',encryptionKey,Buffer.from(b.index.nonce,'hex'));decipher.setAAD(Buffer.from('testlab-backup-index-v1\0'+b.backupId));decipher.setAuthTag(Buffer.from(b.index.tag,'hex'));
 const index=JSON.parse(Buffer.concat([decipher.update(encrypted),decipher.final()]));
 if(index.version!==1||index.backupId!==b.backupId||!Array.isArray(index.entries)||index.entries.length!==b.fileCount)throw Error('Backup index rejected');
 const names=new Set(),objects=new Set();let total=0;
 for(const e of index.entries){
  if(!logical(e.path)||names.has(e.path)||!uuid.test(e.objectId??'')||objects.has(e.objectId)||!['file','sqlite'].includes(e.kind)||!Number.isSafeInteger(e.bytes)||e.bytes<0||e.bytes>512*1024*1024||![e.sha256,e.cipherSha256].every(x=>typeof x==='string'&&sha.test(x))||!(/^[a-f0-9]{24}$/).test(e.nonce??'')||!(/^[a-f0-9]{32}$/).test(e.tag??''))throw Error('Backup entry rejected');
  total+=e.bytes;if(total>maxBytes)throw Error('Restore budget exceeded');names.add(e.path);objects.add(e.objectId);
 }
 validateHierarchy(names,index.entries);
 if(total!==b.totalBytes)throw Error('Restore accounting mismatch');
 return {b,index};
}

// Compare the exact SQLite bytes inspected by a retention collector with
// the authenticated encrypted index of one independently pinned backup.
// This authenticates the inventory-to-manifest link, not physical storage,
// ciphertext availability, or completeness of the operator's source selection.
export async function verifyBackupStoreDigests({backupPath,encryptionKey,signerPublicKey,expectedManifestSha256,storeDigests,storeNames}={}){
 const {b,index}=await authenticatedBackupIndex({backupPath,encryptionKey,signerPublicKey,expectedManifestSha256});
 const keys=Object.keys(storeDigests??{}).sort();
 if(!keys.length||!storeNames||typeof storeNames!=='object'||Array.isArray(storeNames)||
    Object.keys(storeNames).sort().join(',')!==keys.join(',')||
    new Set(keys.map(name=>storeNames[name])).size!==keys.length)throw Error('Exact backup store mapping required');
 const entries=new Map(index.entries.map(entry=>[entry.path,entry]));
 for(const name of keys){
  const entry=entries.get(storeNames[name]);
  if(!entry||entry.kind!=='sqlite'||entry.sha256!==storeDigests[name])throw Error('Retention store does not match pinned backup');
 }
 return {status:'AUTHENTICATED_BACKUP_INDEX_MATCH',manifestSha256:expectedManifestSha256,
   signerKeyId:b.signerKeyId,backupId:b.backupId,
   storeMappingSha256:hash(JSON.stringify(keys.map(name=>[name,storeNames[name]]))),
   matchedStores:keys,backupConsistency:b.consistency,physicalCustodyVerified:false};
}

export async function restoreProtectedBackup({backupPath,restoreRoot,encryptionKey,signerPublicKey,expectedManifestSha256,signal,maxBytes=1024*1024*1024,maxDurationMs=300000}={}){
 signal=deadlineSignal(signal,maxDurationMs);
 const {b,index}=await authenticatedBackupIndex({backupPath,encryptionKey,signerPublicKey,expectedManifestSha256,maxBytes});
 if(await realpath(join(backupPath,'objects'))!==join(backupPath,'objects'))throw Error('Canonical backup objects required');
 if(typeof restoreRoot!=='string'||!isAbsolute(restoreRoot)||inside(backupPath,resolve(restoreRoot))||inside(resolve(restoreRoot),backupPath))throw Error('Separate backup and restore roots required');
 const root=await privateRoot(restoreRoot);await ensureStorage(root,b.totalBytes+b.fileCount*4096);
 const restoreId=randomUUID(),destination=join(root,'.stage-'+restoreId),published=join(root,restoreId);
 await mkdir(destination,{mode:0o700});const directories=new Set([destination]);let complete=false,restoredBytes=0;
 try{
  for(const e of index.entries){
   if(signal?.aborted)throw Error('Cancelled');
   await ensureStorage(root,b.totalBytes-restoredBytes+b.fileCount*4096);
   const input=await open(join(backupPath,'objects',e.objectId+'.enc'),flags);let output;
   try{
    const stat=await input.stat();if(!stat.isFile()||stat.size!==e.bytes)throw Error('Ciphertext size mismatch');
    const target=join(destination,e.path);await mkdir(dirname(target),{recursive:true,mode:0o700});
    let dir=dirname(target);while(dir!==destination){directories.add(dir);dir=dirname(dir);}
    const decrypt=createDecipheriv('aes-256-gcm',encryptionKey,Buffer.from(e.nonce,'hex'));decrypt.setAAD(aad(b.backupId,e.path,e.sha256));decrypt.setAuthTag(Buffer.from(e.tag,'hex'));
    const cipherHash=createHash('sha256'),plainHash=createHash('sha256');let count=0;
    await pipeline(input.createReadStream({autoClose:true}),new Transform({transform(chunk,encoding,done){count+=chunk.length;if(count>e.bytes)return done(Error('Ciphertext grew'));cipherHash.update(chunk);done(null,chunk);}}),decrypt,new Transform({transform(chunk,encoding,done){plainHash.update(chunk);done(null,chunk);}}),createWriteStream(target,{flags:'wx',mode:0o600}),{signal});
    if(count!==e.bytes||cipherHash.digest('hex')!==e.cipherSha256||plainHash.digest('hex')!==e.sha256)throw Error('Restored bytes mismatch');
    output=await open(target,'r');await output.sync();restoredBytes+=e.bytes;
   }finally{await input.close().catch(()=>{});await output?.close();}
  }
  for(const entry of index.entries){
   signal.throwIfAborted();
   await verifyRestoredFile(destination,entry,signal);
  }
  const receipt={version:1,backupId:b.backupId,manifestSha256:expectedManifestSha256,restoredFiles:b.fileCount,totalBytes:b.totalBytes,consistency:b.consistency,activationAuthorized:false};
  const receiptDirectory=join(destination,'.testlab-restore'),receiptPath=join(receiptDirectory,'receipt.json');
  await mkdir(receiptDirectory,{mode:0o700});directories.add(receiptDirectory);await writeFile(receiptPath,JSON.stringify(receipt),{flag:'wx',mode:0o600});
  const file=await open(receiptPath,'r');try{await file.sync();}finally{await file.close();}
  for(const path of [...directories].sort((a,b)=>b.length-a.length)){
   if(signal?.aborted)throw Error('Cancelled');const directory=await open(path,'r');try{await directory.sync();}finally{await directory.close();}
  }
  signal.throwIfAborted();
  await rename(destination,published);
  complete=true;
  const parent=await open(root,'r');try{await parent.sync();}finally{await parent.close();}
  return {...receipt,path:published};
 }finally{if(!complete)await rm(destination,{recursive:true,force:true});}
}
