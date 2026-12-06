import {generateKeyPairSync,randomBytes,createHash} from 'node:crypto';
import {mkdir,writeFile,open,lstat,realpath,opendir,rm} from 'node:fs/promises';
import {constants} from 'node:fs';
import {resolve,relative,isAbsolute,join,sep,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {loadServiceKey} from '../backend/src/service-keys.js';
import {createProtectedBackup,restoreProtectedBackup} from '../backend/src/protected-backup.js';
const [action,argument]=process.argv.slice(2);
const repository=resolve(fileURLToPath(new URL('..',import.meta.url)));
const inside=(root,path)=>{const p=relative(root,path);return !p||p!=='..'&&!p.startsWith('..'+sep)&&!isAbsolute(p);};
function outsideRepository(path){if(typeof path!=='string'||!isAbsolute(path)||inside(repository,resolve(path)))throw Error('Private configuration and output must stay outside the checkout');return resolve(path);}
async function privateBytes(path,maxBytes=262144){
 const fd=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
 try{
  const s=await fd.stat();if(!s.isFile()||s.uid!==process.getuid?.()||(s.mode&0o077)!==0||s.size<1||s.size>maxBytes||await realpath(path)!==path)throw Error('Protected canonical owner file required');
  const bytes=Buffer.alloc(s.size+1);let position=0;
  while(position<bytes.length){const {bytesRead}=await fd.read(bytes,position,bytes.length-position,position);if(!bytesRead)break;position+=bytesRead;}
  if(position!==s.size||(await fd.stat()).size!==s.size)throw Error('Protected file changed');return bytes.subarray(0,position);
 }finally{await fd.close();}
}
async function enroll(path){
 const root=outsideRepository(path);await mkdir(root,{mode:0o700});let done=false;
 try{
  const keys=generateKeyPairSync('ed25519'),encryption=randomBytes(32);
  try{
   await writeFile(join(root,'encryption.key'),encryption,{flag:'wx',mode:0o600});
   await writeFile(join(root,'signer-private.pem'),keys.privateKey.export({type:'pkcs8',format:'pem'}),{flag:'wx',mode:0o600});
   await writeFile(join(root,'signer-public.pem'),keys.publicKey.export({type:'spki',format:'pem'}),{flag:'wx',mode:0o600});
   const receipt={version:1,encryptionKeyId:createHash('sha256').update(encryption).digest('hex'),signerKeyId:createHash('sha256').update(keys.publicKey.export({type:'spki',format:'der'})).digest('hex')};
   await writeFile(join(root,'enrollment.json'),JSON.stringify(receipt),{flag:'wx',mode:0o600});
   for(const name of ['encryption.key','signer-private.pem','signer-public.pem','enrollment.json']){const fd=await open(join(root,name),'r');try{await fd.sync();}finally{await fd.close();}}
   for(const path of [root,dirname(root)]){const fd=await open(path,'r');try{await fd.sync();}finally{await fd.close();}}
   done=true;return receipt;
  }finally{encryption.fill(0);}
 }finally{if(!done)await rm(root,{recursive:true,force:true});}
}
async function configured(action,path){
 const bytes=await privateBytes(outsideRepository(path));let config;
 try{config=JSON.parse(bytes);}finally{bytes.fill(0);}
 const allowed=action==='create'?['keys','backupRoot','files','directories','databases','maxBytes','maxFileBytes','maxDurationMs','sqliteStagingRoot']:['keys','backupPath','restoreRoot','expectedManifestSha256','maxBytes','maxDurationMs'];
 if(!config||typeof config!=='object'||Array.isArray(config)||Object.keys(config).some(k=>!allowed.includes(k)))throw Error('Unknown or invalid backup configuration field');
 const keys=outsideRepository(config.keys),info=await lstat(keys);
 if(!info.isDirectory()||(info.mode&0o077)!==0||info.uid!==process.getuid?.()||await realpath(keys)!==keys)throw Error('Private owner key directory required');
 const encryptionKey=await privateBytes(join(keys,'encryption.key'),32);if(encryptionKey.length!==32){encryptionKey.fill(0);throw Error('AES-256 key required');}
 const cancellation=new AbortController(),stop=()=>cancellation.abort();process.once('SIGTERM',stop);process.once('SIGINT',stop);
 try{
  if(action==='restore'){
   const restoreRoot=outsideRepository(config.restoreRoot),backupParent=dirname(resolve(config.backupPath));
   if(inside(keys,restoreRoot)||inside(restoreRoot,keys)||inside(backupParent,restoreRoot)||inside(restoreRoot,backupParent))throw Error('Separate key, encrypted storage and plaintext restore roots required');
   return await restoreProtectedBackup({...config,restoreRoot,encryptionKey,signerPublicKey:await loadServiceKey(join(keys,'signer-public.pem')),signal:cancellation.signal});
  }
  for(const item of [...(config.files??[]),...(config.databases??[]),...(config.directories??[])]){
   const path=await realpath(item.path);if(inside(keys,path)||inside(path,keys))throw Error('Backup keys must remain separate from data sources');
  }
  const backupRoot=outsideRepository(config.backupRoot),files=[...(config.files??[])];let directoryCount=0;
  if(inside(keys,backupRoot)||inside(backupRoot,keys))throw Error('Backup keys require a separate storage root');
  for(const source of config.directories??[]){
   if(typeof source?.path!=='string'||!isAbsolute(source.path)||typeof source.name!=='string'||await realpath(source.path)!==source.path||inside(source.path,backupRoot)||inside(backupRoot,source.path))throw Error('Separate canonical evidence directory required');
   async function walk(dir,prefix,depth=0){
    if(cancellation.signal.aborted)throw Error('Cancelled');
    if(depth>32||++directoryCount>20000)throw Error('Directory budget exceeded');
    for await(const item of await opendir(dir)){
     const path=join(dir,item.name),s=await lstat(path),name=prefix+'/'+item.name;
     if(s.isDirectory())await walk(path,name,depth+1);
     else if(s.isFile()){files.push({name,path});if(files.length+(config.databases?.length??0)>10000)throw Error('File budget exceeded');}
     else throw Error('Unsupported evidence file; nothing omitted');
    }
   }
   await walk(source.path,source.name);
  }
  return await createProtectedBackup({...config,files,backupRoot,encryptionKey,signingKey:await loadServiceKey(join(keys,'signer-private.pem'),{privateKey:true}),signal:cancellation.signal});
 }finally{encryptionKey.fill(0);process.off('SIGTERM',stop);process.off('SIGINT',stop);}
}
try{
 if(!['enroll','create','restore'].includes(action)||!argument||process.argv.length!==4)throw Error('Usage: node scripts/testlab-backup.mjs enroll /new/private/keys | create /private/config.json | restore /private/config.json');
 const receipt=action==='enroll'?await enroll(argument):await configured(action,argument);
 console.log(JSON.stringify(receipt));
}catch(error){console.error(error.message);process.exitCode=1;}
