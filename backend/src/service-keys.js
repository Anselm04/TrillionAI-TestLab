import {lstat, open} from 'node:fs/promises';
import {constants} from 'node:fs';
import {createHash,createPrivateKey,createPublicKey} from 'node:crypto';

// Local service-account key files only; never accept a key path from a test job.
export async function loadServiceKey(path,{privateKey=false,protectedFile=false,expectedKeyId}={}){
 if(typeof path!=='string'||!path.startsWith('/'))throw new Error('Absolute key path required');
 if (expectedKeyId !== undefined && (typeof expectedKeyId !== 'string' || !/^[a-f0-9]{64}$/.test(expectedKeyId))) {
  throw Error('Invalid enrolled key fingerprint');
 }
 const fd=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
 let bytes;
 try{
  const s=await fd.stat({bigint: true});
  const restricted=privateKey||protectedFile;
  if(!s.isFile()||(restricted&&s.nlink!==1n)||s.size<1n||s.size>16384n||(restricted&&(s.mode&0o077n)!==0n))throw new Error('Unsafe key file');
  if(restricted&&typeof process.getuid==='function'&&s.uid!==BigInt(process.getuid()))throw new Error('Unexpected key owner');
  bytes=Buffer.alloc(Number(s.size));
  let offset=0;
  while(offset<bytes.length){const {bytesRead}=await fd.read(bytes,offset,bytes.length-offset,offset);if(!bytesRead)throw new Error('Incomplete key');offset+=bytesRead;}
  const current = await lstat(path, {bigint: true});
  if (['dev', 'ino', 'size', 'mode', 'nlink', 'uid', 'mtimeNs', 'ctimeNs'].some(field => current[field] !== s[field])) {
   throw Error('Key changed');
  }
  if(!privateKey&&!bytes.toString('ascii').startsWith('-----BEGIN PUBLIC KEY-----'))throw new Error('Public key required');
  const key=privateKey?createPrivateKey(bytes):createPublicKey(bytes);
  if(key.asymmetricKeyType!=='ed25519')throw new Error('Ed25519 key required');
  if (expectedKeyId !== undefined) {
   const publicKey = privateKey ? createPublicKey(key) : key;
   const keyId = createHash('sha256').update(publicKey.export({type: 'spki', format: 'der'})).digest('hex');
   if (keyId !== expectedKeyId) throw Error('Service key does not match enrolled fingerprint');
  }
  return key;
 }finally{bytes?.fill(0);await fd.close();}
}
