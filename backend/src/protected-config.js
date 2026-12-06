import {open,realpath,lstat} from 'node:fs/promises';
import {constants} from 'node:fs';
import {isAbsolute,dirname,relative,sep,resolve} from 'node:path';
export async function requirePrivateDirectory(path){
 if(typeof path!=='string'||!isAbsolute(path)||await realpath(path)!==path)throw Error('Canonical private directory required');
 const s=await lstat(path);if(!s.isDirectory()||(s.mode&0o077)!==0||s.uid!==process.getuid?.())throw Error('Private owner directory required');
}
export async function requireProtectedDatabase(path,workspaceRoot){
 if(typeof path!=='string'||!isAbsolute(path)||resolve(path)!==path)throw Error('Absolute canonical protected database required');
 await requirePrivateDirectory(dirname(path));
 const rel=relative(await realpath(workspaceRoot),path);if(!rel||!isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+sep))throw Error('Database must be outside submitted sources');
 try{const s=await lstat(path);if(!s.isFile()||s.nlink!==1||(s.mode&0o077)!==0||s.uid!==process.getuid?.())throw Error('Private database file required');}catch(e){if(e.code!=='ENOENT')throw e;}
}
export async function readProtectedConfig(path){
 if(typeof path!=='string'||!isAbsolute(path)||await realpath(path)!==path)throw Error('Canonical protected operator configuration required');
 const fd=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
 try{
  const s=await fd.stat();
  if(!s.isFile()||s.nlink!==1||s.size<1||s.size>65536||(s.mode&0o077)!==0||s.uid!==process.getuid?.())throw Error('Private owner configuration required');
  const bytes=await fd.readFile();if(bytes.length!==s.size)throw Error('Configuration changed');
  const value=JSON.parse(bytes.toString('utf8'));if(!value||Array.isArray(value)||typeof value!=='object')throw Error('Configuration object required');return value;
 }finally{await fd.close();}
}
