// Separate bounded operator worker. No encryption/signing secrets are passed.
import {DatabaseSync,backup} from 'node:sqlite';
import {lstat,realpath,chmod} from 'node:fs/promises';
const [sourcePath,destination,encodedLimit]=process.argv.slice(2),limit=Number(encodedLimit);
if(!sourcePath?.startsWith('/')||!destination?.startsWith('/')||!Number.isSafeInteger(limit)||limit<4096||limit>512*1024*1024)throw Error('Invalid snapshot policy');
const info=await lstat(sourcePath);
if(!info.isFile()||await realpath(sourcePath)!==sourcePath)throw Error('Canonical source database required');
try{await lstat(destination);throw Error('Destination exists');}catch(e){if(e.code!=='ENOENT')throw e;}
const source=new DatabaseSync(sourcePath,{readOnly:true});
try{
 const pageSize=source.prepare('PRAGMA page_size').get().page_size;
 if(source.prepare('PRAGMA page_count').get().page_count*pageSize>limit)throw Error('Database limit');
 await backup(source,destination,{rate:32,progress:({totalPages})=>{if(totalPages*pageSize>limit)throw Error('Database limit');}});
}finally{source.close();}
await chmod(destination,0o600);
if((await lstat(destination)).size>limit)throw Error('Database limit');
const check=new DatabaseSync(destination,{readOnly:true});
try{if(check.prepare('PRAGMA integrity_check').get().integrity_check!=='ok')throw Error('Snapshot integrity failed');}finally{check.close();}
console.log('SQLITE_SNAPSHOT_VERIFIED');
