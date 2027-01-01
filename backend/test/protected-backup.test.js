import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,readFile,readdir,rm,symlink} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {generateKeyPairSync,randomBytes} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createProtectedBackup,restoreProtectedBackup} from '../src/protected-backup.js';
async function fixture(t){
 const root=await mkdtemp(join(tmpdir(),'protected-backup-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const keys=generateKeyPairSync('ed25519'),encryptionKey=randomBytes(32),file=join(root,'evidence.json');await writeFile(file,'private factual evidence');
 return {root,file,backupRoot:join(root,'backups'),restoreRoot:join(root,'restores'),signingKey:keys.privateKey,signerPublicKey:keys.publicKey,encryptionKey};
}
test('encrypted restore reproduces evidence and a live WAL-backed SQLite database without overwriting source', {timeout:15000},async t=>{
 const f=await fixture(t),dbPath=join(f.root,'state.sqlite'),db=new DatabaseSync(dbPath);t.after(()=>db.close());
 db.exec('PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE observations(id INTEGER PRIMARY KEY,value TEXT);');
 for(let i=0;i<100;i++)db.prepare('INSERT INTO observations(value) VALUES (?)').run('verified-'+i);
 const receipt=await createProtectedBackup({...f,files:[{name:'reports/evidence.json',path:f.file}],databases:[{name:'state/access.sqlite',path:dbPath}]});
 assert.deepEqual((await readdir(receipt.path)).sort(),['index.enc','manifest.json','objects']);
 const restored=await restoreProtectedBackup({...f,backupPath:receipt.path,expectedManifestSha256:receipt.manifestSha256});
 assert.equal(restored.activationAuthorized,false);assert.equal(restored.restoredFiles,2);
 assert.equal(await readFile(join(restored.path,'reports/evidence.json'),'utf8'),'private factual evidence');
 const copy=new DatabaseSync(join(restored.path,'state/access.sqlite'),{readOnly:true});
 try{assert.equal(copy.prepare('SELECT COUNT(*) AS count FROM observations').get().count,100);assert.equal(copy.prepare('PRAGMA integrity_check').get().integrity_check,'ok');}finally{copy.close();}
 assert.equal(db.prepare('SELECT COUNT(*) AS count FROM observations').get().count,100);
 const second=await restoreProtectedBackup({...f,backupPath:receipt.path,expectedManifestSha256:receipt.manifestSha256});assert.notEqual(restored.path,second.path);
 const index=await readFile(join(receipt.path,'index.enc'));assert.equal(index.includes(Buffer.from('reports/evidence.json')),false);
});
test('wrong trust roots, encryption keys, receipts and modified ciphertext are rejected without partial restoration', {timeout:15000},async t=>{
 const f=await fixture(t),receipt=await createProtectedBackup({...f,files:[{name:'reports/evidence.json',path:f.file}]});
 const options={...f,backupPath:receipt.path,expectedManifestSha256:receipt.manifestSha256};
 await assert.rejects(restoreProtectedBackup({...options,encryptionKey:randomBytes(32)}));
 await assert.rejects(restoreProtectedBackup({...options,signerPublicKey:generateKeyPairSync('ed25519').publicKey}));
 await assert.rejects(restoreProtectedBackup({...options,expectedManifestSha256:'0'.repeat(64)}));
 const [object]=await readdir(join(receipt.path,'objects')),path=join(receipt.path,'objects',object),bytes=await readFile(path);bytes[0]^=1;await writeFile(path,bytes);
 await assert.rejects(restoreProtectedBackup(options));assert.deepEqual(await readdir(f.restoreRoot),[]);
});
test('unsafe names, symlink inputs, source misclassification and size exhaustion cannot publish a backup', {timeout:15000},async t=>{
 const f=await fixture(t);
 await assert.rejects(createProtectedBackup({...f,files:[{name:'../../escape',path:f.file}]}));
 await assert.rejects(createProtectedBackup({...f,files:[{name:'reports',path:f.file},{name:'reports/child',path:f.file}]}),/Conflicting/);
 const link=join(f.root,'link');await symlink(f.file,link);
 await assert.rejects(createProtectedBackup({...f,files:[{name:'reports/link',path:link}]}));
 await assert.rejects(createProtectedBackup({...f,maxBytes:2,files:[{name:'reports/evidence',path:f.file}]}));
 const dbPath=join(f.root,'raw.sqlite'),db=new DatabaseSync(dbPath);db.exec('CREATE TABLE entries(id INTEGER);');db.close();
 await assert.rejects(createProtectedBackup({...f,files:[{name:'state/raw.sqlite',path:dbPath}]}),/online database snapshot/);
 await assert.rejects(createProtectedBackup({...f,databases:[{name:'state/raw.sqlite',path:dbPath}],sqliteStagingRoot:f.root}),/tmpfs/);
 assert.deepEqual(await readdir(f.backupRoot),[]);
});

test('operator CLI enrolls protected independent keys once and restores only to a new inactive directory', {timeout:20000},async t=>{
 const f=await fixture(t),cli=fileURLToPath(new URL('../../scripts/testlab-backup.mjs',import.meta.url)),keys=join(f.root,'owner-keys');
 const command=(action,path)=>spawnSync(process.execPath,[cli,action,path],{encoding:'utf8',timeout:10000});
 const enrollment=command('enroll',keys);assert.equal(enrollment.status,0,enrollment.stderr);
 const fingerprint=JSON.parse(enrollment.stdout);assert.match(fingerprint.signerKeyId,/^[a-f0-9]{64}$/);
 assert.equal(command('enroll',keys).status,1,'Enrollment must never replace existing keys');
 const config=join(f.root,'create.json');
 await writeFile(config,JSON.stringify({keys,backupRoot:f.backupRoot,files:[{name:'reports/evidence.json',path:f.file}]}),{mode:0o600});
 const created=command('create',config);assert.equal(created.status,0,created.stderr);const receipt=JSON.parse(created.stdout);
 const restore=join(f.root,'restore.json');await writeFile(restore,JSON.stringify({keys,backupPath:receipt.path,restoreRoot:f.restoreRoot,expectedManifestSha256:receipt.manifestSha256}),{mode:0o600});
 const recovered=command('restore',restore);assert.equal(recovered.status,0,recovered.stderr);const result=JSON.parse(recovered.stdout);
 assert.equal(result.activationAuthorized,false);assert.equal(await readFile(join(result.path,'reports/evidence.json'),'utf8'),'private factual evidence');
 const repeated=command('create',config);assert.equal(repeated.status,0,repeated.stderr);const second=JSON.parse(repeated.stdout);
 await writeFile(restore,JSON.stringify({keys,backupPath:second.path,restoreRoot:f.restoreRoot,expectedManifestSha256:receipt.manifestSha256}),{mode:0o600});
 assert.equal(command('restore',restore).status,1,'A different valid signed backup must not replace the independently pinned receipt');
 assert.deepEqual(await readdir(f.restoreRoot),[result.path.split('/').at(-1)]);
});

test('logical SQLite journals and sidecar directories cannot override a restored snapshot',async t=>{
 const f=await fixture(t);
 const dbPath=join(f.root,'state.sqlite');
 const db=new DatabaseSync(dbPath);
 db.exec('CREATE TABLE fixture(id INTEGER PRIMARY KEY)');
 db.close();
 const databases=[{name:'state/api',path:dbPath}];
 for(const suffix of ['-wal','-shm','-journal','-wal/content']){
  const files=[{name:'state/api'+suffix,path:f.file}];
  await assert.rejects(createProtectedBackup({...f,databases,files}),/SQLite sidecar/);
 }
 const files=[{name:'a'.repeat(256),path:f.file}];
 await assert.rejects(createProtectedBackup({...f,files}),/Invalid backup source/);
});

test('only a fully verified inactive directory is published, including empty and multi-buffer files',async t=>{
 const f=await fixture(t);
 const path=join(f.root,'empty');
 await writeFile(path,'');
 const bytes=randomBytes(131073);
 await writeFile(f.file,bytes);
 const saved=await createProtectedBackup({...f,files:[{name:'empty',path},{name:'nested/large',path:f.file}]});
 const options={...f,backupPath:saved.path,expectedManifestSha256:saved.manifestSha256};
 const result=await restoreProtectedBackup(options);
 assert.deepEqual(await readdir(f.restoreRoot),[result.path.split('/').at(-1)]);
 assert.equal(await readFile(join(result.path,'empty'),'utf8'),'');
 assert.deepEqual(await readFile(join(result.path,'nested/large')),bytes);
 assert.equal(result.activationAuthorized,false);
 assert.equal(result.totalBytes,bytes.length);
});
