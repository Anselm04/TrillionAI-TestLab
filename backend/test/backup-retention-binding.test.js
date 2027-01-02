import assert from 'node:assert/strict';
import {generateKeyPairSync,randomBytes} from 'node:crypto';
import {chmod,mkdir,mkdtemp,rm,writeFile,readFile} from 'node:fs/promises';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {tmpdir} from 'node:os';
import {test} from 'node:test';
import {ApiResources} from '../src/api-resources.js';
import {SubmissionAdmission} from '../src/submission-admission.js';
import {createProtectedBackup,restoreProtectedBackup} from '../src/protected-backup.js';
import {inventoryAccountRetention} from '../src/retention-inventory.js';
import {attestAccountRetentionInventory,bindAccountDeletionInventory} from '../src/deletion-inventory-binding.js';

test('independent protected backup pin binds exact inventoried stores and signed pending request without erasure authority', async t=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-backup-retention-'));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const workspaceRoot=join(root,'workspace');await mkdir(workspaceRoot);
 const tenantId='tenant-a',subjectId='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
 const principal={tenantId,userId:subjectId,permissions:['account:erasure'],aal2:true};
 const apiPath=join(root,'api.sqlite'),subPath=join(root,'sub.sqlite');
 const api=new ApiResources(apiPath);
 const request=api.requestAccountDeletion(principal,'request');
 api.bind('run','private-report',tenantId);
 api.close();
 const sub=new SubmissionAdmission(subPath);
 sub.reserve({tenantId,entries:[{path:'private.js',type:'file',bytes:5,sha256:'a'.repeat(64)}]});sub.close();
 await Promise.all([apiPath,subPath].map(path=>chmod(path,0o600)));
 const backupSigner=generateKeyPairSync('ed25519'),encryptionKey=randomBytes(32);
 const backup=await createProtectedBackup({databases:[{name:'state/api.sqlite',path:apiPath},{name:'state/sub.sqlite',path:subPath}],
  backupRoot:join(root,'backup'),encryptionKey,signingKey:backupSigner.privateKey,maxBytes:1024*1024,maxFileBytes:512*1024});
 const restore=async()=>restoreProtectedBackup({backupPath:backup.path,restoreRoot:join(root,'restores'),encryptionKey,
  signerPublicKey:backupSigner.publicKey,expectedManifestSha256:backup.manifestSha256});
 const [a,b,c]=await Promise.all([restore(),restore(),restore()]);
 const stores=r=>({api:join(r.path,'state/api.sqlite'),submissions:join(r.path,'state/sub.sqlite')});
 const backupBinding={backupPath:backup.path,expectedManifestSha256:backup.manifestSha256,encryptionKeyHex:encryptionKey.toString('hex'),
  signerPublicKeyPem:backupSigner.publicKey.export({type:'spki',format:'pem'}),storeNames:{api:'state/api.sqlite',submissions:'state/sub.sqlite'}};
 const config=r=>({tenantId,subjectId,workspaceRoot,stores:stores(r),backupBinding});
 const inventoried=await inventoryAccountRetention(config(a));
 assert.equal(inventoried.backup.status,'AUTHENTICATED_BACKUP_INDEX_MATCH');
 assert.equal(inventoried.backup.physicalCustodyVerified,false);
 assert.deepEqual(inventoried.backup.matchedStores,['api','submissions']);
 assert.equal(inventoried.deletionAuthorized,false);
 assert.doesNotMatch(JSON.stringify(inventoried.backup),/state\/api|state\/sub|private-report|private.js/);
 assert.equal(inventoried.stores.hcie.status,'NOT_INCLUDED');
 assert.deepEqual(await inventoryAccountRetention(config(b)),inventoried);
 const collectorKey=generateKeyPairSync('ed25519'),reviewerKey=generateKeyPairSync('ed25519');
 const collector=await attestAccountRetentionInventory({...config(a),role:'collector',privateKey:collectorKey.privateKey,requestId:request.id});
 const reviewer=await attestAccountRetentionInventory({...config(b),role:'reviewer',privateKey:reviewerKey.privateKey,requestId:request.id});
 assert.deepEqual(collector.body,reviewer.body);
 const requestStore=new ApiResources(apiPath);
 let requestStoreOpen=true;
 t.after(()=>{if(requestStoreOpen)requestStore.close();});
 const opts={...config(c),resources:requestStore,principal,expectedRequestId:request.id,
   review:{collector,reviewer,collectorKey:collectorKey.publicKey,reviewerKey:reviewerKey.publicKey}};
 await assert.rejects(bindAccountDeletionInventory({...opts,backupBinding:undefined}),/did not match/);
 const bound=await bindAccountDeletionInventory(opts);
 assert.deepEqual(bound.summary.backup,inventoried.backup);
 assert.equal(bound.deletionAuthorized,false);assert.equal(bound.erasureExecuted,false);
 assert.deepEqual(await bindAccountDeletionInventory(opts),bound);
 // Protected CLI configuration reaches both inventory and binding entry points.
 const runCli=async(name,config,args=[])=>{
  const path=join(root,name+'.json');await writeFile(path,JSON.stringify(config),{mode:0o600});
  const outcome=spawnSync(process.execPath,[fileURLToPath(new URL('../../scripts/testlab-'+name+'.mjs',import.meta.url)),path,...args],{encoding:'utf8',timeout:10000});
  assert.equal(outcome.status,0,outcome.stderr);return JSON.parse(outcome.stdout);
 };
 assert.deepEqual(await runCli('retention',config(a)),inventoried);
 const pem=key=>key.export({type:'spki',format:'pem'});
 const cliBinding={...config(c),requestDatabase:apiPath,review:{collector,reviewer,
  collectorPublicKeyPem:pem(collectorKey.publicKey),reviewerPublicKeyPem:pem(reviewerKey.publicKey)}};
 requestStore.close();requestStoreOpen=false;
 assert.deepEqual(await runCli('deletion-binding',cliBinding,[request.id]),bound);
 for(const changed of [
   {expectedManifestSha256:'0'.repeat(64)},
   {signerPublicKeyPem:collectorKey.publicKey.export({type:'spki',format:'pem'})},
   {encryptionKeyHex:'0'.repeat(64)},
   {storeNames:{api:'state/sub.sqlite',submissions:'state/api.sqlite'}},
   {storeNames:{api:'state/api.sqlite'}},
   {storeNames:{api:'state/api.sqlite',submissions:'state/api.sqlite'}}
 ])await assert.rejects(inventoryAccountRetention({...config(a),backupBinding:{...backupBinding,...changed}}));
 const changed=new ApiResources(stores(c).api);changed.bind('run','changed-report',tenantId);changed.close();
 await assert.rejects(inventoryAccountRetention(config(c)),/does not match pinned backup/);
 // A different valid backup cannot substitute for the independently pinned one.
 const other=await createProtectedBackup({databases:[{name:'state/api.sqlite',path:apiPath},{name:'state/sub.sqlite',path:subPath}],
  backupRoot:join(root,'backup'),encryptionKey,signingKey:backupSigner.privateKey,maxBytes:1024*1024,maxFileBytes:512*1024});
 await assert.rejects(inventoryAccountRetention({...config(a),backupBinding:{...backupBinding,backupPath:other.path}}),/receipt mismatch/);
 const indexPath=join(backup.path,'index.enc'),index=await readFile(indexPath);index[0]^=1;await writeFile(indexPath,index);
 await assert.rejects(inventoryAccountRetention(config(a)),/index mismatch/);
});
