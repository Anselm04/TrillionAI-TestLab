import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {mkdtemp,mkdir,chmod,copyFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {SubmissionAdmission} from '../src/submission-admission.js';
import {HcieRunAdmission} from '../src/hcie-run-admission.js';
import {ApiResources} from '../src/api-resources.js';
import {inventoryAccountRetention} from '../src/retention-inventory.js';
import {attestAccountRetentionInventory,bindAccountDeletionInventory} from '../src/deletion-inventory-binding.js';
import {observeInactiveReservationCheckpoint,attestInactiveReservationCheckpoint,reservationCheckpointDigest} from '../src/reservation-current-checkpoint.js';
const sha='a'.repeat(64),tenantId='tenant-a',subjectId='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',scopeId='protected-reservation-installation';
const sp={tenantBytes:100,globalBytes:200,tenantCount:8,globalCount:16},hp={tenant:{runs:8,sourceBytes:100,tasks:8,workers:8,storageBytes:1000},global:{runs:16,sourceBytes:200,tasks:16,workers:16,storageBytes:2000}};
const collector=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),keys={collectorPublicKey:collector.publicKey,reviewerPublicKey:reviewer.publicKey};
async function setup(t){
 const root=await mkdtemp(join(tmpdir(),'reservation-current-checkpoint-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const workspaceRoot=join(root,'submitted');await mkdir(workspaceRoot,{mode:0o700});
 const stores={api:join(root,'api.sqlite'),submissions:join(root,'submissions.sqlite'),hcie:join(root,'hcie.sqlite')};
 const api=new ApiResources(stores.api);api.close();await chmod(stores.api,0o600);
 async function add(serial){
  const a=new SubmissionAdmission(stores.submissions,sp),h=new HcieRunAdmission(stores.hcie,hp);
  try{a.reserve({tenantId:serial===1?'tenant-a':'tenant-b',entries:[{path:'fixture.js',type:'file',bytes:5,sha256:sha}]});h.reserve({runId:'r'+serial,tenantId:serial===1?'tenant-a':'tenant-b',coordinatorPath:join(root,'run'+serial),revisionSha256:sha,policySha256:sha,maxSourceBytes:5,maxTasks:1,maxActive:1,maxStorageBytes:100});}finally{a.close();h.close();}
  await chmod(stores.submissions,0o600);await chmod(stores.hcie,0o600);
 }
 async function copy(label,source=stores){const dir=join(root,label);await mkdir(dir,{mode:0o700});const out={};for(const [name,path] of Object.entries(source)){out[name]=join(dir,name+'.sqlite');await copyFile(path,out[name]);await chmod(out[name],0o600);}return out;}
 const reservation=s=>({submissions:s.submissions,hcie:s.hcie});
 async function signCurrent(source,generation,label){
  const one=await copy(label+'-collector',source),two=await copy(label+'-reviewer',source);
  const params={workspaceRoot,scopeId,generation,...keys},c=await attestInactiveReservationCheckpoint({...params,stores:reservation(one),role:'collector',privateKey:collector.privateKey}),r=await attestInactiveReservationCheckpoint({...params,stores:reservation(two),role:'reviewer',privateKey:reviewer.privateKey});
  assert.deepEqual(c.body,r.body);
  return {scopeId,expectedGeneration:generation,expectedCheckpointSha256:reservationCheckpointDigest(c.body),collectorPublicKeyPem:collector.publicKey.export({type:'spki',format:'pem'}),reviewerPublicKeyPem:reviewer.publicKey.export({type:'spki',format:'pem'}),envelope:{body:c.body,collectorSignature:c.signature,reviewerSignature:r.signature}};
 }
 await add(1);
 return {root,workspaceRoot,stores,reservation,add,copy,signCurrent,inventory:s=>({tenantId,subjectId,workspaceRoot,stores:s})};
}
test('independent external current reservation authority rejects older authentic restored logical custody and coherent drift',async t=>{
 const f=await setup(t),old=await f.copy('old'),oldAuthority=await f.signCurrent(old,1,'old-signed');await f.add(2);
 const current=await f.copy('current'),currentAuthority=await f.signCurrent(current,2,'current-signed');
 const local=await inventoryAccountRetention(f.inventory(old));assert.equal(local.stores.submissions.reservationReconciliation.status,'MATCHED');assert.equal(local.stores.hcie.reservationReconciliation.status,'MATCHED');
 const result=await inventoryAccountRetention({...f.inventory(current),reservationAuthority:currentAuthority});
 assert.equal(result.reservationCheckpoint.status,'EXTERNAL_CURRENT_RESERVATION_CHECKPOINT_MATCHED');assert.equal(result.reservationCheckpoint.authorityToRelease,false);assert.equal(result.deletionAuthorized,false);assert.deepEqual(result.reservationCheckpoint.stores,['hcie','submissions']);
 assert.doesNotMatch(JSON.stringify(result.reservationCheckpoint),/tenant-b|r2|protected-reservation-installation/);
 await assert.rejects(inventoryAccountRetention({...f.inventory(old),reservationAuthority:currentAuthority}),/current reservation checkpoint mismatch/);
 await assert.rejects(inventoryAccountRetention({...f.inventory(old),reservationAuthority:{...oldAuthority,expectedGeneration:2,expectedCheckpointSha256:currentAuthority.expectedCheckpointSha256}}),/current reservation checkpoint mismatch/);
 assert.equal((await inventoryAccountRetention({...f.inventory(old),reservationAuthority:oldAuthority})).reservationCheckpoint.generation,1);
 const vacuum=await f.copy('vacuum',current);const db=new DatabaseSync(vacuum.submissions);db.exec('VACUUM');db.close();
 assert.equal((await inventoryAccountRetention({...f.inventory(vacuum),reservationAuthority:currentAuthority})).reservationCheckpoint.checkpointSha256,currentAuthority.expectedCheckpointSha256);
 const coherent=await f.copy('coherent',current),changed=new DatabaseSync(coherent.submissions);changed.exec("UPDATE submissions SET bytes=6 WHERE tenant='tenant-b'; UPDATE submission_reservation_custody SET bytes=6 WHERE tenant='tenant-b'");changed.close();
 assert.equal((await inventoryAccountRetention(f.inventory(coherent))).stores.submissions.reservationReconciliation.status,'MATCHED');
 await assert.rejects(inventoryAccountRetention({...f.inventory(coherent),reservationAuthority:currentAuthority}),/current reservation checkpoint mismatch/);
 const forged=structuredClone(currentAuthority);forged.envelope.reviewerSignature='A'.repeat(86)+'==';await assert.rejects(inventoryAccountRetention({...f.inventory(current),reservationAuthority:forged}),/signature invalid/);
 await assert.rejects(inventoryAccountRetention({...f.inventory({api:current.api,submissions:current.submissions}),reservationAuthority:currentAuthority}),/checkpoint mismatch/);
 assert.throws(()=>reservationCheckpointDigest({...currentAuthority.envelope.body,scopeId:'invalid scope'}),/Invalid/);
});
test('external current reservation checkpoint binds dual retention review and pending request but never grants deletion',async t=>{
 const f=await setup(t),authority=await f.signCurrent(f.stores,1,'bound-current'),resources=new ApiResources(join(f.root,'requests.sqlite'));t.after(()=>resources.close());
 const principal={tenantId,subjectId,userId:subjectId,permissions:['account:erasure'],aal2:true},request=resources.requestAccountDeletion(principal,'current-reservation-approval');
 const first=await f.copy('inventory-collector'),second=await f.copy('inventory-reviewer');
 const c=await attestAccountRetentionInventory({...f.inventory(first),role:'collector',privateKey:collector.privateKey,requestId:request.id,reservationAuthority:authority});
 const r=await attestAccountRetentionInventory({...f.inventory(second),role:'reviewer',privateKey:reviewer.privateKey,requestId:request.id,reservationAuthority:authority});
 const bound=await bindAccountDeletionInventory({resources,principal,workspaceRoot:f.workspaceRoot,stores:f.stores,reservationAuthority:authority,review:{collector:c,reviewer:r,collectorKey:collector.publicKey,reviewerKey:reviewer.publicKey}});
 assert.equal(bound.summary.reservationCheckpoint.checkpointSha256,authority.expectedCheckpointSha256);assert.equal(bound.summary.reservationCheckpoint.authorityToRelease,false);assert.equal(bound.deletionAuthorized,false);assert.equal(bound.erasureExecuted,false);
 await f.add(2);
 await assert.rejects(bindAccountDeletionInventory({resources,principal,workspaceRoot:f.workspaceRoot,stores:f.stores,reservationAuthority:authority,review:{collector:c,reviewer:r,collectorKey:collector.publicKey,reviewerKey:reviewer.publicKey}}),/current reservation checkpoint mismatch/);
});
test('protected CLI observes and signs exact external reservation checkpoint from separate inactive copy',async t=>{
 const f=await setup(t),params={scopeId,generation:1,stores:f.reservation(f.stores),workspaceRoot:f.workspaceRoot,...keys},observed=await observeInactiveReservationCheckpoint(params);
 const config=join(f.root,'checkpoint.json'),cli=fileURLToPath(new URL('../../scripts/testlab-reservation-checkpoint.mjs',import.meta.url));
 const json={scopeId,generation:1,stores:params.stores,workspaceRoot:params.workspaceRoot,collectorPublicKeyPem:collector.publicKey.export({type:'spki',format:'pem'}),reviewerPublicKeyPem:reviewer.publicKey.export({type:'spki',format:'pem'})};
 await writeFile(config,JSON.stringify(json),{mode:0o600});
 const output=spawnSync(process.execPath,[cli,config],{encoding:'utf8',timeout:10000});assert.equal(output.status,0,output.stderr);assert.deepEqual(JSON.parse(output.stdout),observed);
 await writeFile(config,JSON.stringify({...json,attestation:{role:'collector',privateKeyPem:collector.privateKey.export({type:'pkcs8',format:'pem'})}}),{mode:0o600});
 const signed=spawnSync(process.execPath,[cli,config],{encoding:'utf8',timeout:10000});assert.equal(signed.status,0,signed.stderr);assert.deepEqual(JSON.parse(signed.stdout).body,observed.body);
 const altered={...params};altered.collectorPublicKey=reviewer.publicKey;await assert.rejects(observeInactiveReservationCheckpoint(altered),/Distinct/);
});
