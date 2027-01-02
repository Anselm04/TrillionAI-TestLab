import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {chmod,cp,mkdir,mkdtemp,readFile,rm,symlink,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {ApiResources} from '../src/api-resources.js';
import {SubmissionAdmission} from '../src/submission-admission.js';
import {stageSubmission} from '../src/submission-staging.js';
import {inventoryAccountRetention} from '../src/retention-inventory.js';
import {attestAccountRetentionInventory,bindAccountDeletionInventory} from '../src/deletion-inventory-binding.js';
const tenantId='tenant-a',subjectId='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',principal={tenantId,userId:subjectId,permissions:['account:erasure'],aal2:true};
async function setup(t){
 const root=await mkdtemp(join(tmpdir(),'testlab-retain-staged-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const workspaceRoot=join(root,'workspace'),submissionCustodyRoot=join(root,'staged');await mkdir(workspaceRoot,{mode:0o700});await mkdir(submissionCustodyRoot,{mode:0o700});
 const store={api:join(root,'api.sqlite'),submissions:join(root,'sub.sqlite')},api=new ApiResources(store.api);
 const request=api.requestAccountDeletion(principal,'request');api.close();
 const admission=new SubmissionAdmission(store.submissions);
 const data=Buffer.from('export const value = 42;\n');
 const entries=[{type:'file',path:'src/private.js',bytes:data.length,sha256:createHash('sha256').update(data).digest('hex')}];
 async function stage(tenant){
  const r=admission.reserve({tenantId:tenant,entries});
  const result=await stageSubmission({root:submissionCustodyRoot,tenantId:tenant,entries,readChunks:async function*(){yield data;}});
  admission.complete(tenant,r.id,result);return result;
 }
 const staged=await stage(tenantId),foreign=await stage('tenant-b'),held=admission.reserve({tenantId,entries});
 admission.markUncertain(tenantId,held.id);admission.close();
 await Promise.all(Object.values(store).map(p=>chmod(p,0o600)));
 // Request DB is distinct from the inactive inventory DB.
 const req=join(root,'request.sqlite');await cp(store.api,req);await chmod(req,0o600);
 const config={tenantId,subjectId,workspaceRoot,stores:store,submissionCustodyRoot};
 return {root,config,request,req,staged,foreign,source:join(submissionCustodyRoot,staged.id,'source','src','private.js'),data};
}
test('actual staged files bind tenant reservation and independently signed retention without foreign data',async t=>{
 const f=await setup(t),first=await inventoryAccountRetention(f.config),result=first.stores.submissions.stagedFileCustody;
 assert.equal(result.status,'STAGED_SUBMISSION_FILES_MATCHED');assert.equal(result.stagedCount,1);assert.equal(result.pendingReservations,1);assert.equal(result.retainedFiles,1);assert.equal(result.retainedBytes,f.data.length);assert.equal(result.deletionAuthorized,false);
 assert.doesNotMatch(JSON.stringify(result),/private\.js|tenant-a|tenant-b/);
 const foreign=join(f.config.submissionCustodyRoot,f.foreign.id,'source','src','private.js');await chmod(foreign,0o600);await writeFile(foreign,'foreign changed');
 assert.deepEqual(await inventoryAccountRetention(f.config),first);
 const copy=join(f.root,'independent-copy');await cp(f.config.submissionCustodyRoot,copy,{recursive:true});
 const independent={...f.config,submissionCustodyRoot:copy};
 assert.deepEqual(await inventoryAccountRetention(independent),first);
 const collectorKey=generateKeyPairSync('ed25519'),reviewerKey=generateKeyPairSync('ed25519');
 const collector=await attestAccountRetentionInventory({...f.config,role:'collector',privateKey:collectorKey.privateKey,requestId:f.request.id});
 const reviewer=await attestAccountRetentionInventory({...independent,role:'reviewer',privateKey:reviewerKey.privateKey,requestId:f.request.id});
 assert.deepEqual(collector.body,reviewer.body);
 const api=new ApiResources(f.req);t.after(()=>api.close());
 const opts={...f.config,resources:api,principal,expectedRequestId:f.request.id,review:{collector,reviewer,collectorKey:collectorKey.publicKey,reviewerKey:reviewerKey.publicKey}};
 await assert.rejects(bindAccountDeletionInventory({...opts,submissionCustodyRoot:undefined}),/did not match/);
 const bound=await bindAccountDeletionInventory(opts);
 assert.deepEqual(bound.summary.stagedSubmissionCustody,result);assert.equal(bound.deletionAuthorized,false);assert.equal(bound.erasureExecuted,false);
 assert.deepEqual(await bindAccountDeletionInventory(opts),bound);
});
test('actual staged retention refuses content changes, extra paths, symlinks and metadata substitution',async t=>{
 const f=await setup(t),observe=()=>inventoryAccountRetention(f.config);
 const metadata=join(f.config.submissionCustodyRoot,f.staged.id,'manifest.json'),original=await readFile(metadata);
 await chmod(f.source,0o600);await writeFile(f.source,Buffer.alloc(f.data.length,7));await chmod(f.source,0o400);
 await assert.rejects(observe(),/custody not confirmed/);
 await chmod(f.source,0o600);await writeFile(f.source,f.data);await chmod(f.source,0o400);
 const extra=join(f.config.submissionCustodyRoot,f.staged.id,'source','extra');await writeFile(extra,'x',{mode:0o400});
 await assert.rejects(observe(),/custody not confirmed/);await rm(extra);
 await rm(f.source);await symlink(metadata,f.source);await assert.rejects(observe(),/custody not confirmed/);
 await rm(f.source);await writeFile(f.source,f.data,{mode:0o400});
 const forged=JSON.parse(original);forged.totalBytes++;await writeFile(metadata,JSON.stringify(forged));await assert.rejects(observe(),/custody not confirmed/);
 await writeFile(metadata,original);assert.equal((await observe()).stores.submissions.stagedFileCustody.stagedCount,1);
 await assert.rejects(inventoryAccountRetention({...f.config,stores:{api:f.config.stores.api}}),/requires the restored admission store/);
});
