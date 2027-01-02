import assert from 'node:assert/strict';
import {chmod, mkdir, mkdtemp, readFile, readdir, rm, symlink, writeFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {restoredExecutionCustodyModel,restoredExecutionCustodyCases,restoredExecutionCustodyMutations} from '../src/formal-restored-execution-custody.js';
import {checkReachability,normalizeFormalModel} from '../src/formal-model.js';
import {checkFormalTransitionWitnesses} from '../src/formal-transition-witnesses.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';
import {TLC_SHA256} from '../src/tlc-formal-verification.js';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {test} from 'node:test';
import {fileURLToPath} from 'node:url';
import {DatabaseSync} from 'node:sqlite';
import {ApiResources} from '../src/api-resources.js';
import {SubmissionAdmission} from '../src/submission-admission.js';
import {HcieRunAdmission} from '../src/hcie-run-admission.js';
import {inventoryAccountRetention} from '../src/retention-inventory.js';

const sha = 'a'.repeat(64);
const subjectId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const otherSubject = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';

async function layout(t) {
  const root = await mkdtemp(join(tmpdir(), 'testlab-retention-'));
  const workspaceRoot = join(root, 'workspace');
  await mkdir(workspaceRoot);
  t.after(() => rm(root, {recursive: true, force: true}));
  const stores = Object.fromEntries(['api', 'submissions', 'hcie'].map(name => [name, join(root, name + '.sqlite')]));
  return {root, tenantId: 'tenant-a', subjectId, workspaceRoot, stores};
}

test('inactive snapshots report account-specific execution and retain shared, financial and tenant custody', async t => {
  const f = await layout(t);
  const api = new ApiResources(f.stores.api);
  try {
    api.configureExecutionCredits(true);
    for (const tenant of ['tenant-a', 'tenant-b']) {
      api.applyExecutionCreditEvent({id: tenant + '-plan', tenant, kind: 'ENTITLEMENT',
        generation: 1, expires: Date.now() + 300000, spendLimit: 500000, simultaneous: 2});
      api.applyExecutionCreditEvent({id: tenant + '-receipt', tenant, kind: 'CREDIT', units: 500000});
      api.bind('run', tenant + '-report', tenant);
    }
    for (const [jobId, tenant, userId] of [
      ['target-job', 'tenant-a', subjectId], ['other-job', 'tenant-a', otherSubject],
      ['foreign-job', 'tenant-b', subjectId]
    ]) {
      api.bindExecution({jobId, tenant, expiresAt: Date.now() + 60000, authority: {userId, tenantId: tenant, aal2: true},
        credit: {requestId: jobId, project: 'fixture', revision: sha}});
    }
    api.blockExecution('target-job', {unconfirmed: true});
  } finally {
    api.close();
  }
  const submissions = new SubmissionAdmission(f.stores.submissions);
  const limits = {runs: 2, sourceBytes: 1000, tasks: 2, workers: 2, storageBytes: 10000};
  const hcie = new HcieRunAdmission(f.stores.hcie, {tenant: limits, global: limits});
  try {
    const entries = [{path: 'fixture.js', type: 'file', bytes: 5, sha256: sha}];
    for (const tenantId of ['tenant-a', 'tenant-b']) {
      submissions.reserve({tenantId, entries});
      hcie.reserve({runId: tenantId + '-analysis', tenantId, coordinatorPath: join(f.root, tenantId),
        revisionSha256: sha, policySha256: sha, maxSourceBytes: 100, maxTasks: 1, maxActive: 1, maxStorageBytes: 1000});
    }
  } finally {
    hcie.close();
    submissions.close();
  }
  await Promise.all(Object.values(f.stores).map(path => chmod(path, 0o600)));
  const observed = await inventoryAccountRetention(f);
  assert.equal(observed.deletionAuthorized, false);
  assert.deepEqual(observed.stores.api.subjectExecutions, [{state: 'NEEDS_RECONCILIATION', count: 1}]);
  assert.deepEqual(observed.stores.api.tenantAssets, [{kind: 'execution', count: 2}, {kind: 'run', count: 1}]);
  assert.equal(observed.stores.api.creditEvents, 2);
  assert.deepEqual(observed.stores.api.creditReconciliation, {
    status: 'MATCHED', heldMilliseconds: '360000', unresolvedHolds: 1, issues: []
  });
  assert.equal(observed.stores.api.unattributedExecutions, 0);
  assert.deepEqual(observed.stores.submissions.states, [{state: 'RESERVED', count: 1, bytes: 5}]);
  assert.equal(observed.stores.hcie.count, 1);
  assert.equal(observed.stores.hcie.accountedStorageBytes, 1000);
  assert.equal(observed.stores.api.storeSha256, createHash('sha256').update(await readFile(f.stores.api)).digest('hex'));
  assert.doesNotMatch(JSON.stringify(observed), /foreign-job|other-job|tenant-b/);
  const damaged = new DatabaseSync(f.stores.api);
  damaged.exec("UPDATE api_credit_accounts SET held=0 WHERE tenant='tenant-a'");
  damaged.close();
  const checked = await inventoryAccountRetention(f);
  assert.equal(checked.stores.api.creditReconciliation.status, 'MISMATCH');
  assert.deepEqual(checked.stores.api.creditReconciliation.issues, ['ACCOUNT_COUNTER_MISMATCH']);
  assert.equal(checked.deletionAuthorized, false);
});

test('live SQLite stores and symlinks are refused and omitted stores are disclosed', async t => {
  const f = await layout(t);
  const apiOnly = {...f, stores: {api: f.stores.api}};
  const api = new ApiResources(f.stores.api);
  try {
    await chmod(f.stores.api, 0o600);
    api.bind('run', 'fixture', 'tenant-a');
    await assert.rejects(inventoryAccountRetention(apiOnly), /inactive restored SQLite copy/);
  } finally {
    api.close();
  }
  const observed = await inventoryAccountRetention(apiOnly);
  assert.equal(observed.stores.submissions.status, 'NOT_INCLUDED');
  assert.equal(observed.stores.hcie.status, 'NOT_INCLUDED');
  const link = join(f.root, 'alias.sqlite');
  await symlink(f.stores.api, link);
  await assert.rejects(inventoryAccountRetention({...f, stores: {api: link}}), /Private database file/);
  await assert.rejects(inventoryAccountRetention({...apiOnly, tenantId: 'tenant-a OR 1=1'}), /Authorized subject/);
  const configPath = join(f.root, 'config.json');
  await writeFile(configPath, JSON.stringify(apiOnly), {mode: 0o600});
  const cli = fileURLToPath(new URL('../../scripts/testlab-retention.mjs', import.meta.url));
  const outcome = spawnSync(process.execPath, [cli, configPath], {encoding: 'utf8', timeout: 10000});
  assert.equal(outcome.status, 0, outcome.stderr);
  assert.deepEqual(JSON.parse(outcome.stdout), observed);
});

test('legacy custody is visible while missing subject and credit records stay unknown', async t => {
  const f = await layout(t);
  const old = new DatabaseSync(f.stores.api);
  try {
    old.exec('CREATE TABLE api_ownership(kind TEXT,id TEXT,tenant TEXT)');
    old.prepare('INSERT INTO api_ownership VALUES(?,?,?)').run('run', 'legacy-run', f.tenantId);
  } finally {
    old.close();
  }
  await chmod(f.stores.api, 0o600);
  const observed = await inventoryAccountRetention({...f, stores: {api: f.stores.api}});
  assert.deepEqual(observed.stores.api.tenantAssets, [{kind: 'run', count: 1}]);
  assert.equal(observed.stores.api.subjectExecutions, null);
  assert.equal(observed.stores.api.creditEvents, null);
  await assert.rejects(inventoryAccountRetention({...f,stores:{api:f.stores.api},currentCreditEvidence:{expectedGeneration:1}}),/Current credit retention checkpoint not confirmed/);
});

test('retention hashes the inspected snapshot without writing under the inactive archive', async t => {
  const f = await layout(t);
  const archive = join(f.root, 'archive');
  await mkdir(archive, {mode: 0o700});
  const apiPath = join(archive, 'api.sqlite');
  const api = new ApiResources(apiPath);
  api.bind('run', 'archived-report', f.tenantId);
  api.close();
  await chmod(apiPath, 0o400);
  await chmod(archive, 0o500);
  try {
    const input = await readFile(apiPath);
    const report = await inventoryAccountRetention({...f, stores: {api: apiPath}});
    assert.deepEqual(report.stores.api.tenantAssets, [{kind: 'run', count: 1}]);
    assert.equal(report.stores.api.storeSha256, createHash('sha256').update(input).digest('hex'));
    assert.deepEqual(await readFile(apiPath), input);
    assert.deepEqual(await readdir(archive), ['api.sqlite']);
  } finally {
    await chmod(archive, 0o700);
  }
});

test('unattributed executions and runs without storage accounting cannot appear fully inventoried', async t => {
  const f = await layout(t);
  const api = new ApiResources(f.stores.api);
  api.bind('execution', 'missing-job', f.tenantId);
  api.bind('execution', 'other-tenant', 'tenant-b');
  api.close();
  const limits = {runs: 2, sourceBytes: 1000, tasks: 2, workers: 2};
  const hcie = new HcieRunAdmission(f.stores.hcie, {tenant: limits, global: limits});
  hcie.reserve({runId: 'retained', tenantId: f.tenantId, coordinatorPath: join(f.root, 'analysis'),
    revisionSha256: sha, policySha256: sha, maxSourceBytes: 100, maxTasks: 1, maxActive: 1});
  hcie.close();
  const submissions = new DatabaseSync(f.stores.submissions);
  submissions.exec("CREATE TABLE submissions(tenant TEXT,state TEXT,bytes INTEGER); INSERT INTO submissions VALUES('tenant-a','private fixture details',5)");
  submissions.close();
  await Promise.all(Object.values(f.stores).map(path => chmod(path, 0o600)));
  const inventory = await inventoryAccountRetention(f);
  assert.equal(inventory.stores.api.unattributedExecutions, 1);
  assert.equal(inventory.stores.hcie.unaccountedRuns, 1);
  assert.equal(inventory.stores.hcie.accountedStorageBytes, null);
  assert.deepEqual(inventory.stores.submissions.states, [{state: 'UNKNOWN', count: 1, bytes: 5}]);
  assert.doesNotMatch(JSON.stringify(inventory), /private fixture details|other-tenant|missing-job/);
});

test('prepared admission remains in subject custody before any dispatch or financial settlement', async t => {
  const f = await layout(t);
  const {tenantId: tenant} = f;
  const api = new ApiResources(f.stores.api);
  const jobId = 'dd9febc3-cf58-4d12-9f80-84e08f95fc8d';
  try {
    api.configureExecutionCredits(true);
    api.applyExecutionCreditEvent({id: 'custody-plan', tenant, kind: 'ENTITLEMENT',
      generation: 1, expires: Date.now() + 300000, spendLimit: 200000, simultaneous: 1});
    api.applyExecutionCreditEvent({id: 'custody-credit', tenant, kind: 'CREDIT', units: 200000});
    api.bindExecution({jobId, tenant, expiresAt: Date.now() + 60000,
      authority: {userId: subjectId, tenantId: tenant, aal2: true},
      credit: {requestId: 'custody-request', project: 'fixture', revision: sha},
      preparation: {runId: jobId, profileId: 'suite', definitionSha256: 'f'.repeat(64), revisionSha256: sha}});
    assert.deepEqual(api.recentExecutionIds(tenant), []);
  } finally { api.close(); }
  await chmod(f.stores.api, 0o600);
  const options = {...f, stores: {api: f.stores.api}};
  const report = await inventoryAccountRetention(options);
  assert.deepEqual(report.stores.api.subjectExecutions, [{state: 'PREPARED', count: 1}]);
  assert.equal(report.stores.api.creditReconciliation.status, 'MATCHED');
  assert.equal(report.stores.api.creditReconciliation.heldMilliseconds, '180000');
  assert.equal(report.deletionAuthorized, false);
  const other = await inventoryAccountRetention({...options, subjectId: otherSubject});
  assert.deepEqual(other.stores.api.subjectExecutions, []);
  assert.doesNotMatch(JSON.stringify(other), /custody-request|dd9febc3/);
  const db = new DatabaseSync(f.stores.api);
  try { db.exec('DELETE FROM api_execution_outbox'); } finally { db.close(); }
  const torn = await inventoryAccountRetention(options);
  assert.equal(torn.stores.api.creditReconciliation.status, 'MISMATCH');
  assert.equal(torn.deletionAuthorized, false);
});

test('inactive HCIE custody reports hidden reservation drift and global or tenant quota mismatch without opening a writer', async t => {
 const f=await layout(t),api=new ApiResources(f.stores.api);api.close();
 const cap={runs:4,sourceBytes:400,tasks:4,workers:4,storageBytes:1000},policy={tenant:{...cap,storageBytes:600},global:cap};
 const hcie=new HcieRunAdmission(f.stores.hcie,policy);
 for(const tenantId of ['tenant-a','tenant-b'])hcie.reserve({runId:tenantId+'-analysis',tenantId,coordinatorPath:join(f.root,tenantId),revisionSha256:sha,policySha256:sha,maxSourceBytes:20,maxTasks:1,maxActive:1,maxStorageBytes:400});
 hcie.close();await Promise.all([f.stores.hcie,f.stores.api].map(path=>chmod(path,0o600)));
 const scoped={...f,stores:{api:f.stores.api,hcie:f.stores.hcie}};
 const healthy=await inventoryAccountRetention(scoped);
 assert.deepEqual(healthy.stores.hcie.reservationReconciliation,{authorization:false,scope:'RETAINED_RESERVATION_ACCOUNTING',status:'MATCHED',storageRequired:true,issues:[]});
 assert.equal(healthy.stores.hcie.accountedStorageBytes,400);
 const db=new DatabaseSync(f.stores.hcie);
 db.exec("UPDATE hcie_run_storage SET bytes=399 WHERE run_id='tenant-b-analysis'");db.close();
 const changed=await inventoryAccountRetention(scoped);
 assert.equal(changed.stores.hcie.accountedStorageBytes,400);
 assert.equal(changed.stores.hcie.reservationReconciliation.status,'MISMATCH');
 assert.deepEqual(changed.stores.hcie.reservationReconciliation.issues,['RESERVATION_BINDING_MISMATCH']);
 assert.doesNotMatch(JSON.stringify(changed),/tenant-b-analysis|tenant-b/);
 const altered=new DatabaseSync(f.stores.hcie);
 altered.exec("UPDATE hcie_run_storage SET bytes=700 WHERE run_id='tenant-b-analysis'; UPDATE hcie_runs SET binding=json_set(binding,'$.requested.storageBytes',700) WHERE tenant='tenant-b'");altered.close();
 const over=await inventoryAccountRetention(scoped);assert.deepEqual(over.stores.hcie.reservationReconciliation.issues,['TENANT_RESERVATION_BUDGET_MISMATCH','GLOBAL_RESERVATION_BUDGET_MISMATCH']);
 assert.equal(over.deletionAuthorized,false);
 const damaged=new DatabaseSync(f.stores.hcie);damaged.exec('DROP TABLE hcie_run_budget');damaged.close();
 const missing=await inventoryAccountRetention(scoped);assert.deepEqual(missing.stores.hcie.reservationReconciliation.issues,['RESERVATION_SCHEMA_OR_POLICY_INVALID']);assert.equal(missing.deletionAuthorized,false);
});
test('one multi-schema SQLite file cannot represent separate protected retention stores', async t=>{
 const f=await layout(t),api=new ApiResources(f.stores.api);api.close();
 const sub=new SubmissionAdmission(f.stores.api);sub.close();await chmod(f.stores.api,0o600);
 await assert.rejects(inventoryAccountRetention({...f,stores:{api:f.stores.api,submissions:f.stores.api}}),/Distinct private retention database files/);
});

test('inactive submission retention reports missing original reservation custody without releasing bytes or leaking foreign IDs',async t=>{
 const f=await layout(t),api=new ApiResources(f.stores.api);api.close();const admission=new SubmissionAdmission(f.stores.submissions);
 const entries=[{path:'a.js',type:'file',bytes:5,sha256:sha}],own=admission.reserve({tenantId:f.tenantId,entries}),foreign=admission.reserve({tenantId:'tenant-b',entries});admission.close();
 await Promise.all([f.stores.api,f.stores.submissions].map(path=>chmod(path,0o600)));
 const scope={...f,stores:{api:f.stores.api,submissions:f.stores.submissions}};
 const report=await inventoryAccountRetention(scope);assert.deepEqual(report.stores.submissions.reservationReconciliation,{scope:'RETAINED_SUBMISSION_RESERVATIONS',authorization:false,status:'MATCHED',issues:[]});
 const damaged=new DatabaseSync(f.stores.submissions);damaged.prepare('UPDATE submissions SET bytes=0 WHERE id=?').run(foreign.id);damaged.close();
 const drift=await inventoryAccountRetention(scope);assert.deepEqual(drift.stores.submissions.states,[{state:'RESERVED',count:1,bytes:5}]);assert.deepEqual(drift.stores.submissions.reservationReconciliation.issues,['RESERVATION_CUSTODY_MISMATCH']);assert.equal(drift.deletionAuthorized,false);
 assert.doesNotMatch(JSON.stringify(drift),new RegExp(own.id+'|'+foreign.id+'|tenant-b'));
});
test('fully stripped modern submission and HCIE reservation schemas cannot masquerade as legacy unavailable accounting',async t=>{
 const f=await layout(t),api=new ApiResources(f.stores.api);api.close();
 const a=new SubmissionAdmission(f.stores.submissions),ent=[{type:'file',path:'a.js',bytes:3,sha256:sha}];a.reserve({tenantId:f.tenantId,entries:ent});a.close();
 const h=new HcieRunAdmission(f.stores.hcie,{tenant:{runs:2,sourceBytes:10,tasks:2,workers:2},global:{runs:2,sourceBytes:10,tasks:2,workers:2}});
 h.reserve({runId:'r',tenantId:f.tenantId,coordinatorPath:join(f.root,'run'),revisionSha256:sha,policySha256:sha,maxSourceBytes:3,maxTasks:1,maxActive:1});h.close();
 for(const [name,sql] of [['submissions','DROP TABLE submission_policy; DROP TABLE submission_reservation_custody'],['hcie','DROP TABLE hcie_run_budget; DROP TABLE hcie_run_storage']]){const db=new DatabaseSync(f.stores[name]);db.exec(sql);db.close();}
 await Promise.all(Object.values(f.stores).map(path=>chmod(path,0o600)));
 const report=await inventoryAccountRetention(f);
 for(const name of ['submissions','hcie'])assert.deepEqual(report.stores[name].reservationReconciliation.issues,['RESERVATION_SCHEMA_OR_POLICY_INVALID']);
 assert.equal(report.deletionAuthorized,false);
 assert.throws(()=>new SubmissionAdmission(f.stores.submissions),/policy mismatch/);
 assert.throws(()=>new HcieRunAdmission(f.stores.hcie,{tenant:{runs:2,sourceBytes:10,tasks:2,workers:2},global:{runs:2,sourceBytes:10,tasks:2,workers:2}}),/policy mismatch/);
});

test('restored execution custody detects missing, foreign and ambiguous identity links without revealing other accounts',async t=>{
 const f=await layout(t),api=new ApiResources(f.stores.api);
 try{
  api.configureExecutionCredits(true);
  for(const tenant of ['tenant-a','tenant-b']){
   api.applyExecutionCreditEvent({id:tenant+'-plan',tenant,kind:'ENTITLEMENT',generation:1,expires:Date.now()+300000,spendLimit:500000,simultaneous:2});
   api.applyExecutionCreditEvent({id:tenant+'-receipt',tenant,kind:'CREDIT',units:500000});
  }
  for(const [jobId,tenant,userId] of [['local-custody','tenant-a',subjectId],['local-other','tenant-a',otherSubject],['foreign-custody','tenant-b',subjectId]])
   api.bindExecution({jobId,tenant,expiresAt:Date.now()+60000,authority:{userId,tenantId:tenant,aal2:true},credit:{requestId:jobId,project:'fixture',revision:sha}});
 }finally{api.close();}
 await chmod(f.stores.api,0o600);
 const config={...f,stores:{api:f.stores.api}},initial=await inventoryAccountRetention(config);
 assert.deepEqual(initial.stores.api.executionCustodyIntegrity,{status:'MATCHED',knownTenantJobIdentities:2,unattributedIdentities:0,unscopableRestoreIdentity:false});
 assert.deepEqual(initial.stores.api.subjectExecutions,[{state:'PENDING',count:1}]);
 const original=await readFile(f.stores.api),observations=new Map([['matched',initial]]);
 const controls=[
  ["DELETE FROM api_ownership WHERE id='local-custody'",1,false],
  ["UPDATE api_ownership SET tenant='tenant-b' WHERE id='local-custody'",1,false],
  ["UPDATE api_run_reservations SET tenant='tenant-b' WHERE id=(SELECT reservation_id FROM api_execution_jobs WHERE job_id='local-custody')",1,false],
  ["CREATE TABLE copied AS SELECT * FROM api_execution_authority; DROP TABLE api_execution_authority; ALTER TABLE copied RENAME TO api_execution_authority; INSERT INTO api_execution_authority SELECT * FROM api_execution_authority WHERE job_id='local-custody'",1,false],
  ["UPDATE api_execution_jobs SET state='UNKNOWN PRIVATE STATE' WHERE job_id='local-custody'",1,false],
  ["DELETE FROM api_ownership WHERE id='local-custody'; DELETE FROM api_credit_jobs WHERE job_id='local-custody'; DELETE FROM api_run_reservations WHERE id=(SELECT reservation_id FROM api_execution_jobs WHERE job_id='local-custody')",0,true],
 ];
 for(const [index,[sql,unattributed,unscopable]] of controls.entries()){
  const path=join(f.root,'damaged-'+index+'.sqlite');await writeFile(path,original,{mode:0o600,flag:'wx'});
  const db=new DatabaseSync(path);try{db.exec(sql);}finally{db.close();}
  const report=await inventoryAccountRetention({...f,stores:{api:path}});
  observations.set(restoredExecutionCustodyCases[index+1],report);
  const custody=report.stores.api.executionCustodyIntegrity;
  assert.equal(custody.status,'INCOMPLETE');assert.equal(custody.unattributedIdentities,unattributed);assert.equal(custody.unscopableRestoreIdentity,unscopable);
  assert.equal(report.stores.api.subjectExecutions,null);assert.equal(report.deletionAuthorized,false);
  assert.doesNotMatch(JSON.stringify(report),/local-custody|local-other|foreign-custody|UNKNOWN PRIVATE STATE|tenant-b/);
 }
 const hash=value=>createHash('sha256').update(value).digest('hex');
 const revision=hash(JSON.stringify(await Promise.all(['../src/retention-inventory.js','../src/formal-restored-execution-custody.js'].map(async p=>hash(await readFile(new URL(p,import.meta.url)))))));
 const empty={observed:false,complete:false,subjectKnown:false,deletionAuthorized:false};
 const state=action=>{const report=observations.get(action);assert.ok(report);return {observed:true,complete:report.stores.api.executionCustodyIntegrity.status==='MATCHED',subjectKnown:report.stores.api.subjectExecutions!==null,deletionAuthorized:report.deletionAuthorized};};
 const projection={id:'restored-execution-custody-actual-sqlite',definitionSha256:hash(JSON.stringify([revision,[...observations].map(([action,report])=>[action,report.stores.api.storeSha256,state(action)])])),maxTransitions:64,
  async observe({trace,action,revisionSha256}){assert.equal(revisionSha256,revision);let before=empty;for(const step of trace.slice(1)){before=state(step.action);assert.deepEqual(before,step.state);}return {before,enabled:true,state:state(action)};}};
 const model=normalizeFormalModel(restoredExecutionCustodyModel(revision)),checked=await checkFormalTransitionWitnesses(model,projection);
 assert.equal(checked.checked?.status,'FIXED_POINT',JSON.stringify(checked));assert.equal(checked.implementation.transitionsChecked,21);
 for(const mutation of restoredExecutionCustodyMutations){
  const mutated=normalizeFormalModel(restoredExecutionCustodyModel(revision,mutation));assert.equal(checkReachability(mutated).status,'COUNTEREXAMPLE');
  assert.equal((await checkFormalTransitionWitnesses(mutated,projection)).reason,'IMPLEMENTATION_TRANSITION_MISMATCH');
 }
 for(const config of [{kind:'z3',library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION},{kind:'tlc',library:process.env.TESTLAB_TLC_LIBRARY,java:process.env.TESTLAB_TLC_JAVA,librarySha256:TLC_SHA256,version:'1.7.4'}])if(config.library){
  const proof=await createRegisteredFormalVerifier(config,projection).evaluate(restoredExecutionCustodyModel(revision));assert.equal(proof.status,'PROVEN_WITHIN_STATED_ASSUMPTIONS',JSON.stringify(proof));assert.equal(proof.implementation.transitionsChecked,21);
  for(const mutation of restoredExecutionCustodyMutations)assert.equal((await createRegisteredFormalVerifier(config).evaluate(restoredExecutionCustodyModel(revision,mutation))).status,'DISPROVEN_WITH_COUNTEREXAMPLE');
 }
});

test('large restored execution inventory refuses an over-budget tenant instead of truncating custody',{timeout:20000},async t=>{
 const f=await layout(t),api=new ApiResources(f.stores.api);api.close();
 const db=new DatabaseSync(f.stores.api);
 try{
  db.exec('BEGIN');const insert=db.prepare('INSERT INTO api_ownership(kind,id,tenant) VALUES(?,?,?)');
  for(let i=0;i<20001;i++)insert.run('execution','large-fixture-'+String(i).padStart(5,'0'),f.tenantId);
  db.exec('COMMIT');
 }finally{db.close();}
 await chmod(f.stores.api,0o600);
 const result=await inventoryAccountRetention({...f,stores:{api:f.stores.api}});
 assert.deepEqual(result.stores.api.executionCustodyIntegrity,{status:'BUDGET_EXCEEDED'});
 assert.equal(result.stores.api.subjectExecutions,null);assert.equal(result.stores.api.unattributedExecutions,null);
 assert.equal(result.deletionAuthorized,false);assert.doesNotMatch(JSON.stringify(result),/large-fixture-/);
});
