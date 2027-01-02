import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {createFormalEvidenceWorker, createFormalEvidenceReviewer} from '../src/formal-evidence.js';
import {openSourceLinkedModels} from '../src/source-linked-formal-model.js';
import {readFileSync} from 'node:fs';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {DurableExecution} from '../src/durable-execution.js';
import {ApiResources} from '../src/api-resources.js';
import {maximumGuestMilliseconds} from '../src/execution-credits.js';
import {checkReachability, normalizeFormalModel} from '../src/formal-model.js';
import {checkFormalTransitionWitnesses} from '../src/formal-transition-witnesses.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';
import {TLC_SHA256} from '../src/tlc-formal-verification.js';

const digest = value => createHash('sha256').update(value).digest('hex');
const sourceFiles = ['api-resources.js', 'execution-credits.js', 'durable-execution.js'];
const revisionSha256 = digest(JSON.stringify(sourceFiles.map(path =>
  [path, digest(readFileSync(new URL('../src/' + path, import.meta.url)))])));
const definitionSha256 = digest(readFileSync(new URL(import.meta.url)));
const variables = ['held', 'uncertain', 'closed', 'charged', 'refunded', 'accountingCorrect', 'wrongPath'];
const not = term => ['not', term];
const and = (...terms) => terms.reduce((left, right) => ['and', left, right]);
const pending = and('held', not('uncertain'));
const settled = {held: false, uncertain: false, closed: true, charged: true};

function creditModel(mutation) {
  return {
    version: 1, id: 'execution-credit-settlement', revisionSha256,
    requirements: ['FV-03', 'TL-VM-CREDITS'], steps: 8, variables,
    initial: and(...variables.map(variable => variable === 'accountingCorrect' ? variable : not(variable))),
    invariant: and('accountingCorrect', not('wrongPath'), ['implies', 'refunded', 'charged'],
      ['implies', 'charged', 'closed'], ['implies', 'uncertain', 'held'], not(and('held', 'closed'))),
    actions: [
      {id: 'reserve', when: and(not('held'), not('closed')), set: {held: true}},
      {id: 'interrupt', when: pending, set: {uncertain: true}},
      {id: 'release', when: pending, set: {held: false, closed: true}},
      {id: 'complete', when: mutation === 'bypassRecovery' ? 'held' : pending, set: {...settled, wrongPath: 'uncertain'}},
      {id: 'recover', when: 'uncertain', set: settled},
      {id: 'refund', when: mutation === 'repeatRefund' ? 'charged' : and('charged', not('refunded')),
        set: {refunded: true, accountingCorrect: not('refunded')}},
      {id: 'overcharge', when: false, set: {}},
      {id: 'foreignRefund', when: false, set: {}},
    ],
  };
}

const tenant = 'fixture-owner';
const foreignTenant = 'fixture-other';
const actualCharge = 17;
const initialBalance = maximumGuestMilliseconds + actualCharge;
const credit = {requestId: 'fixture-request', project: 'fixture-project', revision: revisionSha256};
const authority = {tenantId: tenant, userId: 'fixture-user', aal2: true};

function observeTransition(path, trace, action, mode) {
  const deferred = mode === 'deferred';
  const prepared = mode === 'prepared';
  const jobId = prepared ? '7a709c32-fae6-4656-9f6a-74533aad1ffb' : 'fixture-job';
  let resources = new ApiResources(path);
  const reopen = () => {
    resources.close();
    resources = new ApiResources(path);
    resources.configureExecutionCredits(true);
  };

  function prepare(account) {
    resources.applyExecutionCreditEvent({
      id: `entitlement-${account}`, kind: 'ENTITLEMENT', tenant: account, generation: 1,
      expires: Date.now() + 60000, spendLimit: initialBalance, simultaneous: 1,
    });
    resources.applyExecutionCreditEvent({id: `credit-${account}`, kind: 'CREDIT', tenant: account, units: initialBalance});
  }

  function state() {
    const job = resources.executionJob(jobId);
    const usage = resources.executionCreditUsage(tenant);
    const foreign = resources.executionCreditUsage(foreignTenant);
    const row = usage.latestExecutions[0];
    const held = row?.state === 'HELD' || row?.state === 'RECONCILIATION';
    const uncertain = row?.state === 'RECONCILIATION';
    const charged = row?.state === 'SETTLED';
    const released = row?.state === 'RELEASED';
    const refunded = (row?.refunded ?? 0) > 0;
    const countersMatch = usage.balance === initialBalance - (charged ? actualCharge : 0) + (refunded ? actualCharge : 0) &&
      usage.held === (held ? maximumGuestMilliseconds : 0) && usage.spent === (charged ? actualCharge : 0) &&
      (row?.consumed ?? 0) === (charged ? actualCharge : 0) && (row?.refunded ?? 0) === (refunded ? actualCharge : 0) &&
      usage.latestExecutions.length === (job ? 1 : 0);
    const jobState = uncertain ? 'NEEDS_RECONCILIATION' : held ? 'PENDING' : charged ? 'COMPLETE' : released ? 'BLOCKED' : null;
    const linked = (job?.state ?? null) === jobState && resources.owns('execution', jobId, tenant) === Boolean(job) &&
      resources.hasUnconfirmedExecution() === uncertain && !resources.owns('execution', jobId, foreignTenant);
    const accountingCorrect = countersMatch && linked && foreign.balance === initialBalance &&
      foreign.held === 0 && foreign.spent === 0 && foreign.latestExecutions.length === 0;
    return {held, uncertain, closed: charged || released, charged, refunded, accountingCorrect, wrongPath};
  }

  let wrongPath = false;
  function apply(id) {
    const job = resources.executionJob(jobId);
    switch (id) {
      case 'reserve': {
        let allocations = 0;
        const identity = deferred ? {createJobId: () => { allocations++; return jobId; }} : {jobId};
        if (prepared) identity.preparation = {runId: jobId, profileId: 'fixture-profile', revisionSha256, definitionSha256};
        const bound = resources.bindExecution({...identity, tenant, credit, authority, expiresAt: Date.now() + 30000});
        assert.equal(bound, jobId);
        if (prepared && !job) {
          reopen();
          assert.equal(resources.executionJob(jobId).state, 'PREPARED');
          assert.deepEqual(resources.pendingExecutions(), []);
          assert.equal(resources.executionCreditUsage(tenant).held, maximumGuestMilliseconds);
          const unexpected = () => assert.fail('No dispatch allowed in a reservation witness');
          const journal = new DurableExecution(path + '.journal', {profiles: [
            {id: 'fixture-profile', definitionSha256, execute: unexpected, verify: unexpected},
          ]});
          try {
            resources.publishPrepared(jobId, intent => journal.submit({profileId: intent.profileId,
              revisionSha256: intent.revisionSha256, expectedDefinitionSha256: intent.definitionSha256,
              preparedRunId: intent.runId}));
            assert.equal(journal.get(jobId).state, 'QUEUED');
            assert.deepEqual(resources.preparedExecutions(), []);
          } finally {
            journal.close();
          }
        }
        assert.equal(allocations, deferred && !job ? 1 : 0);
        return job === null && resources.executionJob(jobId) !== null;
      }
      case 'interrupt':
      case 'release':
        resources.blockExecution(jobId, {unconfirmed: id === 'interrupt'});
        return job?.state !== resources.executionJob(jobId)?.state;
      case 'complete':
      case 'recover':
      case 'overcharge':
        try {
          resources.completeRun(job?.reservationId ?? 'missing-reservation', {
            runId: 'fixture-report', bytes: 24, jobId, recovered: id === 'recover',
            consumed: id === 'overcharge' ? maximumGuestMilliseconds + 1 : actualCharge,
          });
          wrongPath ||= id === 'complete' && job?.state === 'NEEDS_RECONCILIATION';
          return true;
        } catch (error) {
          if (!['Reservation unavailable or exceeded', 'Execution job unavailable', 'Verified usage exceeds reservation'].includes(error.message)) throw error;
          return false;
        }
      case 'refund':
      case 'foreignRefund':
        try {
          return resources.applyExecutionCreditEvent({
            id: id === 'refund' ? 'fixture-refund' : 'fixture-foreign-refund', kind: 'REFUND',
            tenant: id === 'refund' ? tenant : foreignTenant, jobId, units: actualCharge,
          });
        } catch (error) {
          if (error.message !== 'Refund exceeds verified charge') throw error;
          return false;
        }
      default:
        throw Error('Unexpected fixture action');
    }
  }
  try {
    resources.configureExecutionCredits(true);
    prepare(tenant);
    prepare(foreignTenant);
    for (const step of trace.slice(1)) {
      assert.equal(apply(step.action), true, step.action);
      reopen();
    }
    const before = state();
    const enabled = apply(action);
    reopen();
    return {before, enabled, state: state()};
  } finally {
    resources.close();
  }
}

function fixtureProjection(root) {
  let counter = 0;
  return {
    id: 'api-execution-credit-sqlite',
    definitionSha256,
    maxTransitions: 64,
    observe({revisionSha256: revision, trace, action}) {
      assert.equal(revision, revisionSha256);
      const path = join(root, 'witness-' + counter++);
      const direct = observeTransition(path + '.sqlite', trace, action, 'direct');
      const deferred = observeTransition(path + '-deferred.sqlite', trace, action, 'deferred');
      assert.deepEqual(deferred, direct, 'Credit transition differs for deferred allocation');
      const prepared = observeTransition(path + '-prepared.sqlite', trace, action, 'prepared');
      assert.deepEqual(prepared, direct, 'Credit transition differs for prepared allocation');
      return direct;
    },
  };
}

test('finite execution credit model matches real transactional API resource witnesses after reopen', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-credit-witness-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const projection = fixtureProjection(root);
  const model = normalizeFormalModel(creditModel());
  const result = await checkFormalTransitionWitnesses(model, projection);
  assert.equal(result.checked?.status, 'FIXED_POINT', result.reason);
  assert.equal(result.implementation?.transitionsChecked, result.checked.states * model.actions.length);
  assert.equal(result.implementation?.transitionsChecked, 48);

  for (const mutation of ['bypassRecovery', 'repeatRefund']) {
    const faulty = normalizeFormalModel(creditModel(mutation));
    assert.equal(checkReachability(faulty).status, 'COUNTEREXAMPLE');
    assert.equal((await checkFormalTransitionWitnesses(faulty, projection)).reason, 'IMPLEMENTATION_TRANSITION_MISMATCH');
  }
});

for (const config of [
  {kind: 'z3', library: process.env.TESTLAB_Z3_LIBRARY, librarySha256: process.env.TESTLAB_Z3_SHA256,
    version: process.env.TESTLAB_Z3_VERSION},
  {kind: 'tlc', java: process.env.TESTLAB_TLC_JAVA, library: process.env.TESTLAB_TLC_LIBRARY,
    librarySha256: TLC_SHA256, version: '1.7.4'},
]) {
  test(`${config.kind} agrees with the transactional credit projection and detects both model mutations`,
    {skip: !config.library}, async t => {
      const root = await mkdtemp(join(tmpdir(), 'testlab-credit-solver-'));
      t.after(() => rm(root, {recursive: true, force: true}));
      const projected = createRegisteredFormalVerifier(config, fixtureProjection(root));
      const verifier = createRegisteredFormalVerifier(config);
      const verified = await projected.evaluate(creditModel());
      assert.equal(verified.status, 'PROVEN_WITHIN_STATED_ASSUMPTIONS', JSON.stringify(verified));
      assert.equal(verified.implementation.transitionsChecked, 48);
      assert.equal(await projected.verify(creditModel(), verified), true);
      for (const mutation of ['bypassRecovery', 'repeatRefund']) {
        const faulty = await verifier.evaluate(creditModel(mutation));
        assert.equal(faulty.status, 'DISPROVEN_WITH_COUNTEREXAMPLE', JSON.stringify(faulty));
      }
    });
}

test('real Z3 credit witnesses are independently signed and current only for the recorded implementation revision', {skip:!process.env.TESTLAB_Z3_LIBRARY}, async t=>{
  const root=await mkdtemp(join(tmpdir(),'testlab-credit-linked-evidence-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const workerRoot=join(root,'worker-witness'), reviewerRoot=join(root,'reviewer-witness');
  const {mkdir}=await import('node:fs/promises');
  await Promise.all([mkdir(workerRoot),mkdir(reviewerRoot)]);
  const config={kind:'z3',library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
  const model=creditModel();
  const scope={runId:'credit-link-fixture',tenantId:tenant,solverSha256:config.librarySha256};
  const source={kind:'hcie',tenantId:tenant,recordId:'credit-implementation-fixture',revisionSha256};
  const a=generateKeyPairSync('ed25519'), b=generateKeyPairSync('ed25519');
  const worker=createFormalEvidenceWorker({database:join(root,'worker.sqlite'),verifier:createRegisteredFormalVerifier(config,fixtureProjection(workerRoot)),privateKey:a.privateKey});
  const reviewer=createFormalEvidenceReviewer({database:join(root,'reviewer.sqlite'),verifier:createRegisteredFormalVerifier(config,fixtureProjection(reviewerRoot)),workerPublicKey:a.publicKey,privateKey:b.privateKey});
  const links=openSourceLinkedModels(join(root,'links.sqlite'));
  try{
    const observation=await worker.produce({model,scope});
    assert.equal(observation.report.implementation.transitionsChecked,48);
    const bundle=await reviewer.review({model,scope,observation});
    const trust={scope,bundle,workerPublicKey:a.publicKey,reviewerPublicKey:b.publicKey};
    links.link(model,source);
    const verified=links.assessVerified(model,source,trust);
    assert.equal(verified.evidenceCurrent,true);
    assert.equal(verified.evidenceReview,'INDEPENDENTLY_REPRODUCED');
    assert.equal(verified.formalStatus,'PROVEN_WITHIN_STATED_ASSUMPTIONS');
    assert.equal(verified.sourceProved,false);
    assert.equal(links.assessVerified(model,{...source,revisionSha256:digest('changed-credit-source')},trust).status,'INVALIDATED');
    assert.equal(links.assessVerified(model,source,trust).evidenceCurrent,false);
  }finally{links.close();worker.close();reviewer.close();}
});
