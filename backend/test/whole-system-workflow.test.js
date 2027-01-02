import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync, randomUUID} from 'node:crypto';
import {chmod, mkdir, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import {createServer} from 'node:http';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {test} from 'node:test';
import {pathToFileURL} from 'node:url';
import {DurableExecution} from '../src/durable-execution.js';
import {createFormalEvidenceReviewer, createFormalEvidenceWorker} from '../src/formal-evidence.js';
import {formalDigest} from '../src/formal-model.js';
import {openFormalResultsCatalog} from '../src/formal-results-catalog.js';
import {createHttpContractProfile} from '../src/http-contract-profile.js';
import {identifySourceLanguage} from '../src/language-intelligence.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';
import {createReviewedCapabilityRegistry} from '../src/capability-registry.js';
import {openSourceLinkedModels} from '../src/source-linked-formal-model.js';
import {createSqliteReferenceProfile} from '../src/sqlite-reference-profile.js';
import {SubmissionAdmission} from '../src/submission-admission.js';
import {admitAndStageSubmission} from '../src/submission-intake.js';
import {runWholeSystemAssurance} from '../src/whole-system-assurance.js';
import {compareWholeSystemRetest} from '../src/whole-system-retest.js';
import {wholeSystemScopeContextSha256,wholeSystemFormalCycleSha256} from '../src/whole-system-cycle-scope.js';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const principal = {tenantId: 'fixture-tenant', projects: ['fixture'], permissions: ['runs:read']};
const requirementId = 'tenant-owner-visible';
const capacity = () => true;
const ownerQuery = 'SELECT a.id FROM entries e JOIN accounts a ON e.tenant_id = a.tenant_id AND e.owner_id = a.id';
const solver = {library: process.env.TESTLAB_Z3_LIBRARY, librarySha256: process.env.TESTLAB_Z3_SHA256,
  version: process.env.TESTLAB_Z3_VERSION};

async function registerFormal(root, workspaceRoot, submission, corrected, observe, assurance) {
  const {revisionSha256} = submission;
  const model = {
    version: 1, id: 'owner-insert-projection', revisionSha256, requirements: [requirementId],
    variables: ['inserted', 'ownerExists'], steps: 1, initial: ['and', ['not', 'inserted'], ['not', 'ownerExists']],
    actions: [{id: 'insert', when: ['not', 'inserted'], set: {inserted: true, ownerExists: corrected}}],
    invariant: ['implies', 'inserted', 'ownerExists'],
  };
  const scope = {runId: randomUUID(), tenantId: submission.tenantId, solverSha256: solver.librarySha256,
    ...(assurance?{assurance}:{})};
  const workerKey = generateKeyPairSync('ed25519');
  const reviewerKey = generateKeyPairSync('ed25519');
  const projection = {id: 'fixture-sqlite-insert', maxTransitions: 4, observe};
  const workerVerifier = createRegisteredFormalVerifier(solver, projection);
  const mismatched = structuredClone(model);
  mismatched.actions[0].set.ownerExists = !corrected;
  const control = await workerVerifier.evaluate(mismatched);
  assert.equal(control.status, 'INCONCLUSIVE');
  assert.equal(control.reason, 'IMPLEMENTATION_TRANSITION_MISMATCH');
  if (corrected) {
    const limited = createRegisteredFormalVerifier(solver, {...projection, maxTransitions: 1});
    const incomplete = await limited.evaluate(model);
    assert.equal(incomplete.status, 'INCONCLUSIVE');
    assert.equal(incomplete.reason, 'IMPLEMENTATION_WITNESS_COVERAGE_LIMIT');
  }
  const worker = createFormalEvidenceWorker({database: join(root, 'formal-worker.db'),
    verifier: workerVerifier, privateKey: workerKey.privateKey});
  const reviewer = createFormalEvidenceReviewer({database: join(root, 'formal-reviewer.db'),
    verifier: createRegisteredFormalVerifier(solver, projection),
    workerPublicKey: workerKey.publicKey, privateKey: reviewerKey.privateKey});
  const links = openSourceLinkedModels(join(root, 'links.db'));
  const source = {kind: 'submission', tenantId: submission.tenantId, recordId: submission.id, revisionSha256};
  let bundle;
  try {
    links.link(model, source);
    const observation = await worker.produce({model, scope});
    bundle = await reviewer.review({model, scope, observation});
    assert.equal(links.assess(model, source, observation.report).evidenceCurrent, true);
  } finally {
    links.close();
    reviewer.close();
    worker.close();
  }
  const save = async (name, content) => {
    const path = join(root, scope.runId + '-' + name);
    await writeFile(path, content, {mode: 0o600});
    return path;
  };
  const [evidenceFile, workerPublicKey, reviewerPublicKey] = await Promise.all([
    save('evidence.json', JSON.stringify(bundle)),
    save('worker.pem', workerKey.publicKey.export({type: 'spki', format: 'pem'})),
    save('reviewer.pem', reviewerKey.publicKey.export({type: 'spki', format: 'pem'})),
  ]);
  const path = await save('catalog.json', JSON.stringify({version: 1,
    entries: [{scope, project: assurance?.projectId??'fixture', model, evidenceFile, workerPublicKey, reviewerPublicKey}]}));
  return {
    formalEvidence: {catalog: await openFormalResultsCatalog({path, workspaceRoot}), principal},
    formalRunId: scope.runId, formalEvidenceSha256: formalDigest(bundle), evidenceFile,scope,
  };
}

async function fixtureCycle(root, workspaceRoot, admission, corrected, withFormal, projectScope) {
  const files = {
    'service.mjs': Buffer.from('export function payload(db) { return { owner: db.prepare(' +
      JSON.stringify(ownerQuery) + ').get()?.id ?? null }; }'),
    'schema.sql': Buffer.from(`
      CREATE TABLE accounts(tenant_id TEXT, id TEXT, PRIMARY KEY (tenant_id, id));
      CREATE TABLE entries(tenant_id TEXT, owner_id TEXT,
        FOREIGN KEY (tenant_id, owner_id) REFERENCES accounts(tenant_id, id));
      INSERT INTO accounts VALUES ('tenant-a', 'owner');
    `),
    'insert.sql': Buffer.from(`INSERT INTO entries VALUES ('${corrected ? 'tenant-a' : 'tenant-b'}', 'owner');`),
  };
  const entries = Object.entries(files).map(([path, bytes]) =>
    ({path, bytes: bytes.length, sha256: hash(bytes), type: 'file'}));
  const submission = await admitAndStageSubmission({admission, root: workspaceRoot, tenantId: principal.tenantId,
    entries, readChunks: path => [files[path]], checkCapacity: capacity});
  assert.equal(submission.state, 'STAGED');
  assert.equal(admission.get('other-tenant', submission.id), null);
  const bytes = async path => {
    const result = await readFile(join(workspaceRoot, submission.stagedId, 'source', path));
    assert.equal(hash(result), entries.find(entry => entry.path === path).sha256);
    return result;
  };
  const language = identifySourceLanguage({path: 'service.mjs', bytes: await bytes('service.mjs')});
  assert.equal(language.status, 'IDENTIFIED');
  const {payload} = await import(pathToFileURL(join(workspaceRoot, submission.stagedId, 'source', 'service.mjs')));
  const {revisionSha256} = submission;
  const scope = {revisionSha256, fixtureSha256: revisionSha256};
  let disagree = false;
  let onHttpReview;
  const httpCollections = [];
  async function createDatabase(path, {insert = true} = {}) {
    const database = new DatabaseSync(path, {enableForeignKeyConstraints: false});
    try {
      database.exec((await bytes('schema.sql')).toString());
      if (insert) database.exec((await bytes('insert.sql')).toString());
      return database;
    } catch (error) {
      database.close();
      throw error;
    }
  }
  const openHttp = async (role, binding) => {
    const database = await createDatabase(':memory:');
    if (role === 'collector') httpCollections.push(binding.revisionSha256);
    if (role === 'reviewer') await onHttpReview?.();
    if (role === 'reviewer' && disagree) {
      database.exec("UPDATE entries SET tenant_id = 'tenant-b'");
    }
    const server = createServer((request, response) => response.writeHead(200, {
      'content-type': 'application/json',
    }).end(JSON.stringify(payload(database))));
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    return {...binding, origin: 'http://127.0.0.1:' + server.address().port,
      close: () => new Promise(resolve => server.close(() => { database.close(); resolve(); }))};
  };
  const httpScope = {...scope, profileId: 'api', environmentId: 'loopback-http'};
  const sqliteScope = {...scope, profileId: 'storage', environmentId: 'inactive-sqlite'};
  const http = createHttpContractProfile({...httpScope, checkCapacity: capacity,
    checks: [{id: 'owner', route: '/owner', status: 200, fields: [{name: 'owner', type: 'string', equals: 'owner'}]}],
    openFixture: () => openHttp('collector', httpScope), openReviewer: () => openHttp('reviewer', httpScope)});
  async function openSqlite() {
    const path = join(root, randomUUID() + '.sqlite');
    const database = await createDatabase(path);
    database.close();
    await chmod(path, 0o600);
    return {...sqliteScope, path, close: () => rm(path, {force: true})};
  }
  const sqlite = createSqliteReferenceProfile({...sqliteScope, workspaceRoot, checkCapacity: capacity,
    references: [{checkId: 'owner-reference', table: 'entries', columns: ['tenant_id', 'owner_id'],
      parentTable: 'accounts', parentColumns: ['tenant_id', 'id']}],
    openFixture: () => openSqlite(), openReviewer: () => openSqlite()});
  const observe=async ({revisionSha256: witnessRevision, trace, action, signal}) => {
    assert.equal(witnessRevision, revisionSha256);
    assert.equal(action, 'insert');
    const database = await createDatabase(':memory:', {insert: false});
    try {
      const insert = async () => {
        signal?.throwIfAborted();
        database.exec((await bytes('insert.sql')).toString());
      };
      for (const step of trace.slice(1)) {
        assert.equal(step.action, 'insert');
        await insert();
      }
      const state = () => {
        const inserted = database.prepare('SELECT 1 FROM entries LIMIT 1').get() !== undefined;
        const ownerExists = inserted && database.prepare('PRAGMA foreign_key_check').all().length === 0;
        return {inserted, ownerExists};
      };
      const before = state();
      const enabled = !before.inserted;
      if (enabled) await insert();
      return {before, enabled, state: state()};
    } finally {
      database.close();
    }
  };
  const formal = withFormal ? await registerFormal(root, workspaceRoot, submission, corrected, observe) : {};
  const propertyManifest = {revisionSha256, properties: [
    {id: requirementId, componentIds: ['api', 'storage'], formalComponentIds: withFormal ? ['storage'] : [],
      assumptions: ['One seeded owner and one inserted entry']},
    {id: 'concurrent-writers', componentIds: ['storage'], formalComponentIds: [], assumptions: []},
  ]};
  const input = {catalogSemanticAnalysis: 'NOT_IMPLEMENTED', propertyManifest,
    components: propertyManifest.properties[0].componentIds.map(id => ({
      id, revisionSha256, semanticAnalysis: 'NOT_IMPLEMENTED', proof: 'NOT_A_PROOF',
      wholeSystem: 'NOT_ASSURED', runStatus: 'NOT_EXECUTED',
      ...(id === 'storage' && withFormal ? {
        formalRunId: formal.formalRunId, formalEvidenceSha256: formal.formalEvidenceSha256,
      } : {}),
    }))};
  const registry = createReviewedCapabilityRegistry({revisionSha256, ...(projectScope ? {scope:projectScope} : {}), registrations: [
    {profile: http, testId: http.id, componentId: http.id, environmentId: httpScope.environmentId,
      domain: 'api', revisionSha256, ...(projectScope ? {scope:projectScope} : {}), requirementIds: [requirementId]},
    {profile: sqlite, testId: sqlite.id, componentId: sqlite.id, environmentId: sqliteScope.environmentId,
      domain: 'data', revisionSha256, ...(projectScope ? {scope:projectScope} : {}), requirementIds: [requirementId]},
  ]});
  const requirements = [
    {id: requirementId, title: 'Entry resolves its tenant-scoped owner'},
    {id: 'concurrent-writers', title: 'Concurrent writes preserve owner references'},
  ];
  const {plan, bindings} = registry.plan(requirements);
  assert.equal(registry.catalog().domains.find(domain => domain.id === 'api').registeredProfiles.length, 1);
  assert.equal(registry.catalog().domains.find(domain => domain.id === 'concurrency').registeredProfiles.length, 0);
  const dependencySnapshot=projectScope?{scope:projectScope,entries,
    snapshot:{revisionSha256,inventory:entries.map(({path,sha256})=>({path,sourceSha256:sha256})),
      scripts:{files:[{path:'service.mjs',source:(await bytes('service.mjs')).toString()}]}}}:undefined;
  return {http, sqlite, httpCollections, formal, input, bindings, plan, registry, requirements,submission,observe,dependencySnapshot,
    reopen: () => new DurableExecution(join(root, 'execution.sqlite'), {profiles: registry.profiles, ...(projectScope ? {scope:projectScope} : {})}),
    disagree: () => { disagree = true; },
    onHttpReview: callback => {onHttpReview=callback;}};
}

async function demonstrate(t, withFormal) {
  const root = await mkdtemp(join(tmpdir(), 'testlab-assurance-'));
  const workspaceRoot = join(root, 'submissions');
  await mkdir(workspaceRoot, {mode: 0o700});
  const admission = new SubmissionAdmission(join(root, 'intake.sqlite'));
  t.after(async () => {
    admission.close();
    await rm(root, {recursive: true, force: true});
  });
  const original = await fixtureCycle(root, workspaceRoot, admission, false, withFormal);
  const propertyOf = report => report.propertyTrace.properties.find(property => property.id === requirementId);
  const run = (fixture, journal, cycleId, overrides) => runWholeSystemAssurance(fixture.input, {
    journal, cycleId, registry: fixture.registry, requirements: fixture.requirements,
    formalEvidence: fixture.formal.formalEvidence, checkCapacity: capacity, ...overrides,
  });
  let journal = original.reopen();
  let before;
  try {
    await assert.rejects(run(original, journal, 'ambiguous', {plan: original.plan}), /Ambiguous reviewed capability plan/);
    assert.equal(journal.historyPage().entries.length, 0);
    const paused = await run(original, journal, 'original', {checkCapacity: () => false});
    assert.equal(paused.execution.attempts, 0);
    assert.equal(journal.historyPage().entries.length, 0);
    const partial = await run(original, journal, 'original', {maxTests: 1});
    assert.equal(partial.execution.attempts, 1);
    assert.deepEqual(partial.execution.coverage.tests.map(item => item.status), ['FAILED', 'NOT_EXECUTED']);
    journal.close();
    journal = original.reopen();
    const report = await run(original, journal, 'original');
    assert.equal(report.execution.attempts, 1);
    assert.deepEqual(report.execution.coverage.tests.map(item => item.status), ['FAILED', 'FAILED']);
    assert.equal(propertyOf(report).evidenceStatus, 'REVIEWED_FINDING');
    assert.equal(original.httpCollections.length, 1);
    assert.ok(propertyOf(report).reviewedRuntime.tests.every(item => /^[a-f0-9]{64}$/.test(item.evidence.evidenceSha256)));
    if (withFormal) {
      const formal = propertyOf(report).components[1];
      assert.equal(formal.status, 'MODEL_COUNTEREXAMPLE');
      assert.equal(formal.implementation.transitionsChecked, 1);
      const prior=await readFile(original.formal.evidenceFile,'utf8');
      original.onHttpReview(()=>writeFile(original.formal.evidenceFile,'{}',{mode:0o600}));
      const disrupted=await run(original,journal,'original');
      assert.equal(propertyOf(disrupted).evidenceStatus,'REVIEWED_FINDING');
      const link=propertyOf(disrupted).components[1];
      assert.equal(link.status,'FORMAL_REVALIDATION_FAILED');
      assert.equal(link.formalRevalidation.previouslyObservedCounterexample,true);
      original.onHttpReview(undefined);
      await writeFile(original.formal.evidenceFile,prior,{mode:0o600});
    }
    before = report;
  } finally {
    journal.close();
  }

  const corrected = await fixtureCycle(root, workspaceRoot, admission, true, withFormal);
  assert.notEqual(original.plan.revisionSha256, corrected.plan.revisionSha256);
  journal = corrected.reopen();
  const originalJournal = original.reopen();
  try {
    const stale = await run(corrected, journal, 'original');
    assert.equal(stale.execution.attempts, 0);
    assert.equal(propertyOf(stale).reviewedRuntime.status, 'NOT_TESTED');
    assert.equal(journal.historyPage().entries.length, 2);
    const report = await run(corrected, journal, 'corrected');
    const property = propertyOf(report);
    assert.equal(property.evidenceStatus, 'DECLARED_CHECKS_REVIEWED');
    assert.deepEqual(report.unresolvedRequirements, [{id: 'concurrent-writers', status: 'UNRESOLVED'}]);
    assert.equal(report.wholeSystem, 'NOT_ASSURED');
    assert.equal(report.productionReady, false);
    const changedScope = {...corrected, input: structuredClone(corrected.input)};
    changedScope.input.propertyManifest.properties[0].assumptions.push('Different scope');
    const rejected = await run(changedScope, journal, 'corrected');
    assert.equal(rejected.execution.attempts, 0);
    assert.equal(propertyOf(rejected).evidenceStatus, 'UNRESOLVED');
    const compare = (candidate, checkCapacity = capacity) => compareWholeSystemRetest({
      before: {report: before, journal: originalJournal}, after: {report: candidate, journal}, checkCapacity,
      bindings: [
        {kind: 'http', testId: 'api', beforeProfile: original.http, afterProfile: corrected.http},
        {kind: 'sqlite', testId: 'storage', beforeProfile: original.sqlite, afterProfile: corrected.sqlite},
      ],
    });
    const comparison = await compare(report);
    const result = comparison.properties.find(property => property.id === requirementId);
    assert.equal(result.status, 'REVIEWED_COMPARISON');
    assert.deepEqual(result.checks.map(check => check.checks), [
      [{checkId: 'owner', status: 'OBSERVED_FAILURE_CLEARED'}],
      [{checkId: 'owner-reference', status: 'OBSERVED_FAILURE_CLEARED'}],
    ]);
    assert.equal(comparison.properties.find(property => property.id === 'concurrent-writers').status, 'UNRESOLVED');
    const swapped = structuredClone(report);
    const [first, second] = propertyOf(swapped).reviewedRuntime.tests;
    first.evidence = second.evidence;
    const swappedResult = (await compare(swapped)).properties.find(property => property.id === requirementId);
    assert.equal(swappedResult.status, 'UNRESOLVED');
    assert.equal(swappedResult.checks[0].status, 'UNVERIFIED_EVIDENCE');
    const pausedComparison = (await compare(report, () => false)).properties.find(property => property.id === requirementId);
    assert.equal(pausedComparison.status, 'UNRESOLVED');
    assert.equal(pausedComparison.checks[0].status, 'CAPACITY_OR_CANCELLATION');
    if (withFormal) {
      assert.equal(property.components[1].status, 'MODEL_EVIDENCE_REVIEWED');
      assert.equal(property.components[1].implementation.status, 'MATCHED_BOUNDED_TRANSITION_WITNESSES');
      assert.equal(property.components[1].implementation.transitionsChecked, 2);
      const unavailable = await run(corrected, journal, 'corrected', {formalEvidence: undefined});
      assert.equal(propertyOf(unavailable).evidenceStatus, 'UNRESOLVED');
      const wrongTenant = await run(corrected, journal, 'corrected', {formalEvidence: {
        ...corrected.formal.formalEvidence, principal: {...principal, tenantId: 'other-tenant'},
      }});
      assert.equal(propertyOf(wrongTenant).evidenceStatus, 'UNRESOLVED');
      await writeFile(corrected.formal.evidenceFile, '{}');
      const tampered = await run(corrected, journal, 'corrected');
      assert.equal(propertyOf(tampered).components[1].status, 'FORMAL_RESULT_UNAVAILABLE');
      assert.equal(propertyOf(tampered).evidenceStatus, 'UNRESOLVED');
    }
    corrected.disagree();
    const disagreement = await run(corrected, journal, 'corrected');
    assert.equal(disagreement.execution.attempts, 0);
    assert.equal(disagreement.execution.coverage.tests[0].status, 'UNVERIFIED');
    assert.equal(propertyOf(disagreement).reviewedRuntime.tests[0].evidence, null);
    assert.equal(propertyOf(disagreement).evidenceStatus, 'UNRESOLVED');
    const disputedComparison = (await compare(report)).properties.find(property => property.id === requirementId);
    assert.equal(disputedComparison.status, 'UNRESOLVED');
    assert.equal(disputedComparison.checks[0].status, 'UNVERIFIED_EVIDENCE');
  } finally {
    originalJournal.close();
    journal.close();
  }
}

test('whole-system cycle registers and retests an independently reviewed HTTP and SQLite fixture', t => demonstrate(t, false));
test('whole-system cycle composes protected formal and runtime evidence on each revision',
  {skip: !solver.library}, t => demonstrate(t, true));

test('registered HTTP and SQLite assurance is bound to tenant and project before any execution or evidence reuse',async t=>{
  const root=await mkdtemp(join(tmpdir(),'testlab-scoped-assurance-'));
  const workspaceRoot=join(root,'submissions');await mkdir(workspaceRoot,{mode:0o700});
  const admission=new SubmissionAdmission(join(root,'intake.sqlite'));
  t.after(async()=>{admission.close();await rm(root,{recursive:true,force:true});});
  const scope={tenantId:'tenant-a',projectId:'project-a'};
  const fixture=await fixtureCycle(root,workspaceRoot,admission,true,false,scope);
  const principal={local:false,tenantId:scope.tenantId,userId:'fixture-user',projects:[scope.projectId],permissions:['runs:read','runs:submit']};
  let journal=fixture.reopen();
  const otherScope={...scope,projectId:'project-b'};
  assert.throws(()=>new DurableExecution(join(root,'wrong.sqlite'),{profiles:fixture.registry.profiles,scope:otherScope}),/scope mismatch/i);
  const other=new DurableExecution(join(root,'other.sqlite'),{profiles:fixture.registry.profiles.map(profile=>({...profile,scope:otherScope})),scope:otherScope});
  const unscoped=new DurableExecution(join(root,'unscoped.sqlite'),{profiles:fixture.registry.profiles.map(({scope,...profile})=>profile)});
  const run=(overrides={})=>runWholeSystemAssurance(fixture.input,{registry:fixture.registry,requirements:fixture.requirements,journal,cycleId:'scoped-cycle',principal,checkCapacity:capacity,...overrides});
  try{
    for(const overrides of [{principal:{...principal,tenantId:'tenant-b'}},{principal:{...principal,projects:['project-b']}},{principal:{...principal,permissions:['runs:read']}},{principal:{...principal,local:true}},{journal:other},{journal:unscoped},{registry:undefined,requirements:undefined,plan:fixture.plan,bindings:fixture.bindings}]){
      await assert.rejects(run(overrides),/scope|ACCESS_DENIED/i);
    }
    assert.equal(journal.historyPage().entries.length,0);
    assert.equal(other.historyPage().entries.length,0);
    assert.equal(unscoped.historyPage().entries.length,0);
    const first=await run({maxTests:1});assert.equal(first.execution.attempts,1);
    journal.close();journal=fixture.reopen();
    const completed=await run();assert.equal(completed.execution.attempts,1);
    assert.equal(completed.execution.coverage.tests.every(item=>item.status==='PASSED'),true);
    assert.equal(completed.wholeSystem,'NOT_ASSURED');assert.equal(completed.productionReady,false);
    assert.equal(journal.historyPage().entries.length,2);
  }finally{journal.close();other.close();unscoped.close();}
});

test('read-only scoped cross-component retest binds both revisions to their enrolled durable cycles',async t=>{
  const root=await mkdtemp(join(tmpdir(),'testlab-scoped-retest-'));
  const workspaceRoot=join(root,'submissions');await mkdir(workspaceRoot,{mode:0o700});
  const admission=new SubmissionAdmission(join(root,'intake.sqlite'));
  t.after(async()=>{admission.close();await rm(root,{recursive:true,force:true});});
  const scope={tenantId:'tenant-a',projectId:'project-a'};
  const principal={local:false,tenantId:scope.tenantId,userId:'fixture-user',projects:[scope.projectId],permissions:['runs:read','runs:submit']};
  const reader={...principal,permissions:['runs:read']};
  const original=await fixtureCycle(root,workspaceRoot,admission,false,false,scope);
  const corrected=await fixtureCycle(root,workspaceRoot,admission,true,false,scope);
  const beforeJournal=new DurableExecution(join(root,'before-cycle.sqlite'),{scope,profiles:original.registry.profiles});
  const afterJournal=new DurableExecution(join(root,'after-cycle.sqlite'),{scope,profiles:corrected.registry.profiles});
  const foreignScope={tenantId:'foreign',projectId:scope.projectId};
  const foreignJournal=new DurableExecution(join(root,'foreign.sqlite'),{scope:foreignScope,
    profiles:corrected.registry.profiles.map(profile=>({...profile,scope:foreignScope}))});
  const run=(fixture,journal,cycleId)=>runWholeSystemAssurance(fixture.input,{
    journal,cycleId,registry:fixture.registry,requirements:fixture.requirements,principal,checkCapacity:capacity,
  });
  try{
    const before=await run(original,beforeJournal,'faulty'),after=await run(corrected,afterJournal,'corrected');
    const entry=(fixture,journal,report,cycleId)=>({report,journal,cycleId,registry:fixture.registry,
      requirements:fixture.requirements,propertyManifest:fixture.input.propertyManifest});
    const left=entry(original,beforeJournal,before,'faulty'),right=entry(corrected,afterJournal,after,'corrected');
    const bindings=[{kind:'http',testId:'api'},{kind:'sqlite',testId:'storage'}];
    const options={before:left,after:right,principal:reader,bindings,checkCapacity:capacity};
    const compare=overrides=>compareWholeSystemRetest({...options,...overrides});
    const propertyOf=result=>result.properties.find(property=>property.id===requirementId);
    const result=await compare();
    assert.equal(result.comparisonScope,'REVIEWED_RUNTIME_ONLY');
    assert.equal(result.formalEvidenceCompared,false);
    assert.deepEqual(result.projectScope,scope);
    assert.equal(propertyOf(result).status,'REVIEWED_COMPARISON');
    assert.deepEqual(propertyOf(result).checks.map(check=>check.checks),[
      [{checkId:'owner',status:'OBSERVED_FAILURE_CLEARED'}],
      [{checkId:'owner-reference',status:'OBSERVED_FAILURE_CLEARED'}],
    ]);
    assert.equal(result.productionReady,false);assert.equal(result.deploymentAuthorized,false);

    let prohibitedReads=0;
    const guardJournal={scope:()=>scope,get(){prohibitedReads++;throw Error('should not read');},
      findPlanRun(){prohibitedReads++;throw Error('should not read');}};
    for(const denied of [undefined,{...reader,local:true},{...reader,tenantId:'foreign'},
      {...reader,projects:['other']},{...reader,permissions:['runs:submit']}]){
      await assert.rejects(compare({principal:denied,before:{...left,journal:guardJournal}}),/ACCESS_DENIED/);
    }
    assert.equal(prohibitedReads,0);
    await assert.rejects(compare({after:{...right,journal:foreignJournal}}),/project scope mismatch/);
    await assert.rejects(compare({after:{...right,registry:undefined}}),/Registered project retest cycle/);
    await assert.rejects(compare({bindings:[{...bindings[0],afterProfile:corrected.http},bindings[1]]}),/registered cycles/);

    const changed=structuredClone(after);
    changed.propertyTrace.properties.find(p=>p.id===requirementId).reviewedRuntime.tests[0].componentId='storage';
    await assert.rejects(compare({after:{...right,report:changed}}),/check mapping mismatch/);
    const omitted=structuredClone(after);
    omitted.propertyTrace.properties.find(p=>p.id===requirementId).reviewedRuntime.tests.pop();
    await assert.rejects(compare({after:{...right,report:omitted}}),/check mapping mismatch/);
    const changedAssumption=structuredClone(after);
    changedAssumption.propertyTrace.properties.find(p=>p.id===requirementId).assumptions.push('caller introduced assumption');
    await assert.rejects(compare({after:{...right,report:changedAssumption}}),/property manifest scope mismatch/);
    const forgedPlan=structuredClone(after);forgedPlan.propertyTrace.runtimePlanSha256='a'.repeat(64);
    await assert.rejects(compare({after:{...right,report:forgedPlan}}),/plan scope mismatch/);

    // Generate a second fully verified same-revision cycle. Its receipts
    // are valid observations, but cannot stand in for the original cycle.
    const another=await run(corrected,afterJournal,'alternate');
    const substituted=structuredClone(after);
    const alternateCheck=another.propertyTrace.properties.find(p=>p.id===requirementId).reviewedRuntime.tests[0];
    substituted.propertyTrace.properties.find(p=>p.id===requirementId).reviewedRuntime.tests[0]=alternateCheck;
    const rejected=propertyOf(await compare({after:{...right,report:substituted}}));
    assert.equal(rejected.status,'UNRESOLVED');assert.equal(rejected.checks[0].status,'UNVERIFIED_EVIDENCE');
    const mismatch=propertyOf(await compare({after:{...right,cycleId:'alternate'}}));
    assert.equal(mismatch.status,'UNRESOLVED');
    assert.ok(mismatch.checks.every(check=>check.status==='UNVERIFIED_EVIDENCE'));
    assert.equal(propertyOf(await compare({after:{...right,report:another,cycleId:'alternate'}})).status,'REVIEWED_COMPARISON');

    // Even when the provided report and enrollment agree with a changed
    // assumption, the retained cycle was not approved under that scope.
    const alteredManifest=structuredClone(right.propertyManifest);
    alteredManifest.properties.find(p=>p.id===requirementId).assumptions.push('caller introduced assumption');
    const alteredBeforeManifest=structuredClone(left.propertyManifest);
    alteredBeforeManifest.properties.find(p=>p.id===requirementId).assumptions.push('caller introduced assumption');
    const alteredBefore=structuredClone(before);
    alteredBefore.propertyTrace.properties.find(p=>p.id===requirementId).assumptions.push('caller introduced assumption');
    const invalidScope=propertyOf(await compare({
      before:{...left,propertyManifest:alteredBeforeManifest,report:alteredBefore},
      after:{...right,propertyManifest:alteredManifest,report:changedAssumption},
    }));
    assert.equal(invalidScope.status,'UNRESOLVED');
    assert.ok(invalidScope.checks.every(check=>check.status==='UNVERIFIED_EVIDENCE'));
    assert.equal(beforeJournal.historyPage().entries.length,2);
    assert.equal(afterJournal.historyPage().entries.length,4);
    assert.equal(foreignJournal.historyPage().entries.length,0);
  }finally{beforeJournal.close();afterJournal.close();foreignJournal.close();}
});


test('scoped HTTP/SQLite cycle requires independently signed project, component and exact formal-cycle evidence',
  {skip:!solver.library},async t=>{
  const root=await mkdtemp(join(tmpdir(),'testlab-scoped-formal-runtime-'));
  const workspaceRoot=join(root,'submissions');await mkdir(workspaceRoot,{mode:0o700});
  const admission=new SubmissionAdmission(join(root,'intake.sqlite'));
  t.after(async()=>{admission.close();await rm(root,{recursive:true,force:true});});
  const scope={tenantId:principal.tenantId,projectId:'project-a'};
  const user={...principal,local:false,userId:'fixture-user',projects:['fixture','project-a','project-b'],permissions:['runs:read','runs:submit']};
  const fixture=await fixtureCycle(root,workspaceRoot,admission,true,false,scope);
  const input=structuredClone(fixture.input);
  input.propertyManifest.properties.find(p=>p.id===requirementId).formalComponentIds=['storage'];
  const {plan,bindings}=fixture.registry.plan(fixture.requirements);
  const properties=input.propertyManifest.properties.map(property=>({...property,components:property.componentIds.map(id=>({id}))}));
  const formalByProperty=new Map(properties.map(property=>[property.id,[...property.formalComponentIds].sort()]));
  const componentByTest=new Map(bindings.map(binding=>[binding.testId,binding.componentId]));
  const scopeContextSha256=wholeSystemScopeContextSha256({projectScope:scope,properties,formalByProperty,componentByTest});
  const cycleId='approved-formal-cycle';
  const cycleSha256=wholeSystemFormalCycleSha256({cycleId,planSha256:plan.planSha256,scopeContextSha256});
  const register=assurance=>registerFormal(root,workspaceRoot,fixture.submission,true,fixture.observe,assurance);
  const journal=fixture.reopen();
  const propertyOf=report=>report.propertyTrace.properties.find(p=>p.id===requirementId);
  const run=async(formal,cycle=cycleId)=>{
   const linked=structuredClone(input);
   Object.assign(linked.components.find(component=>component.id==='storage'),{
    formalRunId:formal.formalRunId,formalEvidenceSha256:formal.formalEvidenceSha256,
   });
   return runWholeSystemAssurance(linked,{registry:fixture.registry,requirements:fixture.requirements,journal,cycleId:cycle,
    principal:user,checkCapacity:capacity,formalEvidence:{catalog:formal.formalEvidence.catalog}});
  };
  try{
   const legacy=await register(undefined);
   const old=await legacy.formalEvidence.catalog.get(user,legacy.formalRunId);
   assert.equal(old.review,'INDEPENDENTLY_REPRODUCED');
   assert.equal(old.assurance,undefined);
   const legacyResult=await run(legacy);
   assert.equal(propertyOf(legacyResult).reviewedRuntime.status,'PASSED');
   assert.equal(propertyOf(legacyResult).evidenceStatus,'UNRESOLVED');
   assert.equal(propertyOf(legacyResult).components[1].status,'FORMAL_RESULT_UNAVAILABLE');
   assert.equal(legacyResult.propertyTrace.formalCycleSha256,cycleSha256);
   assert.equal(legacyResult.execution.attempts,2);

   const wrongProject=await register({projectId:'project-b',componentId:'storage',cycleSha256});
   assert.equal((await wrongProject.formalEvidence.catalog.get(user,wrongProject.formalRunId)).review,'INDEPENDENTLY_REPRODUCED');
   const crossProject=await run(wrongProject);
   assert.equal(propertyOf(crossProject).evidenceStatus,'UNRESOLVED');
   assert.equal(propertyOf(crossProject).components[1].status,'FORMAL_RESULT_UNAVAILABLE');
   assert.equal(crossProject.execution.attempts,0);

   const wrongComponent=await register({projectId:'project-a',componentId:'api',cycleSha256});
   assert.equal((await wrongComponent.formalEvidence.catalog.get(user,wrongComponent.formalRunId)).review,'INDEPENDENTLY_REPRODUCED');
   const componentMismatch=await run(wrongComponent);
   assert.equal(propertyOf(componentMismatch).evidenceStatus,'UNRESOLVED');
   assert.equal(componentMismatch.execution.attempts,0);

   const approved=await register({projectId:'project-a',componentId:'storage',cycleSha256});
   const result=await run(approved), property=propertyOf(result);
   assert.equal(property.evidenceStatus,'DECLARED_CHECKS_REVIEWED');
   assert.equal(property.components[1].status,'MODEL_EVIDENCE_REVIEWED');
   assert.equal(property.components[1].implementation.transitionsChecked,2);
   assert.equal(result.propertyTrace.formalCycleSha256,cycleSha256);
   assert.equal(result.execution.attempts,0);
   assert.equal(result.wholeSystem,'NOT_ASSURED');assert.equal(result.productionReady,false);
   const otherCycle=await run(approved,'other-cycle');
   assert.notEqual(otherCycle.propertyTrace.formalCycleSha256,cycleSha256);
   assert.equal(propertyOf(otherCycle).reviewedRuntime.status,'PASSED');
   assert.equal(propertyOf(otherCycle).evidenceStatus,'UNRESOLVED');
   assert.equal(otherCycle.execution.attempts,2);

   // A signed receipt cannot survive a change to its component binding.
   const prior=await readFile(approved.evidenceFile,'utf8');
   const forged=JSON.parse(prior);
   forged.observation.attestation.body.assurance.componentId='api';
   // The independently reproduced runtime check is still valid, but its
   // formal counterpart loses custody during the HTTP reviewer operation.
   let faults=0;
   fixture.onHttpReview(async()=>{
    faults++;
    await writeFile(approved.evidenceFile,JSON.stringify(forged),{mode:0o600});
   });
   const interrupted=await run(approved);
   assert.equal(faults,1);
   assert.equal(propertyOf(interrupted).reviewedRuntime.status,'PASSED');
   assert.equal(propertyOf(interrupted).evidenceStatus,'UNRESOLVED');
   assert.equal(propertyOf(interrupted).components[1].status,'FORMAL_REVALIDATION_FAILED');
   assert.deepEqual(propertyOf(interrupted).components[1].formalRevalidation,{
    initialStatus:'MODEL_EVIDENCE_REVIEWED',currentStatus:'FORMAL_RESULT_UNAVAILABLE',
    previouslyObservedCounterexample:false,
   });
   assert.equal(propertyOf(interrupted).components[1].implementation,undefined);
   assert.equal(interrupted.execution.attempts,0);
   // Restoring custody midway through a separate review is also insufficient.
   fixture.onHttpReview(async()=>writeFile(approved.evidenceFile,prior,{mode:0o600}));
   const partialRepair=await run(approved);
   assert.equal(propertyOf(partialRepair).components[1].status,'FORMAL_REVALIDATION_FAILED');
   assert.equal(propertyOf(partialRepair).evidenceStatus,'UNRESOLVED');
   fixture.onHttpReview(undefined);
   const restored=await run(approved);
   assert.equal(propertyOf(restored).evidenceStatus,'DECLARED_CHECKS_REVIEWED');
   assert.equal(restored.execution.attempts,0);
   await writeFile(approved.evidenceFile,JSON.stringify(forged),{mode:0o600});
   const invalid=await run(approved);
   assert.equal(propertyOf(invalid).components[1].status,'FORMAL_RESULT_UNAVAILABLE');
   assert.equal(propertyOf(invalid).evidenceStatus,'UNRESOLVED');
   assert.equal(invalid.execution.attempts,0);
   assert.equal(journal.historyPage().entries.length,4);
  }finally{journal.close();}
});


test('revision-bound dependency review prioritizes changed SQL provider and JavaScript HTTP consumer without reusing or omitting tests',async t=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-dependency-review-'));
 const workspaceRoot=join(root,'submissions');await mkdir(workspaceRoot,{mode:0o700});
 const admission=new SubmissionAdmission(join(root,'intake.sqlite'));
 t.after(async()=>{admission.close();await rm(root,{recursive:true,force:true});});
 const scope={tenantId:principal.tenantId,projectId:'dependency-project'};
 const user={...principal,local:false,userId:'fixture-user',projects:[scope.projectId,'other-project'],permissions:['runs:read','runs:submit']};
 const original=await fixtureCycle(root,workspaceRoot,admission,false,false,scope);
 const corrected=await fixtureCycle(root,workspaceRoot,admission,true,false,scope);
 let journal=original.reopen();
 const dependencyReview=(before,after)=>({scope,before:before.dependencySnapshot,after:after.dependencySnapshot,
   componentRoots:[{componentId:'api',paths:['service.mjs']},{componentId:'storage',paths:['insert.sql','schema.sql']}],
   interfaces:[{consumer:'api',provider:'storage'}]});
 const run=(fixture,cycleId,enrollment,maxTests)=>runWholeSystemAssurance(fixture.input,{
   registry:fixture.registry,requirements:fixture.requirements,journal,cycleId,principal:user,checkCapacity:capacity,
   dependencyReview:enrollment,maxTests,
 });
 const propertyOf=report=>report.propertyTrace.properties.find(p=>p.id===requirementId);
 try{
   const baseline=await run(original,'dependency-baseline',undefined);
   assert.equal(propertyOf(baseline).evidenceStatus,'REVIEWED_FINDING');
   assert.equal(baseline.execution.attempts,2);
   journal.close();journal=corrected.reopen();
   const enrolled=dependencyReview(original,corrected);
   const foreign=structuredClone(enrolled);foreign.before.scope={...foreign.before.scope,projectId:'other-project'};
   await assert.rejects(run(corrected,'dependency-repair',foreign),/project dependency snapshot/);
   const relabeled=structuredClone(enrolled);relabeled.after.snapshot.inventory[0].sourceSha256='a'.repeat(64);
   await assert.rejects(run(corrected,'dependency-repair',relabeled),/inventory mismatch/);
   const mismatched=structuredClone(enrolled);mismatched.after.snapshot.revisionSha256=original.plan.revisionSha256;
   await assert.rejects(run(corrected,'dependency-repair',mismatched),/manifest revision mismatch/);
   const invalid=structuredClone(enrolled);invalid.interfaces[0].provider='unregistered';
   await assert.rejects(run(corrected,'dependency-repair',invalid),/component interface/);
   assert.equal(journal.historyPage().entries.length,2);
   const first=await run(corrected,'dependency-repair',enrolled,1);
   assert.equal(first.execution.attempts,1);
   assert.deepEqual(first.dependencyReview.directlyChangedComponents,['storage']);
   assert.deepEqual(first.dependencyReview.interfaceAffectedComponents,['api']);
   assert.deepEqual(first.dependencyReview.affectedComponents,['api','storage']);
   assert.deepEqual(first.dependencyReview.orderedTestIds,['storage','api']);
   assert.equal(first.dependencyReview.analysisStatus,'PARTIAL'); // SQL declarations are not parsed.
   assert.equal(first.dependencyReview.cacheReuseAuthorized,false);
   assert.equal(first.execution.coverage.tests.find(test=>test.testId==='storage').status,'PASSED');
   assert.equal(first.execution.coverage.tests.find(test=>test.testId==='api').status,'NOT_EXECUTED');
   assert.equal(propertyOf(first).evidenceStatus,'UNRESOLVED');
   assert.equal(corrected.httpCollections.length,0);
   const repaired=await run(corrected,'dependency-repair',enrolled,1);
   assert.equal(repaired.execution.attempts,1);
   assert.equal(propertyOf(repaired).evidenceStatus,'DECLARED_CHECKS_REVIEWED');
   assert.equal(repaired.execution.coverage.tests.length,2);
   assert.equal(repaired.productionReady,false);
   assert.equal(corrected.httpCollections.length,1);
   // Return to the old source in a NEW cycle. Neither old failed observations
   // nor new successful observations can replace independently reviewed jobs.
   journal.close();journal=original.reopen();
   const rollback=await run(original,'dependency-rollback',dependencyReview(corrected,original),1);
   assert.equal(rollback.execution.attempts,1);
   assert.equal(rollback.execution.coverage.tests.find(test=>test.testId==='storage').status,'FAILED');
   assert.equal(rollback.execution.coverage.tests.find(test=>test.testId==='api').status,'NOT_EXECUTED');
   assert.equal(propertyOf(rollback).evidenceStatus,'REVIEWED_FINDING');
   const replay=await run(original,'dependency-rollback',dependencyReview(corrected,original),1);
   assert.equal(replay.execution.attempts,1);
   assert.equal(replay.execution.coverage.tests.find(test=>test.testId==='api').status,'FAILED');
   assert.equal(original.httpCollections.length,2);
   assert.equal(journal.historyPage().entries.length,6);
 }finally{journal.close();}
});
