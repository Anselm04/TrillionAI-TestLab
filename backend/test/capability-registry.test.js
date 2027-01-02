import test from 'node:test';
import assert from 'node:assert/strict';
import { TEST_DOMAINS, IMPLEMENTED_CHECKS, catalogCapabilities, planRequestedChecks, summarizeExecutedChecks, createReviewedCapabilityRegistry } from '../src/capability-registry.js';

test('capability inventory has unique domains and only the implemented Node.js check', () => {
  const catalog = catalogCapabilities();
  assert.equal(catalog.length, TEST_DOMAINS.length);
  assert.equal(new Set(catalog.map(x=>x.id)).size, catalog.length);
  assert.equal(catalog.filter(x=>x.implementationStatus === 'PARTIAL').length, 1);
  assert.deepEqual(catalog.find(x=>x.id === 'functional').availableChecks.map(x=>x.id),['node.builtin-test']);
  assert.ok(catalog.filter(x=>x.id !== 'functional').every(x=>x.availableChecks.length===0));
  assert.equal(catalog.find(x=>x.id === 'security').implementationStatus, 'NOT_IMPLEMENTED');
  assert.ok(catalog.every(x=>x.runStatus === 'NOT_EXECUTED'));
});

test('capability declarations are immutable and catalog snapshots cannot change them', () => {
  assert.ok(TEST_DOMAINS.every(Object.isFrozen));
  assert.ok(IMPLEMENTED_CHECKS.every(check=>Object.isFrozen(check)&&Object.isFrozen(check.prerequisites)));
  const snapshot=catalogCapabilities();
  snapshot[0].availableChecks[0].prerequisites.push('local-only-note');
  assert.ok(!catalogCapabilities()[0].availableChecks[0].prerequisites.includes('local-only-note'));
});

test('all requested scenarios start not executed and unknown categories cannot pass', () => {
  const plan = planRequestedChecks(['functional', 'security', 'payments', 'an-unknown-test']);
  assert.equal(plan.checks.length, 4);
  assert.ok(plan.checks.every(x=>x.status === 'NOT_EXECUTED'));
  assert.equal(plan.checks.find(x=>x.domain === 'security').checkId,null);
  assert.match(plan.checks.find(x=>x.domain === 'an-unknown-test').reason,/Unknown/);
  assert.equal(plan.claims.certification,false);
});

test('only the actual matching execution can change a check outcome', () => {
  const plan=planRequestedChecks(['functional','security']);
  const report=summarizeExecutedChecks(plan,[{checkId:'node.builtin-test',status:'PASSED',exitCode:0,reason:'Observed exit code zero'}]);
  assert.equal(report.checks[0].status,'PASSED');
  assert.equal(report.checks[1].status,'NOT_EXECUTED');
  assert.equal(report.productCertified,false);
});

test('invalid result and invented successful observation are rejected', () => {
  const plan=planRequestedChecks(['functional']);
  assert.throws(()=>summarizeExecutedChecks(plan,[{checkId:'node.builtin-test',status:'PASSED',exitCode:3}]),/Evidence mismatch/);
  assert.throws(()=>summarizeExecutedChecks(plan,[{checkId:'node.builtin-test',status:'FAILED',exitCode:0}]),/Evidence mismatch/);
  assert.throws(()=>summarizeExecutedChecks(plan,[{checkId:'node.builtin-test',status:'IMAGINED',exitCode:0}]),/Invalid/);
  assert.throws(()=>planRequestedChecks(['security','security']),/Duplicate/);
  assert.throws(()=>summarizeExecutedChecks(plan,[{checkId:'fictional.check',status:'PASSED',exitCode:0}]),/not in the declared plan/);
});

test('summary rejects pre-populated outcomes and evidence in an unexecuted plan', () => {
  for (const change of [{status:'PASSED'}, {evidence:['unverified']}]) {
    const plan = planRequestedChecks(['functional']);
    Object.assign(plan.checks[0], change);
    assert.throws(() => summarizeExecutedChecks(plan, []), /Invalid plan check/);
  }
});

test('summary rejects duplicate domains and inconsistent declared check identities', () => {
  const plan = planRequestedChecks(['functional', 'payments']);
  plan.checks[1].checkId = 'node.builtin-test';
  assert.throws(() => summarizeExecutedChecks(plan, []), /Invalid plan check/);
  const duplicate = planRequestedChecks(['functional']);
  duplicate.checks.push({...duplicate.checks[0]});
  assert.throws(() => summarizeExecutedChecks(duplicate, []), /Invalid plan check/);
});

test('capability summaries classify execution consistently with sealed reports', () => {
  const plan=planRequestedChecks(['functional']);
  const checkId='node.builtin-test';
  for(const fixture of [
    {status:'PASSED',exitCode:0,timedOut:true},
    {status:'PASSED',exitCode:0,evidence:{executorError:'fixture interruption'}},
    {status:'FAILED',exitCode:125},
    {status:'FAILED',exitCode:-1},
    {status:'TIMEOUT',exitCode:0,timedOut:false},
    {status:'INFRASTRUCTURE_ERROR',exitCode:0},
  ]) assert.throws(()=>summarizeExecutedChecks(plan,[{checkId,...fixture}]),/Evidence mismatch/);
  for(const fixture of [
    {status:'PASSED',exitCode:0},
    {status:'FAILED',exitCode:1},
    {status:'TIMEOUT',exitCode:null,timedOut:true},
    {status:'INFRASTRUCTURE_ERROR',exitCode:125},
  ]) assert.equal(summarizeExecutedChecks(plan,[{checkId,...fixture}]).checks[0].status,fixture.status);
});

const revision = 'a'.repeat(64);
const registration = (testId, domain = 'api') => ({
  revisionSha256: revision, testId, domain, componentId: 'service', environmentId: 'fixture',
  profile: {id: testId, definitionSha256: 'b'.repeat(64), execute() {}, verify() {}},
  requirementIds: ['owner'],
});

test('reviewed enrollment selects all mapped tests and retains unmapped requirements', () => {
  const first = registration('http');
  const second = registration('database', 'data');
  const registry = createReviewedCapabilityRegistry({revisionSha256: revision, registrations: [first, second]});
  const requirements = [{id: 'owner', title: 'Owner access'}, {id: 'missing', title: 'Not covered'}];
  const {plan, bindings} = registry.plan(requirements);
  assert.deepEqual(plan.requirements.map(item => item.id), ['missing', 'owner']);
  assert.deepEqual(plan.tests.map(item => item.id), ['database', 'http']);
  assert.deepEqual(bindings.map(item => item.profileId), ['database', 'http']);
  assert.ok(plan.tests.every(item => item.requirementIds.join(',') === 'owner'));
  assert.deepEqual(registry.plan([{id: 'missing', title: 'Not covered'}]).bindings, []);
  const reverse = createReviewedCapabilityRegistry({revisionSha256: revision, registrations: [second, first]});
  assert.deepEqual(reverse.plan(requirements), {plan, bindings});
  first.requirementIds.push('missing');
  first.profile.definitionSha256 = 'c'.repeat(64);
  first.domain = 'security';
  const catalog = registry.catalog();
  assert.equal(catalog.domains.find(item => item.id === 'security').registeredProfiles.length, 0);
  const publicEntry = catalog.domains.find(item => item.id === 'api').registeredProfiles[0];
  assert.equal(publicEntry.execute, undefined);
  assert.equal(publicEntry.verify, undefined);
  assert.equal(publicEntry.definitionSha256, 'b'.repeat(64));
  assert.ok(catalog.domains.every(item => item.runStatus === 'NOT_EXECUTED'));
  assert.equal(catalog.productionReady, false);
  publicEntry.requirementIds.push('missing');
  assert.deepEqual(registry.plan(requirements), {plan, bindings});
});

test('reviewed registry rejects duplicate and malformed or stale enrollment', () => {
  const good = registration('http');
  for (const bad of [
    {...good, domain: 'unknown'},
    {...good, revisionSha256: 'c'.repeat(64)},
    {...good, requirementIds: ['owner', 'owner']},
    {...good, requirementIds: Array(1)},
    {...good, environmentId: 'invalid env'},
    {...good, profile: {...good.profile, verify: null}},
    {...good, profile: {...good.profile, definitionSha256: 'bad'}},
  ]) assert.throws(() => createReviewedCapabilityRegistry({revisionSha256: revision, registrations: [bad]}), /enrollment/);
  for (const duplicate of [good, {...good, testId: 'another'}, {...good, profile: {...good.profile, id: 'another'}}]) {
    assert.throws(() => createReviewedCapabilityRegistry({revisionSha256: revision, registrations: [good, duplicate]}), /enrollment/);
  }
});

test('project-scoped reviewed registry rejects unenrolled and cross-project profiles',()=>{
  const scope={tenantId:'tenant-a',projectId:'project-a'};
  const good={...registration('http'),scope};
  const registry=createReviewedCapabilityRegistry({revisionSha256:revision,registrations:[good],scope});
  assert.deepEqual(registry.scope,scope);
  assert.deepEqual(registry.profiles[0].scope,scope);
  assert.deepEqual(registry.catalog().projectScope,scope);
  for(const bad of [registration('http'),{...good,scope:{...scope,tenantId:'tenant-b'}},{...good,profile:{...good.profile,scope:{...scope,projectId:'project-b'}}}])
    assert.throws(()=>createReviewedCapabilityRegistry({revisionSha256:revision,registrations:[bad],scope}),/enrollment/);
  assert.throws(()=>createReviewedCapabilityRegistry({revisionSha256:revision,registrations:[good]}),/enrollment/);
});
