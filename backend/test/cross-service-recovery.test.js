import assert from 'node:assert/strict';
import {createHash, randomUUID} from 'node:crypto';
import {mkdtemp, rm} from 'node:fs/promises';
import {createServer} from 'node:http';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {qualifyRecovery} from '../src/chaos-recovery.js';
import {DurableExecution} from '../src/durable-execution.js';
import {createRecoverySupplyProfile} from '../src/recovery-supply-profiles.js';
import {createTraceabilityPlan} from '../src/requirement-traceability.js';
import {runWholeSystemAssurance} from '../src/whole-system-assurance.js';
import {compareWholeSystemRetest} from '../src/whole-system-retest.js';

const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const environmentId = 'offline-loopback';
const containment = {
  faultTarget: 'queue',
  componentIds: ['queue', 'job-status', 'billing'],
  mayBeUnavailable: ['job-status'],
};
const scenario = {id: 'queue-interruption', fault: 'dependency-unavailable', maxRecoveryMs: 60000, maxLostRecords: 0, containment};
const stateSha256 = hash('fixture state');
const checkCapacity = () => true;

function adapter(revisionSha256, propagated, suppressFault = false) {
  let fault = false;
  let server;
  async function measure(signal) {
    const origin = 'http://127.0.0.1:' + server.address().port;
    return Object.fromEntries(await Promise.all(containment.componentIds.map(async componentId => {
      const response = await fetch(origin + '/' + componentId, {signal, redirect: 'error'});
      assert.ok([200, 503].includes(response.status));
      await response.arrayBuffer();
      return [componentId, response.ok ? 'HEALTHY' : 'UNAVAILABLE'];
    })));
  }

  return {
    environmentId, revisionSha256, scenarioId: scenario.id, fault: scenario.fault,
    async baseline(_context, signal) {
      server = createServer((request, response) => {
        const unavailable = fault && (request.url !== '/billing' || propagated);
        response.writeHead(unavailable ? 503 : 200).end();
      });
      await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', resolve);
      });
      return {stateSha256, recordCount: 3, components: await measure(signal)};
    },
    async exercise(_context, signal) {
      fault = !suppressFault;
      const during = await measure(signal);
      fault = false;
      const after = await measure(signal);
      const components = Object.fromEntries(containment.componentIds.map(componentId => [
        componentId, {during: during[componentId], after: after[componentId]},
      ]));
      return {stateSha256, recordCount: 3, evidenceId: randomUUID(), healthy: true, lostRecords: 0, components};
    },
    async cleanup() {
      if (!server?.listening) return true;
      server.closeAllConnections();
      await new Promise(resolve => server.close(resolve));
      return true;
    },
  };
}

function register(revisionSha256, propagated, enrolled = scenario) {
  const scope = {revisionSha256, environmentId, mode: 'isolated-test'};
  return createRecoverySupplyProfile({
    kind: 'recovery', profileId: 'containment', testId: 'containment',
    revisionSha256, environmentId, fixtureSha256: revisionSha256, checkCapacity,
    config: {
      scenario: enrolled,
      adapter: adapter(revisionSha256, propagated),
      verifyObservation: observation => observation.after.stateSha256 === stateSha256,
    },
    async verifyReport(observed, _context, signal) {
      const independent = await qualifyRecovery({
        scope, scenario: enrolled, adapter: adapter(revisionSha256, propagated),
        verifyObservation: () => true, checkCapacity, signal,
      });
      const stable = value => ({
        status: value.status, checks: value.checks, violations: value.violations,
        components: value.observation?.after?.components,
      });
      return hash(stable(independent)) === hash(stable(observed));
    },
  });
}

test('whole-system retest independently measures and clears cross-service fault propagation', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-cross-service-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const entries = [];
  try {
    for (const propagated of [true, false]) {
      const revisionSha256 = hash(propagated);
      const profile = register(revisionSha256, propagated);
      const journal = new DurableExecution(join(root, revisionSha256 + '.sqlite'), {profiles: [profile]});
      const entry = {journal, profile};
      entries.push(entry);
      const binding = {
        testId: 'containment', profileId: profile.id, componentId: 'isolated-topology', environmentId,
        definitionSha256: profile.definitionSha256,
      };
      const plan = createTraceabilityPlan({
        revisionSha256, requirements: [{id: 'boundary', title: 'Queue restart stays inside the fault boundary'}],
        tests: [{...binding, id: binding.testId, requirementIds: ['boundary']}],
      });
      entry.report = await runWholeSystemAssurance({
        catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
        components: [{id: 'isolated-topology', revisionSha256, semanticAnalysis: 'NOT_IMPLEMENTED',
          proof: 'NOT_A_PROOF', wholeSystem: 'NOT_ASSURED', runStatus: 'NOT_EXECUTED'}],
        propertyManifest: {revisionSha256, properties: [{id: 'boundary', componentIds: ['isolated-topology'], assumptions: []}]},
      }, {plan, journal, cycleId: 'fixture', bindings: [binding], checkCapacity});
    }
    const [before, after] = entries;
    const compare = afterProfile => compareWholeSystemRetest({
      before, after, checkCapacity,
      bindings: [{kind: 'recovery', testId: 'containment', beforeProfile: before.profile, afterProfile}],
    });
    const result = await compare(after.profile);
    assert.deepEqual(result.properties[0].checks[0].checks, [
      {checkId: 'scenario:queue-interruption', status: 'PASSED_IN_BOTH'},
      {checkId: 'component:billing', status: 'OBSERVED_FAILURE_CLEARED'},
      {checkId: 'component:job-status', status: 'PASSED_IN_BOTH'},
      {checkId: 'component:queue', status: 'PASSED_IN_BOTH'},
    ]);
    assert.equal(result.productionReady, false);
    const changed = register(hash(false), false, {...scenario, containment: {...containment, mayBeUnavailable: ['billing']}});
    assert.notEqual(changed.contractSha256, after.profile.contractSha256);
    assert.equal((await compare(changed)).properties[0].status, 'UNRESOLVED');

    const revisionSha256 = hash(false);
    const absentFault = await qualifyRecovery({
      scope: {revisionSha256, environmentId, mode: 'isolated-test'}, scenario,
      adapter: adapter(revisionSha256, false, true), verifyObservation: () => true, checkCapacity,
    });
    assert.equal(absentFault.reason, 'DECLARED_FAULT_NOT_OBSERVED');
    let checks = 0;
    const paused = await qualifyRecovery({
      scope: {revisionSha256, environmentId, mode: 'isolated-test'}, scenario,
      adapter: adapter(revisionSha256, false), verifyObservation: () => true,
      checkCapacity: () => ++checks === 1,
    });
    assert.equal(paused.reason, 'RESOURCE_LIMIT');
  } finally {
    for (const entry of entries) entry.journal.close();
  }
});
