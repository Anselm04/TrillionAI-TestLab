import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {measureReviewedNodeRoutes} from '../src/measured-node-routes.js';

const sha = value => createHash('sha256').update(value).digest('hex');
const notPosix = !['linux', 'darwin'].includes(process.platform);

async function config(t, second, reviewPolicy = () => true) {
  const dir = await mkdtemp(join(tmpdir(), 'testlab-measured-'));
  t.after(() => rm(dir, {recursive: true, force: true}));
  const routes = [];
  for (const [id, source] of [
    ['matching', 'export const run = input => input.value * 2;'],
    ['second', second],
  ]) {
    const modulePath = join(dir, id + '.mjs');
    await writeFile(modulePath, source);
    routes.push({id, modulePath, moduleSha256: sha(source)});
  }
  return {
    workloads: [{id: 'fixture', input: {value: 2}, expected: sha('4')}],
    routes, reviewPolicy, limits: {latencyMs: 10000, memoryBytes: 8 * 1024 ** 3},
  };
}

test('measures actual local route output, startup-inclusive latency and peak RSS', {skip: notPosix}, async t => {
  const options = await config(t, 'export const run = input => input.value + 3;');
  const report = await measureReviewedNodeRoutes(options);
  assert.deepEqual(report.unmeasured, []);
  assert.equal(report.selection.selectedRoute, 'matching');
  assert.equal(report.selection.executionAuthorized, false);
  assert.deepEqual(report.observations.map(({actual}) => actual), ['MATCH_DIGEST', 'MISMATCH']);
  assert.equal(report.observations[0].digest, sha('4'));
  assert.ok(report.observations.every(row => row.memoryBytes > 0 && row.latencyMs > 0));
  assert.equal(report.productionReady, false);
  const overBudget = await measureReviewedNodeRoutes({...options, limits: {...options.limits, memoryBytes: 1}});
  assert.equal(overBudget.selection.selectedRoute, null);
});

test('policy refusal, changed module and timeout cannot produce qualified measurements', {skip: notPosix}, async t => {
  const options = await config(t, 'export const run = input => input.value * 2;',
    sample => sample.routeId !== 'second');
  const refused = await measureReviewedNodeRoutes(options);
  assert.equal(refused.observations[1].policy, 'VIOLATED');
  await writeFile(options.routes[1].modulePath, 'export const run = () => 4;');
  const changed = await measureReviewedNodeRoutes(options);
  assert.equal(changed.selection.selectedRoute, null);
  assert.deepEqual(changed.unmeasured, [{workloadId: 'fixture', routeId: 'second', status: 'COMMAND_FAILED'}]);

  const slow = await config(t, 'export async function run() { await new Promise(resolve => setTimeout(resolve, 5000)); return 4; }');
  const timedOut = await measureReviewedNodeRoutes({...slow, timeoutMs: 500});
  assert.equal(timedOut.selection.selectedRoute, null);
  assert.ok(timedOut.unmeasured.some(row => row.routeId === 'second' && row.status === 'TIMEOUT'));
});
