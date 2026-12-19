import assert from 'node:assert/strict';
import {mkdtemp, rm} from 'node:fs/promises';
import {createServer} from 'node:http';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {DurableExecution} from '../src/durable-execution.js';
import {createHttpContractProfile} from '../src/http-contract-profile.js';
import {calibrateReviewedFixtures} from '../src/reviewed-fixture-calibration.js';

async function setup(t) {
  const directory = await mkdtemp(join(tmpdir(), 'testlab-calibration-'));
  t.after(() => rm(directory, {recursive: true, force: true}));
  const counts = {collector: 0, reviewer: 0};
  let alternating = false;
  const fixtures = [];
  const profiles = [];
  for (const [index, expectation] of ['DETECTABLE', 'EQUIVALENT'].entries()) {
    const scope = {
      profileId: 'control-' + index, environmentId: 'calibration-loopback',
      revisionSha256: String(index + 1).repeat(64), fixtureSha256: String(index + 3).repeat(64)
    };
    async function open(role, context) {
      assert.equal(Object.hasOwn(context, 'expectation'), false);
      const attempt = ++counts[role];
      const defective = index === 0 && (!alternating || attempt % 2 === 1);
      const server = createServer((request, response) => {
        response.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({ready: !defective}));
      });
      await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', resolve);
      });
      return {...scope, origin: 'http://127.0.0.1:' + server.address().port,
        close: () => new Promise(resolve => server.close(resolve))};
    }
    const profile = createHttpContractProfile({...scope, checkCapacity: () => true,
      checks: [{id: 'ready', route: '/ready', status: 200, fields: [{name: 'ready', type: 'boolean', equals: true}]}],
      openFixture: context => open('collector', context),
      openReviewer: context => open('reviewer', context)});
    profiles.push(profile);
    fixtures.push({...scope, id: 'fixture-' + index, expectation,
      testId: profile.id, definitionSha256: profile.definitionSha256});
  }
  const path = join(directory, 'calibration.sqlite');
  const reopen = () => new DurableExecution(path, {profiles});
  const options = {fixtures, checkCapacity: () => true, verifyObservation: observation => {
    assert.equal(Object.hasOwn(observation, 'expectation'), false);
    return true;
  }};
  return {reopen, options, counts, enableAlternation: () => { alternating = true; }};
}

test('reviewed calibration runs isolated controls twice and resumes without collecting them again', async t => {
  const {reopen, options, counts} = await setup(t);
  let journal = reopen();
  try {
    const calibrationId = 'steady-controls';
    const first = await calibrateReviewedFixtures({...options, journal, calibrationId});
    assert.equal(first.status, 'FIXTURE_CALIBRATION_OBSERVED');
    assert.equal(first.accounting.counts.killed, 1);
    assert.equal(first.accounting.counts.equivalent, 1);
    assert.equal(new Set(first.trials.flatMap(fixture => fixture.results.map(trial => trial.evidenceId))).size, 4);
    assert.deepEqual(counts, {collector: 4, reviewer: 4});
    journal.close();
    journal = reopen();
    const second = await calibrateReviewedFixtures({...options, journal, calibrationId});
    assert.deepEqual(second, first);
    assert.equal(counts.collector, 4);
    assert.equal(journal.historyPage().entries.length, 4);
  } finally {
    journal.close();
  }
});

test('flaky controls, rejected evidence and one-sided registration keep calibration incomplete', async t => {
  const {reopen, options, counts, enableAlternation} = await setup(t);
  const journal = reopen();
  try {
    await assert.rejects(calibrateReviewedFixtures({...options, journal, calibrationId: 'invalid',
      fixtures: options.fixtures.map(fixture => ({...fixture, expectation: 'DETECTABLE'}))}),
    /Detectable and equivalent controls required/);
    assert.deepEqual(counts, {collector: 0, reviewer: 0});
    enableAlternation();
    const flaky = await calibrateReviewedFixtures({...options, journal, calibrationId: 'flaky'});
    assert.equal(flaky.status, 'INCOMPLETE');
    assert.deepEqual(flaky.unstable, ['fixture-0']);
    assert.equal(flaky.accounting.counts.missing, 1);

    const rejected = await calibrateReviewedFixtures({...options, journal, calibrationId: 'unreviewed',
      verifyObservation: () => false});
    assert.equal(rejected.status, 'INCOMPLETE');
    assert.equal(rejected.accounting.counts.missing, 2);
    assert.ok(rejected.trials.every(fixture => fixture.results.every(trial => trial.status === 'UNVERIFIED')));
  } finally {
    journal.close();
  }
});
