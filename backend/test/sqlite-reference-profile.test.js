import assert from 'node:assert/strict';
import {chmod, mkdir, mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {test} from 'node:test';
import {DurableExecution} from '../src/durable-execution.js';
import {createSqliteReferenceProfile} from '../src/sqlite-reference-profile.js';

const scope = {profileId: 'sqlite-references', environmentId: 'sqlite-local-fixture',
  revisionSha256: 'a'.repeat(64), fixtureSha256: 'b'.repeat(64)};
const references = [{checkId: 'entry-owner', table: 'entries', column: 'owner_id',
  parentTable: 'accounts', parentColumn: 'id'}];

async function run(t, collected, reviewed = collected) {
  const root = await mkdtemp(join(tmpdir(), 'testlab-sqlite-references-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const workspaceRoot = join(root, 'source');
  await mkdir(workspaceRoot, {mode: 0o700});
  let opened = 0;
  async function open(variant, role) {
    opened++;
    const path = join(root, role + '.sqlite');
    const database = new DatabaseSync(path, {enableForeignKeyConstraints: false});
    try {
      if (variant !== 'missing-target') {
        database.exec("CREATE TABLE accounts(id TEXT PRIMARY KEY); INSERT INTO accounts VALUES ('private-parent');");
      }
      database.exec(variant === 'no-reference'
        ? 'CREATE TABLE entries(owner_id TEXT)'
        : 'CREATE TABLE entries(owner_id TEXT REFERENCES accounts(id))');
      if (variant !== 'missing-target') {
        database.prepare('INSERT INTO entries VALUES (?)').run(variant === 'orphan' ? 'private-orphan' : 'private-parent');
      }
    } finally {
      database.close();
    }
    await chmod(path, 0o600);
    return {...scope, path, close: () => rm(path, {force: true}),
      ...(variant === 'wrong-revision' ? {revisionSha256: 'f'.repeat(64)} : {})};
  }
  const profile = createSqliteReferenceProfile({...scope, workspaceRoot, references,
    openFixture: () => open(collected, 'collector'), openReviewer: () => open(reviewed, 'reviewer'),
    checkCapacity: () => true
  });
  const journal = new DurableExecution(join(root, 'journal.sqlite'), {profiles: [profile]});
  try {
    const job = journal.submit(scope);
    const result = await journal.runNext({checkCapacity: () => true, expectedRunId: job.runId});
    assert.equal(opened, 2);
    return result;
  } finally {
    journal.close();
  }
}

test('the SQLite adapter reproduces registered referential integrity findings', async t => {
  const passing = await run(t, 'valid');
  assert.equal(passing.state, 'VERIFIED');
  assert.equal(passing.result.observation.status, 'PASSED');
  for (const [variant, issue] of [['orphan', 'REFERENCE_VIOLATION'],
    ['no-reference', 'REFERENCE_NOT_DECLARED'], ['missing-target', 'REFERENCE_TARGET_MISSING']]) {
    const result = await run(t, variant);
    assert.equal(result.state, 'VERIFIED');
    assert.equal(result.result.observation.status, 'FAILED');
    assert.deepEqual(result.result.observation.report.findings, [{checkId: 'entry-owner', issues: [issue]}]);
    assert.match(result.result.observation.report.snapshotSha256, /^[a-f0-9]{64}$/);
    assert.doesNotMatch(JSON.stringify(result.result.observation), /private-(?:parent|orphan)/);
  }
});

test('reviewer disagreement or wrong fixture revision cannot publish a SQLite observation', async t => {
  for (const reviewer of ['orphan', 'wrong-revision']) {
    const result = await run(t, 'valid', reviewer);
    assert.equal(result.state, 'BLOCKED');
    assert.equal(result.result.observation, undefined);
  }
});
