import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {generateKeyPairSync, randomBytes} from 'node:crypto';
import {link, mkdir, mkdtemp, realpath, rm, stat, symlink, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {DatabaseSync} from 'node:sqlite';

async function fixture(t) {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'testlab-db-startup-')));
  t.after(() => rm(root, {recursive: true, force: true}));
  const workspace = join(root, 'source');
  await mkdir(workspace);
  const path = join(root, 'node.json');
  const config = {
    database: join(root, 'journal.sqlite'),
    profiles: [{id: 'fixture', project: 'fixture', revisionSha256: 'a'.repeat(64),
      kernelSha256: 'b'.repeat(64), initrdSha256: 'c'.repeat(64)}],
    workerPrivateKey: join(root, 'worker.key'), reviewerPublicKey: join(root, 'reviewer.pub'),
    reviewerPort: 8789, controllerToken: randomBytes(32).toString('hex'),
    snapshotRoot: join(root, 'snapshots'), bundleRoot: join(root, 'bundles')
  };
  await writeFile(config.workerPrivateKey, generateKeyPairSync('ed25519').privateKey.export({type: 'pkcs8', format: 'pem'}), {mode: 0o600});
  await writeFile(config.reviewerPublicKey, generateKeyPairSync('ed25519').publicKey.export({type: 'spki', format: 'pem'}), {mode: 0o600});
  async function start(api, database = config.database) {
    await writeFile(path, JSON.stringify({...config, database}), {mode: 0o600});
    const env = {PORT: '0', TESTLAB_API_DB: api, TESTLAB_NODE_EXECUTION_CONFIG: path,
      TESTLAB_TOKEN: randomBytes(32).toString('hex'), TESTLAB_WORKSPACE_ROOT: workspace,
      TESTLAB_REPORT_ROOT: join(root, 'reports')};
    const child = spawn(process.execPath, [fileURLToPath(new URL('../src/server.js', import.meta.url))],
      {env, timeout: 15000, stdio: ['ignore', 'pipe', 'pipe']});
    let stdout = '', stderr = '';
    child.stdout.on('data', chunk => {
      stdout += chunk;
      if (stdout.includes('TestLab local API listening')) child.kill('SIGTERM');
    });
    child.stderr.on('data', chunk => { stderr += chunk; });
    return new Promise((resolve, reject) => {
      child.on('error', reject);
      child.on('close', code => resolve({code, stdout, stderr}));
    });
  }
  return {root, start, journal: config.database};
}

test('server rejects a shared API and execution database before either schema is written', async t => {
  const {root, start, journal} = await fixture(t);
  const alias = join(root, 'alias');
  const dangling = join(root, 'api.sqlite');
  await symlink(root, alias, 'dir');
  await symlink(journal, dangling);
  for (const api of [journal, root + '/source/../journal.sqlite', join(alias, 'journal.sqlite'), dangling]) {
    const result = await start(api);
    assert.equal(result.code, 1, result.stderr);
    assert.match(result.stderr, /Separate API and execution databases required/);
    assert.doesNotMatch(result.stdout, /listening/);
    await assert.rejects(stat(journal), {code: 'ENOENT'});
  }
});

test('server reserves SQLite sidecars in both directions before the files exist', async t => {
  const {start, journal} = await fixture(t);
  for (const suffix of ['-wal', '-shm', '-journal', '.supervisor-lock']) {
    const pairs = [[journal + suffix, journal]];
    if (suffix !== '.supervisor-lock') pairs.push([journal, journal + suffix]);
    for (const [api, log] of pairs) {
      const result = await start(api, log);
      assert.equal(result.code, 1, result.stderr);
      assert.match(result.stderr, /Separate API and execution databases required/);
      await assert.rejects(stat(api), {code: 'ENOENT'});
      await assert.rejects(stat(log), {code: 'ENOENT'});
    }
  }
});

test('server refuses a hard-linked execution journal before opening API state', async t => {
  const {root, start, journal} = await fixture(t);
  const api = join(root, 'api.sqlite');
  await writeFile(api, '', {mode: 0o600});
  await link(api, journal);
  const result = await start(api);
  assert.equal(result.code, 1, result.stderr);
  assert.match(result.stderr, /Private database file required/);
  assert.equal((await stat(api)).size, 0);
});

test('server starts with separate databases and keeps the two schemas isolated', async t => {
  const {root, start, journal} = await fixture(t);
  const api = join(root, 'api.sqlite');
  const result = await start(api);
  assert.equal(result.code, 0, result.stderr);
  assert.match(result.stdout, /TestLab local API listening/);
  for (const [path, expected] of [[api, 'api_execution_jobs'], [journal, 'execution_runs']]) {
    const db = new DatabaseSync(path, {readOnly: true});
    try {
      const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('api_execution_jobs','execution_runs')").all();
      assert.deepEqual(tables.map(row => row.name), [expected]);
    } finally { db.close(); }
  }
});
