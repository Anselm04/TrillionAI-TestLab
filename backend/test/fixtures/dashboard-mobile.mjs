import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync, randomBytes} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {mkdir, writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';

const secret = () => randomBytes(32).toString('hex');
const sha256 = data => createHash('sha256').update(data).digest('hex');

async function digestFile(path) {
  const hash = createHash('sha256');
  let bytes = 0;
  for await (const chunk of createReadStream(path)) {
    hash.update(chunk);
    bytes += chunk.length;
  }
  assert.ok(bytes > 0, 'Empty fixture artifact');
  return hash.digest('hex');
}

// No device or rack worker is enrolled. The only permitted lifecycle is
// approval, inspection and cancellation of a queued, undispatched job.
export async function dashboardMobileFixture(dir, harness) {
  const workspace = join(dir, 'workspace');
  await mkdir(workspace);
  async function pin(name) {
    const {publicKey} = generateKeyPairSync('ed25519');
    const path = join(dir, name + '.pub');
    await writeFile(path, publicKey.export({type: 'spki', format: 'pem'}), {mode: 0o600});
    return {path, fingerprint: sha256(publicKey.export({type: 'spki', format: 'der'}))};
  }
  const worker = await pin('worker');
  const reviewer = await pin('reviewer');
  const profile = {
    id: 'dashboard-cancel',
    platform: 'android',
    buildSha256: await digestFile(join(dir, 'bundle', 'kernel_blob.bin')),
    flowSha256: await digestFile(harness),
  };
  const definitionSha256 = sha256(JSON.stringify([
    profile.id, profile.platform, profile.buildSha256, profile.flowSha256,
    worker.fingerprint, reviewer.fingerprint,
  ]));
  const database = join(dir, 'mobile.db');
  const token = secret();
  return {
    // No ambient TESTLAB_* configuration, account credentials or worker URL.
    env: {
      PORT: '0', TESTLAB_HOST: '127.0.0.1', TESTLAB_AUTH_MODE: 'local',
      TESTLAB_TOKEN: token, TESTLAB_WORKSPACE_ROOT: workspace,
      TESTLAB_REPORT_ROOT: join(dir, 'reports'), TESTLAB_MOBILE_JOB_DB: database,
      TESTLAB_RACK_DB: join(dir, 'rack.db'), TESTLAB_RACK_PORT: '0',
      TESTLAB_RACK_HOSTS: JSON.stringify([{host: 'empty-rack', token: secret(), devices: []}]),
      TESTLAB_MOBILE_PROFILES: JSON.stringify([profile]),
      TESTLAB_SCHEDULER_TOKEN: secret(),
      TESTLAB_WORKER_PUBLIC_KEY: worker.path, TESTLAB_REVIEWER_PUBLIC_KEY: reviewer.path,
    },
    async handoff(origin) {
      const path = join(dir, 'operator.json');
      await writeFile(path, JSON.stringify({origin, token, ...profile, definitionSha256}),
        {flag: 'wx', mode: 0o600});
      return path;
    },
    verifyCancelled() {
      const db = new DatabaseSync(database, {readOnly: true});
      try {
        for (const table of ['mobile_jobs', 'mobile_dispatch', 'mobile_requests']) {
          assert.equal(db.prepare('SELECT COUNT(*) AS n FROM ' + table).get().n, 1);
        }
        const row = db.prepare(`SELECT j.state, j.result, r.request_id AS requestId
          FROM mobile_jobs j JOIN mobile_dispatch d ON j.id = d.job
          JOIN mobile_requests r ON r.job = j.id
          WHERE j.profile = ? AND j.platform = ? AND d.definition = ?
          AND j.host IS NULL AND j.token IS NULL AND d.device IS NULL
          AND d.receipt IS NULL AND d.deadline IS NULL AND d.fence IS NULL`)
          .get(profile.id, profile.platform, definitionSha256);
        assert.equal(row?.state, 'CANCELLED');
        assert.match(row.requestId, /^[0-9a-f]{32}$/);
        assert.deepEqual(JSON.parse(row.result), {
          status: 'CANCELLED', reason: 'Cancelled before dispatch',
          productionReady: false, deploymentAuthorized: false,
        });
      } finally {
        db.close();
      }
    },
  };
}
