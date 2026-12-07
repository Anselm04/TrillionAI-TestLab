import {createHash, createPublicKey, sign, verify} from 'node:crypto';
import {constants} from 'node:fs';
import {lstat, open} from 'node:fs/promises';
import {DatabaseSync} from 'node:sqlite';
import {pathToFileURL} from 'node:url';
import {maximumGuestMilliseconds} from './execution-credits.js';
import {verifyEvidenceLedger} from './evidence-ledger.js';
import {requireProtectedDatabase} from './protected-config.js';

const tenantPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const runPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const shaPattern = /^[a-f0-9]{64}$/;
const maxStoreBytes = 128 * 1024 * 1024;

const fingerprint = key => {
  const publicKey = key?.type === 'private' ? createPublicKey(key) : key;
  if (publicKey?.type !== 'public' || publicKey.asymmetricKeyType !== 'ed25519') throw Error('Ed25519 key required');
  return createHash('sha256').update(publicKey.export({type: 'spki', format: 'der'})).digest('hex');
};

const authentic = (record, key) => {
  try {
    return typeof record?.signature === 'string' && record.signature.length === 88 &&
      verify(null, Buffer.from(JSON.stringify(record.body)), key, Buffer.from(record.signature, 'base64'));
  } catch {
    return false;
  }
};

function validPolicyBody(body) {
  return Boolean(body) && body.schemaVersion === 1 && typeof body.tenantId === 'string' && tenantPattern.test(body.tenantId) &&
    body.financialRecords === 'RETAIN' && body.evidenceRecords === 'RETAIN' && body.deletionAuthorized === false &&
    Number.isSafeInteger(body.minimumRetentionDays) && body.minimumRetentionDays >= 1 && body.minimumRetentionDays <= 36500 &&
    Object.keys(body).length === 6;
}

export function signRetentionPolicy(body, privateKey) {
  if (privateKey?.type !== 'private' || privateKey.asymmetricKeyType !== 'ed25519') throw Error('Retention policy signer required');
  if (!validPolicyBody(body)) throw Error('Retention policy does not preserve financial and evidence records');
  return {body, signature: sign(null, Buffer.from(JSON.stringify(body)), privateKey).toString('base64')};
}

async function rejectLiveSidecars(path) {
  for (const suffix of ['-wal', '-shm', '-journal']) {
    try {
      await lstat(path + suffix);
      throw Error('Use an inactive restored SQLite copy for interrupted recovery');
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }
}

async function readInactive(path, workspaceRoot, read) {
  await requireProtectedDatabase(path, workspaceRoot);
  await rejectLiveSidecars(path);
  const fd = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = await fd.stat({bigint: true});
    if (!before.isFile() || before.size < 1n || before.size > BigInt(maxStoreBytes)) {
      throw Error('Interrupted recovery store exceeds its byte budget');
    }
    const databaseUri = pathToFileURL(path);
    databaseUri.searchParams.set('immutable', '1');
    databaseUri.searchParams.set('mode', 'ro');
    const database = new DatabaseSync(databaseUri.href, {readOnly: true});
    let value;
    try {
      database.exec('PRAGMA query_only=ON');
      value = read(database);
    } finally {
      database.close();
    }
    await rejectLiveSidecars(path);
    const after = await lstat(path, {bigint: true});
    if (['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs', 'mode', 'nlink', 'uid'].some(key => before[key] !== after[key])) {
      throw Error('Interrupted recovery store changed during inspection');
    }
    return value;
  } finally {
    await fd.close();
  }
}

function hold(database, tenantId, runId) {
  const ready = ['api_execution_jobs', 'api_ownership', 'api_credit_jobs', 'api_credit_accounts'].every(name =>
    database.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name));
  if (!ready) return null;
  return database.prepare(`
    SELECT j.state AS executionState, c.state AS creditState, c.reserved, c.consumed, c.refunded, a.held
    FROM api_execution_jobs j
    JOIN api_ownership o ON o.kind='execution' AND o.id=j.job_id
    JOIN api_credit_jobs c ON c.job_id=j.job_id AND c.tenant=o.tenant
    JOIN api_credit_accounts a ON a.tenant=o.tenant
    WHERE j.job_id=? AND o.tenant=?
  `).get(runId, tenantId) ?? null;
}

function ledgerRecords(database) {
  if (!database.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='evidence_ledger'").get()) {
    throw Error('Evidence checkpoint does not cover the interrupted execution');
  }
  const rows = database.prepare('SELECT seq, run_id, record, hash FROM evidence_ledger ORDER BY seq').all();
  if (rows.length > 1000000) throw Error('Evidence checkpoint does not cover the interrupted execution');
  return rows.map(row => {
    const item = JSON.parse(row.record);
    const digest = createHash('sha256').update(JSON.stringify(item)).digest('hex');
    if (item?.body?.seq !== row.seq || item.body.runId !== row.run_id || digest !== row.hash) {
      throw Error('Evidence checkpoint does not cover the interrupted execution');
    }
    return item;
  });
}

// Qualifies an inactive restoration. It never settles, releases, deletes or activates.
export async function qualifyInterruptedRecovery({
  tenantId, runId, manifestSha256, reviewSha256, workspaceRoot, apiDatabase, ledgerDatabase,
  checkpoint, ledgerPublicKey, retentionPolicy, retentionPublicKey
} = {}) {
  if (typeof tenantId !== 'string' || !tenantPattern.test(tenantId) ||
      typeof runId !== 'string' || !runPattern.test(runId) ||
      typeof manifestSha256 !== 'string' || !shaPattern.test(manifestSha256) ||
      typeof reviewSha256 !== 'string' || !shaPattern.test(reviewSha256) ||
      !checkpoint || typeof checkpoint !== 'object' || Array.isArray(checkpoint) ||
      !retentionPolicy || typeof retentionPolicy !== 'object' || Array.isArray(retentionPolicy)) {
    throw Error('Invalid interrupted recovery request');
  }
  let ledgerKeyId, retentionKeyId;
  try {
    ledgerKeyId = fingerprint(ledgerPublicKey);
    retentionKeyId = fingerprint(retentionPublicKey);
  } catch {
    throw Error('Invalid interrupted recovery request');
  }
  if (ledgerKeyId === retentionKeyId) throw Error('Retention policy must be signed independently of the evidence ledger');
  if (!authentic(retentionPolicy, retentionPublicKey)) throw Error('Retention policy signature is not authentic');
  if (!validPolicyBody(retentionPolicy.body) || retentionPolicy.body.tenantId !== tenantId) {
    throw Error('Retention policy does not preserve financial and evidence records');
  }
  const usage = await readInactive(apiDatabase, workspaceRoot, database => hold(database, tenantId, runId));
  if (!usage || usage.executionState !== 'NEEDS_RECONCILIATION' || usage.creditState !== 'RECONCILIATION' ||
      !Number.isSafeInteger(usage.reserved) || usage.reserved < 1 || usage.reserved > maximumGuestMilliseconds ||
      usage.consumed !== 0 || usage.refunded !== 0 || !Number.isSafeInteger(usage.held) || usage.held < usage.reserved) {
    throw Error('Interrupted execution hold was released or is uncertain');
  }
  const records = await readInactive(ledgerDatabase, workspaceRoot, ledgerRecords);
  const covered = records.find(item => item.body.runId === runId);
  const verified = verifyEvidenceLedger({records, publicKey: ledgerPublicKey, checkpoint});
  if (!covered || !verified.valid || !verified.checkpointVerified || covered.body.seq > checkpoint.body?.count ||
      checkpoint.body?.keyId !== ledgerKeyId) {
    throw Error('Evidence checkpoint does not cover the interrupted execution');
  }
  if (covered.body.manifestSha256 !== manifestSha256 || covered.body.reviewSha256 !== reviewSha256) {
    throw Error('Evidence digest does not match the retained ledger record');
  }
  return {
    schemaVersion: 1,
    mode: 'INACTIVE_INTERRUPTED_RECOVERY',
    activationAuthorized: false,
    deletionAuthorized: false,
    tenantId,
    runId,
    executionState: usage.executionState,
    creditState: usage.creditState,
    heldUnits: usage.reserved,
    accountHeld: usage.held,
    ledgerSequence: covered.body.seq,
    manifestSha256,
    reviewSha256,
    retention: {
      financialRecords: 'RETAIN',
      evidenceRecords: 'RETAIN',
      minimumRetentionDays: retentionPolicy.body.minimumRetentionDays
    }
  };
}
