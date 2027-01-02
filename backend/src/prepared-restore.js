import {spawnSync} from 'node:child_process';
import {createHash, randomUUID} from 'node:crypto';
import {closeSync, constants, fstatSync, openSync, readSync, statfsSync} from 'node:fs';
import {lstat} from 'node:fs/promises';
import {basename, dirname, join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {readPreparedExecution} from './api-resources.js';
import {maximumGuestMilliseconds} from './execution-credits.js';
import {reconcileInactiveExecutionCredits} from './execution-credit-reconciliation.js';
import {beginRecoveryInspection, readInactiveDatabase} from './interrupted-recovery.js';
import {readProtectedConfig, requirePrivateDirectory, requireProtectedDatabase} from './protected-config.js';

const checkout = fileURLToPath(new URL('../../', import.meta.url));
const snapshotWorker = fileURLToPath(new URL('./sqlite-snapshot-child.mjs', import.meta.url));
const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const sha = /^[a-f0-9]{64}$/;
const valid = (value, pattern) => typeof value === 'string' && pattern.test(value);
const digest = value => createHash('sha256').update(value).digest('hex');
const cancelled = JSON.stringify({reason: 'CANCELLED_BEFORE_EXECUTION', executionStarted: false});
const maxStoreBytes = 128 * 1024 * 1024;
const checks = {temporarySnapshot: true, maxStoreBytes};

// SQLite's online backup rewrites header counters. Predict the exact archived
// bytes by using the existing backup worker against the private tmpfs copy.
// readInactiveDatabase removes its private directory including our second copy.
function archivedDigest(db) {
  const copy = db.location();
  const scratch = dirname(copy);
  if (dirname(scratch) !== '/dev/shm' || !basename(scratch).startsWith('testlab-inactive-db-')) {
    throw Error('Interrupted recovery requires private memory staging');
  }
  const bytes = db.prepare('PRAGMA page_count').get().page_count * db.prepare('PRAGMA page_size').get().page_size;
  const storage = statfsSync(scratch, {bigint: true});
  if (!Number.isSafeInteger(bytes) || bytes < 1 || bytes > maxStoreBytes ||
      storage.bavail * storage.bsize < BigInt(bytes + 8 * 1024 * 1024)) {
    throw Error('Interrupted recovery snapshot exceeds budget');
  }
  const output = join(scratch, randomUUID());
  const child = spawnSync(process.execPath, [snapshotWorker, copy, output, String(maxStoreBytes)], {
    stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8', timeout: 30000, killSignal: 'SIGKILL', maxBuffer: 8192,
    env: {PATH: '/usr/bin:/bin', LANG: 'C', HOME: '/nonexistent'}
  });
  if (child.error || child.status !== 0 || child.stdout.trim() !== 'SQLITE_SNAPSHOT_VERIFIED') {
    throw Error('Interrupted recovery snapshot unavailable');
  }
  const fd = openSync(output, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size !== bytes || stat.nlink !== 1 || stat.uid !== process.getuid() ||
        (stat.mode & 0o077) !== 0) throw Error('Interrupted recovery snapshot changed');
    const hash = createHash('sha256'), buffer = Buffer.alloc(65536);
    let offset = 0;
    while (offset < bytes) {
      const n = readSync(fd, buffer, 0, Math.min(bytes - offset, buffer.length), offset);
      if (!n) throw Error('Interrupted recovery snapshot truncated');
      hash.update(buffer.subarray(0, n));
      offset += n;
    }
    return hash.digest('hex');
  } finally { closeSync(fd); }
}

function verifyStore(db, tables) {
  db.exec('PRAGMA trusted_schema=OFF');
  const table = db.prepare("SELECT 1 FROM pragma_table_list WHERE schema='main' AND type='table' AND name=?");
  if (!tables.every(name => table.get(name)) ||
      db.prepare('PRAGMA integrity_check(1)').get().integrity_check !== 'ok') {
    throw Error('Interrupted recovery schema or integrity mismatch');
  }
}

function admission(db, {tenantId, userId, jobId}) {
  verifyStore(db, ['api_credit_mode', 'api_credit_jobs', 'api_credit_accounts', 'api_credit_events',
    'api_execution_jobs', 'api_execution_outbox', 'api_ownership', 'api_run_reservations',
    'api_execution_authority', 'api_execution_session']);
  // Verify the association is unique even if a table has lost its original
  // uniqueness constraint. Never accept a first-row match from a damaged copy.
  const counts = db.prepare(`SELECT
    (SELECT COUNT(*) FROM api_ownership WHERE kind='execution' AND id=?1 AND tenant=?2) AS owner,
    (SELECT COUNT(*) FROM api_ownership WHERE kind='execution' AND id=?1) AS ownership,
    (SELECT COUNT(*) FROM api_credit_jobs WHERE job_id=?1) AS credits,
    (SELECT COUNT(*) FROM api_credit_accounts WHERE tenant=?2) AS account,
    (SELECT COUNT(*) FROM api_credit_jobs WHERE tenant=?2 AND request_id IN
      (SELECT request_id FROM api_credit_jobs WHERE job_id=?1)) AS request,
    (SELECT COUNT(*) FROM api_execution_jobs WHERE job_id=?1) AS admission,
    (SELECT COUNT(*) FROM api_execution_jobs WHERE reservation_id IN
      (SELECT reservation_id FROM api_execution_jobs WHERE job_id=?1)) AS reservedJob,
    (SELECT COUNT(*) <= 1 FROM api_execution_session WHERE job_id=?1) AS session,
    (SELECT COUNT(*) FROM api_execution_authority WHERE job_id=?1) AS authority,
    (SELECT COUNT(*) FROM api_execution_outbox WHERE job_id=?1) AS outbox,
    (SELECT COUNT(*) FROM api_run_reservations WHERE id IN
      (SELECT reservation_id FROM api_execution_jobs WHERE job_id=?1)) AS reservation`).get({'?1': jobId, '?2': tenantId});
  if (Object.values(counts).some(count => count !== 1)) throw Error('Interrupted recovery ambiguous admission');
  const scope = readPreparedExecution(db, jobId);
  if (scope.runId !== jobId || scope.tenant !== tenantId || scope.userId !== userId ||
      ![scope.profileId, scope.project, scope.requestId].every(value => valid(value, id)) ||
      ![scope.revisionSha256, scope.definitionSha256].every(value => valid(value, sha)) ||
      !valid(scope.reservationId, uuid) || ![0, 1].includes(scope.aal2) ||
      (scope.sessionSha256 !== null && !valid(scope.sessionSha256, sha)) ||
      !Number.isSafeInteger(scope.created) || scope.created < 1 || !Number.isSafeInteger(scope.expiresAt) ||
      scope.expiresAt <= scope.created || scope.expiresAt - scope.created > 300000 ||
      scope.reserved !== maximumGuestMilliseconds || scope.bytes !== 4 * 1024 * 1024 ||
      !db.prepare('SELECT 1 FROM api_credit_mode WHERE id=1').get()) {
    throw Error('Interrupted recovery prepared admission mismatch');
  }
  return scope;
}

function journalState(db, scope) {
  verifyStore(db, ['execution_runs', 'execution_plan_jobs', 'execution_retests']);
  const {runId} = scope;
  if (db.prepare('SELECT 1 FROM execution_plan_jobs WHERE run_id=?').get(runId) ||
      db.prepare('SELECT 1 FROM execution_retests WHERE parent_id=? OR child_id=? OR root_id=?').get(runId, runId, runId)) {
    throw Error('Interrupted recovery job has an unrelated plan or retest');
  }
  const rows = db.prepare(`SELECT profile,definition,revision,created,state,token,result,digest
    FROM execution_runs WHERE id=? LIMIT 2`).all(runId);
  // Absence is meaningful only with an independently pinned source pair.
  if (!rows.length) return 'NO_ROW_AT_CAPTURE';
  const [job] = rows;
  if (rows.length !== 1 || job.profile !== scope.profileId || job.definition !== scope.definitionSha256 ||
      job.revision !== scope.revisionSha256 || job.token !== null ||
      !Number.isSafeInteger(job.created) || job.created < scope.created) {
    throw Error('Interrupted recovery journal context mismatch');
  }
  if (job.state === 'QUEUED' && job.result === null && job.digest === null) return 'QUEUED';
  if (job.state === 'BLOCKED' && job.result === cancelled && job.digest === digest(cancelled)) {
    return 'CANCELLED_BEFORE_EXECUTION';
  }
  throw Error('Interrupted recovery journal state requires separate review');
}

// Extend the single-store checks across the whole inspection interval.
async function identity(path) {
  await requireProtectedDatabase(path, checkout);
  const stat = await lstat(path, {bigint: true});
  for (const suffix of ['-wal', '-shm', '-journal']) {
    try {
      await lstat(path + suffix);
      throw Error('Use an inactive prepared execution pair');
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }
  return [stat.dev, stat.ino, stat.size, stat.ctimeNs, stat.mtimeNs].join('/');
}

async function inspectPair({apiDatabase, journalDatabase, workspaceRoot, tenantId, userId, jobId, currentCreditEvidence}, capture) {
  if (!valid(tenantId, id) || !valid(userId, id) || !valid(jobId, uuid) ||
      !apiDatabase || !journalDatabase || apiDatabase === journalDatabase) {
    throw Error('Distinct stores and the original prepared job owner are required');
  }
  const release = beginRecoveryInspection(apiDatabase);
  try {
    const beforeApi = await identity(apiDatabase), beforeJournal = await identity(journalDatabase);
    const api = await readInactiveDatabase(apiDatabase, workspaceRoot, (db, raw) => {
      const intent = admission(db, {tenantId, userId, jobId});
      return {intent, raw, sha256: capture ? archivedDigest(db) : raw};
    }, checks);
    const credit = await reconcileInactiveExecutionCredits({database: apiDatabase, workspaceRoot, tenantId,currentCreditEvidence});
    if (credit.snapshotSha256 !== api.raw || credit.status !== 'MATCHED' || !credit.preparedHolds || currentCreditEvidence!==undefined&&credit.currentCreditCheckpoint?.status!=='EXTERNAL_CURRENT_CREDIT_CHECKPOINT_MATCHED') {
      throw Error('Prepared credit ledger mismatch');
    }
    const journal = await readInactiveDatabase(journalDatabase, workspaceRoot, (db, raw) => {
      const state = journalState(db, api.intent);
      return {state, sha256: capture ? archivedDigest(db) : raw};
    }, checks);
    if (beforeApi !== await identity(apiDatabase) || beforeJournal !== await identity(journalDatabase)) {
      throw Error('Prepared stores changed during inspection');
    }
    const pairSha256 = digest(JSON.stringify(['testlab-prepared-restore-v1', api.intent, journal.state,
      api.sha256, journal.sha256]));
    return {schemaVersion: 1, scope: 'ONE_PREPARED_METERED_JOB', pairSha256,
      apiSha256: api.sha256, journalSha256: journal.sha256, journalState: journal.state,
      ...(currentCreditEvidence===undefined?{}:{currentCreditCheckpoint:credit.currentCreditCheckpoint}),
      activationAuthorized: false, settlementAuthorized: false, reexecutionAuthorized: false,
      dispatchAuthorized: false, holdReleaseAuthorized: false, productionReady: false};
  } finally { release(); }
}

export async function capturePreparedRestorePoint(options = {}) {
  // Prevent accidentally using the published pair as its own source anchor.
  const selected = {...options};
  for (const path of [selected.apiDatabase, selected.journalDatabase]) {
    if (typeof path !== 'string') throw Error('Source database required');
    const parent = dirname(dirname(path));
    if (basename(parent).startsWith('.stage-')) throw Error('Original quiesced sources required');
    try {
      await lstat(join(parent, '.testlab-restore'));
      throw Error('Original quiesced sources required');
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }
  return {...await inspectPair(selected, true), status: 'SOURCE_PAIR_CAPTURED'};
}

export async function inspectPreparedRestore({restorePath, workspaceRoot, tenantId, userId, jobId,
  expectedPairSha256, expectedManifestSha256, expectedBackupId,currentCreditEvidence} = {}) {
  if (!valid(expectedPairSha256, sha) || !valid(expectedManifestSha256, sha) || !valid(expectedBackupId, uuid) ||
      typeof restorePath !== 'string' || !valid(basename(restorePath), uuid)) {
    throw Error('Published inactive restoration and independent backup and source receipts required');
  }
  await requirePrivateDirectory(restorePath);
  const receiptPath = join(restorePath, '.testlab-restore', 'receipt.json');
  await requireProtectedDatabase(receiptPath, workspaceRoot);
  await requireProtectedDatabase(receiptPath, checkout);
  const receipt = await readProtectedConfig(receiptPath);
  if (Object.keys(receipt).length !== 7 || receipt.version !== 1 || receipt.activationAuthorized !== false ||
      receipt.backupId !== expectedBackupId || receipt.manifestSha256 !== expectedManifestSha256 ||
      receipt.consistency !== 'PER_DATABASE_SNAPSHOT_AND_STABLE_FILES' ||
      !Number.isSafeInteger(receipt.restoredFiles) || receipt.restoredFiles < 2 || receipt.restoredFiles > 10000 ||
      !Number.isSafeInteger(receipt.totalBytes) || receipt.totalBytes < 1 || receipt.totalBytes > 1024 ** 3) {
    throw Error('Prepared restoration receipt mismatch');
  }
  const apiDatabase = join(restorePath, 'state', 'api.sqlite');
  const journalDatabase = join(restorePath, 'state', 'execution.sqlite');
  const pair = await inspectPair({apiDatabase, journalDatabase, workspaceRoot, tenantId, userId, jobId,currentCreditEvidence}, false);
  const bytes = (await lstat(apiDatabase)).size + (await lstat(journalDatabase)).size;
  if (bytes > receipt.totalBytes || (receipt.restoredFiles === 2 && bytes !== receipt.totalBytes) ||
      pair.pairSha256 !== expectedPairSha256 ||
      JSON.stringify(await readProtectedConfig(receiptPath)) !== JSON.stringify(receipt)) {
    throw Error('Prepared restoration does not match its independent source pair');
  }
  return {...pair, status: 'INACTIVE_PAIR_MATCHED', backupId: expectedBackupId, manifestSha256: expectedManifestSha256};
}
