import {createHash, createPublicKey, randomUUID, sign, verify} from 'node:crypto';
import {constants, lstatSync} from 'node:fs';
import {link, lstat, mkdtemp, open, realpath, rm, statfs, unlink} from 'node:fs/promises';
import {DatabaseSync} from 'node:sqlite';
import {dirname, isAbsolute, join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {maximumGuestMilliseconds} from './execution-credits.js';
import {verifyEvidenceLedger} from './evidence-ledger.js';
import {readProtectedConfig, requireProtectedDatabase} from './protected-config.js';

const tenantPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const runPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const shaPattern = /^[a-f0-9]{64}$/;
const maxStoreBytes = 128 * 1024 * 1024;
const permittedActions = ['RETAIN_EVIDENCE', 'RETAIN_FINANCIAL'];
const policyFields = ['algorithm', 'authorityKeyId', 'deletionAuthorized', 'evidenceRecords', 'financialRecords', 'minimumRetentionDays', 'notAfter', 'notBefore', 'permittedActions', 'schemaVersion', 'tenantId'];
const trustBrand = Symbol('testlab.retentionTrust');
const custodyBrand = Symbol('testlab.simulatedCustody');
const replayJournals = new WeakMap();
const retainedCustodies = new WeakSet();
const inflight = new Set();
const receiptPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const recoveryReplayApplicationId = 0x544c524a;
const recoveryReplaySidecars = ['-journal', '-wal', '-shm'];

const digest = value => createHash('sha256').update(typeof value === 'string' ? value : JSON.stringify(value)).digest('hex');

export function retentionKeyId(key) {
  const publicKey = key?.type === 'private' ? createPublicKey(key) : key;
  if (publicKey?.type !== 'public' || publicKey.asymmetricKeyType !== 'ed25519') throw Error('Ed25519 key required');
  return createHash('sha256').update(publicKey.export({type: 'spki', format: 'der'})).digest('hex');
}

const authentic = (record, key) => {
  try {
    return typeof record?.signature === 'string' && record.signature.length === 88 &&
      verify(null, Buffer.from(JSON.stringify(record.body)), key, Buffer.from(record.signature, 'base64'));
  } catch {
    return false;
  }
};

function validPolicyBody(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return false;
  const keys = Object.keys(body).sort();
  if (keys.length !== policyFields.length || keys.some((key, index) => key !== policyFields[index])) return false;
  return body.schemaVersion === 1 && typeof body.tenantId === 'string' && tenantPattern.test(body.tenantId) &&
    typeof body.authorityKeyId === 'string' && shaPattern.test(body.authorityKeyId) && body.algorithm === 'Ed25519' &&
    body.financialRecords === 'RETAIN' && body.evidenceRecords === 'RETAIN' && body.deletionAuthorized === false &&
    Array.isArray(body.permittedActions) && body.permittedActions.length === permittedActions.length &&
    permittedActions.every((action, index) => body.permittedActions[index] === action) &&
    Number.isSafeInteger(body.minimumRetentionDays) && body.minimumRetentionDays >= 1 && body.minimumRetentionDays <= 36500 &&
    Number.isSafeInteger(body.notBefore) && Number.isSafeInteger(body.notAfter) && body.notAfter > body.notBefore;
}

export function signRetentionPolicy(body, privateKey) {
  if (privateKey?.type !== 'private' || privateKey.asymmetricKeyType !== 'ed25519') throw Error('Retention policy signer required');
  if (!validPolicyBody(body) || body.authorityKeyId !== retentionKeyId(privateKey)) {
    throw Error('Retention policy does not preserve financial and evidence records');
  }
  return {body, signature: sign(null, Buffer.from(JSON.stringify(body)), privateKey).toString('base64')};
}

export function createRetentionTrust(entries) {
  if (!Array.isArray(entries) || entries.length < 1 || entries.length > 32) throw Error('Invalid retention trust configuration');
  const authorities = new Map();
  for (const entry of entries) {
    const {publicKey, status, notBefore, notAfter, algorithm = 'Ed25519'} = entry ?? {};
    if (!['ACTIVE', 'REVOKED'].includes(status) || algorithm !== 'Ed25519') throw Error('Invalid retention trust configuration');
    let keyId;
    try {
      keyId = retentionKeyId(publicKey);
    } catch {
      throw Error('Invalid retention trust configuration');
    }
    if (authorities.has(keyId) || !Number.isSafeInteger(notBefore) || notBefore < 0 || !Number.isSafeInteger(notAfter) || notAfter <= notBefore) {
      throw Error('Invalid retention trust configuration');
    }
    authorities.set(keyId, {keyId, algorithm, publicKey, status, notBefore, notAfter});
  }
  const registry = {schemaVersion: 1, algorithm: 'Ed25519', get: keyId => authorities.get(keyId) ?? null};
  Object.defineProperty(registry, trustBrand, {value: true});
  return registry;
}

function requireTrust(registry) {
  if (!registry || registry[trustBrand] !== true || registry.algorithm !== 'Ed25519') throw Error('Invalid retention trust configuration');
  return registry;
}

export async function loadRetentionTrust(path) {
  const config = await readProtectedConfig(path);
  const keys = Object.keys(config).sort();
  if (config.schemaVersion !== 1 || config.algorithm !== 'Ed25519' || keys.join(',') !== 'algorithm,authorities,schemaVersion' || !Array.isArray(config.authorities)) {
    throw Error('Invalid retention trust configuration');
  }
  return createRetentionTrust(config.authorities.map(entry => {
    const entryKeys = entry && typeof entry === 'object' && !Array.isArray(entry) ? Object.keys(entry).sort() : [];
    if (entryKeys.join(',') !== 'notAfter,notBefore,publicKeyPem,status' || typeof entry.publicKeyPem !== 'string' ||
        entry.publicKeyPem.includes('PRIVATE') || entry.publicKeyPem.length > 4096) {
      throw Error('Invalid retention trust configuration');
    }
    let publicKey;
    try {
      publicKey = createPublicKey(entry.publicKeyPem);
    } catch {
      throw Error('Invalid retention trust configuration');
    }
    if (publicKey.asymmetricKeyType !== 'ed25519') throw Error('Invalid retention trust configuration');
    return {publicKey, status: entry.status, notBefore: entry.notBefore, notAfter: entry.notAfter, algorithm: 'Ed25519'};
  }));
}

export async function openRecoveryReplayJournal(path, {workspaceRoot} = {}) {
  if (typeof path !== 'string' || !isAbsolute(path)) throw Error('Absolute recovery replay journal required');
  canonicalRecoveryPath(path);
  if (typeof workspaceRoot !== 'string' || !isAbsolute(workspaceRoot) || await realpath(workspaceRoot) !== workspaceRoot) {
    throw Error('Canonical workspace root required for recovery replay journal');
  }
  await requireProtectedDatabase(path, workspaceRoot);
  const fileStat = (candidate, {rollbackSidecar = false} = {}) => {
    let stat = lstatSync(candidate, {bigint: true});
    const privateRegular = value => value.isFile() && (value.mode & 0o077n) === 0n && Number(value.uid) === process.getuid?.();
    // Another SQLite writer may commit and unlink its private rollback
    // journal after the pathname lookup but before the kernel stat completes.
    // Never accept that unlinked inode as current storage. Observe the path
    // again; ENOENT is handled by the sidecar caller, and any replacement
    // must independently satisfy the same private regular single-link check.
    // The main database, WAL/SHM, symlinks, hardlinks and public files are
    // deliberately not eligible for this bounded re-observation.
    if (rollbackSidecar && privateRegular(stat) && stat.nlink === 0n) {
      stat = lstatSync(candidate, {bigint: true});
    }
    if (!privateRegular(stat) || stat.nlink !== 1n) {
      throw Error('Private recovery replay journal file required');
    }
    return stat;
  };
  const checkSidecars = () => {
    for (const suffix of recoveryReplaySidecars) {
      try {
        fileStat(path + suffix, {rollbackSidecar: suffix === '-journal'});
        if (suffix !== '-journal') throw Error('Recovery replay journal must use rollback journaling');
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
      }
    }
  };
  checkSidecars();
  try {
    const created = await open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    await created.close();
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
  }
  const file = fileStat(path);
  const parent = dirname(path);
  const directory = lstatSync(parent, {bigint: true});
  const checkStorage = () => {
    const current = fileStat(path);
    const currentDirectory = lstatSync(parent, {bigint: true});
    if (current.dev !== file.dev || current.ino !== file.ino ||
        !currentDirectory.isDirectory() || Number(currentDirectory.uid) !== process.getuid?.() || (currentDirectory.mode & 0o077n) !== 0n ||
        currentDirectory.dev !== directory.dev || currentDirectory.ino !== directory.ino) {
      throw Error('Protected recovery replay journal changed');
    }
    checkSidecars();
  };
  checkStorage();
  const database = new DatabaseSync(path);
  const transaction = operation => {
    checkStorage();
    database.exec('BEGIN IMMEDIATE');
    try {
      const value = operation();
      checkStorage();
      database.exec('COMMIT');
      return value;
    } catch (error) {
      database.exec('ROLLBACK');
      throw error;
    }
  };
  let read;
  let insert;
  try {
    database.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=EXTRA; PRAGMA trusted_schema=OFF;');
    if (database.prepare('PRAGMA journal_mode').get().journal_mode !== 'delete') {
      throw Error('Recovery replay journal must use rollback journaling');
    }
    transaction(() => {
      const {application_id: applicationId} = database.prepare('PRAGMA application_id').get();
      const {user_version: version} = database.prepare('PRAGMA user_version').get();
      if (applicationId === recoveryReplayApplicationId && version === 1) return;
      if (applicationId !== 0 || version !== 0 || database.prepare('SELECT 1 FROM sqlite_schema LIMIT 1').get()) {
        throw Error('Dedicated recovery replay database required');
      }
      database.exec(`
        PRAGMA application_id=${recoveryReplayApplicationId};
        PRAGMA user_version=1;
        CREATE TABLE recovery_replay(
          receipt_id TEXT PRIMARY KEY NOT NULL,
          tenant_id TEXT NOT NULL,
          run_id TEXT NOT NULL,
          api_database TEXT NOT NULL,
          ledger_database TEXT NOT NULL,
          checkpoint_digest TEXT NOT NULL,
          snapshot_sha256 TEXT NOT NULL,
          recorded INTEGER NOT NULL
        ) STRICT;
      `);
    });
    const directoryHandle = await open(parent, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
    try {
      await directoryHandle.sync();
    } finally {
      await directoryHandle.close();
    }
    checkStorage();
    read = database.prepare(`
      SELECT tenant_id AS tenantId, run_id AS runId, api_database AS apiDatabase, ledger_database AS ledgerDatabase,
        checkpoint_digest AS checkpointDigest, snapshot_sha256 AS snapshotSha256
      FROM recovery_replay WHERE receipt_id=?
    `);
    insert = database.prepare('INSERT INTO recovery_replay VALUES (?,?,?,?,?,?,?,?)');
  } catch (error) {
    database.close();
    throw error;
  }
  let closed = false;
  const journal = {
    lookup(receiptId) {
      if (closed) throw Error('Durable recovery replay journal required');
      if (typeof receiptId !== 'string' || !receiptPattern.test(receiptId)) throw Error('Invalid recovery replay binding');
      checkStorage();
      return read.get(receiptId) ?? null;
    },
    remember({receiptId, tenantId, runId, apiDatabase, ledgerDatabase, checkpointDigest, snapshotSha256, recorded}) {
      if (closed) throw Error('Durable recovery replay journal required');
      if (typeof receiptId !== 'string' || !receiptPattern.test(receiptId) || typeof tenantId !== 'string' || !tenantPattern.test(tenantId) ||
          typeof runId !== 'string' || !runPattern.test(runId) || typeof apiDatabase !== 'string' || !isAbsolute(apiDatabase) ||
          typeof ledgerDatabase !== 'string' || !isAbsolute(ledgerDatabase) || typeof checkpointDigest !== 'string' ||
          !shaPattern.test(checkpointDigest) || typeof snapshotSha256 !== 'string' || !shaPattern.test(snapshotSha256) ||
          !Number.isSafeInteger(recorded) || recorded < 0) {
        throw Error('Invalid recovery replay binding');
      }
      return transaction(() => {
        const prior = read.get(receiptId);
        if (prior) {
          if (!sameReplayScope(prior, {tenantId, runId, apiDatabase, ledgerDatabase, checkpointDigest}) || prior.snapshotSha256 !== snapshotSha256) {
            throw Error('Duplicate restoration is refused');
          }
          return false;
        }
        insert.run(receiptId, tenantId, runId, apiDatabase, ledgerDatabase, checkpointDigest, snapshotSha256, recorded);
        return true;
      });
    },
    close() {
      if (closed) return;
      closed = true;
      database.close();
    }
  };
  replayJournals.set(journal, workspaceRoot);
  return Object.freeze(journal);
}

function sameReplayScope(prior, {tenantId, runId, apiDatabase, ledgerDatabase, checkpointDigest}) {
  return prior.tenantId === tenantId && prior.runId === runId && prior.apiDatabase === apiDatabase &&
    prior.ledgerDatabase === ledgerDatabase && prior.checkpointDigest === checkpointDigest;
}

function requireReplay(journal, workspaceRoot) {
  if (!replayJournals.has(journal) || replayJournals.get(journal) !== workspaceRoot) throw Error('Durable recovery replay journal required');
  return journal;
}

export function createSimulatedCheckpointCustody({privateKey} = {}) {
  if (privateKey?.type !== 'private' || privateKey.asymmetricKeyType !== 'ed25519') throw Error('Custody signer required');
  const publicKey = createPublicKey(privateKey);
  const keyId = retentionKeyId(publicKey);
  const receipts = new Map();
  const latest = new Map();
  let sequence = 0;
  const provider = {
    kind: 'SIMULATED_LOCAL_CUSTODY',
    hostedExternally: false,
    keyId,
    attest({tenantId, runId, sourceRevision, manifestSha256, reviewSha256, checkpoint, retentionPolicy, ledgerKeyId} = {}) {
      if (typeof tenantId !== 'string' || !tenantPattern.test(tenantId) || typeof runId !== 'string' || !runPattern.test(runId) ||
          typeof sourceRevision !== 'string' || !shaPattern.test(sourceRevision) || typeof manifestSha256 !== 'string' || !shaPattern.test(manifestSha256) ||
          typeof reviewSha256 !== 'string' || !shaPattern.test(reviewSha256) || !checkpoint?.body || typeof ledgerKeyId !== 'string' || !shaPattern.test(ledgerKeyId) ||
          !validPolicyBody(retentionPolicy?.body)) throw Error('Invalid simulated custody attestation');
      sequence += 1;
      const body = {
        schemaVersion: 1, provider: 'SIMULATED_LOCAL_CUSTODY', externalHosting: false, receiptId: randomUUID(), sequence,
        tenantId, runId, sourceRevision, manifestSha256, reviewSha256, ledgerKeyId,
        checkpointDigest: digest(checkpoint), checkpointCount: checkpoint.body.count, checkpointHead: checkpoint.body.head,
        retentionPolicyId: digest(retentionPolicy.body), keyId
      };
      const receipt = {body, signature: sign(null, Buffer.from(JSON.stringify(body)), privateKey).toString('base64')};
      receipts.set(body.receiptId, receipt);
      latest.set(tenantId + '\0' + runId, sequence);
      return receipt;
    },
    verify(receipt) {
      if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) throw Error('Missing simulated custody receipt');
      if (!authentic(receipt, publicKey) || receipt.body?.provider !== 'SIMULATED_LOCAL_CUSTODY' || receipt.body.externalHosting !== false || receipt.body.keyId !== keyId) {
        throw Error(typeof receipt.signature === 'string' && receipt.signature.length === 88 ? 'Custody receipt signature is not authentic' : 'Malformed custody signature');
      }
      const stored = receipts.get(receipt.body.receiptId);
      if (!stored || stored.signature !== receipt.signature || JSON.stringify(stored.body) !== JSON.stringify(receipt.body)) {
        throw Error('Missing simulated custody receipt');
      }
      if (stored.body.sequence !== latest.get(stored.body.tenantId + '\0' + stored.body.runId)) throw Error('Stale or rolled-back custody receipt');
      return stored.body;
    }
  };
  Object.defineProperty(provider, custodyBrand, {value: true});
  return provider;
}

function requireCustody(custody) {
  if (retainedCustodies.has(custody)) return custody;
  if (!custody || custody[custodyBrand] !== true || custody.kind !== 'SIMULATED_LOCAL_CUSTODY' || custody.hostedExternally !== false) {
    throw Error('Configured simulated custody provider required');
  }
  return custody;
}

// Publish an immutable local export. The returned digest must be retained
// separately by the operator to select the exact receipt after restart.
export async function retainLocalCheckpoint({path, workspaceRoot, checkpoint, receipt, custody} = {}) {
  canonicalRecoveryPath(path);
  const trusted = requireCustody(custody).verify(receipt);
  if (custody.kind !== 'SIMULATED_LOCAL_CUSTODY' || !checkpoint?.body ||
      trusted.checkpointDigest !== digest(checkpoint)) throw Error('Checkpoint does not match custody receipt');
  const envelope = {schemaVersion: 1, checkpoint, receipt};
  const serialized = JSON.stringify(envelope);
  const sha256 = digest(serialized);
  if (Buffer.byteLength(serialized) > 65536) throw Error('Retained custody record exceeds its budget');
  await requireProtectedDatabase(path, workspaceRoot);
  const directory = dirname(path);
  const temporary = join(directory, '.retained-checkpoint-' + randomUUID());
  const output = await open(temporary,
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try {
    await output.writeFile(serialized);
    await output.chmod(0o400);
    await output.sync();
    try {
      await link(temporary, path);
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      const prior = await readProtectedConfig(path);
      if (digest(prior) !== sha256) throw Error('Retained checkpoint conflicts with existing export');
    }
  } finally {
    try { await output.close(); } finally { await unlink(temporary); }
  }
  const dir = await open(directory, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try { await dir.sync(); } finally { await dir.close(); }
  return {schemaVersion: 1, sha256, scope: 'LOCAL_CUSTODY_EXPORT'};
}

export async function loadRetainedLocalCheckpoint({path, workspaceRoot, expectedSha256, custodyPublicKey} = {}) {
  canonicalRecoveryPath(path);
  if (typeof expectedSha256 !== 'string' || !shaPattern.test(expectedSha256) || custodyPublicKey?.type !== 'public') {
    throw Error('Protected checkpoint anchor and public custody key required');
  }
  const keyId = retentionKeyId(custodyPublicKey);
  await requireProtectedDatabase(path, workspaceRoot);
  const envelope = await readProtectedConfig(path);
  if (digest(envelope) !== expectedSha256 || envelope.schemaVersion !== 1) {
    throw Error('Retained checkpoint does not match its operator anchor');
  }
  const {receipt, checkpoint} = envelope;
  const body = receipt?.body;
  if (!authentic(receipt, custodyPublicKey) || body?.provider !== 'SIMULATED_LOCAL_CUSTODY' ||
      body.externalHosting !== false || body.keyId !== keyId || !checkpoint?.body ||
      body.checkpointDigest !== digest(checkpoint)) {
    throw Error('Retained checkpoint receipt is not authentic');
  }
  const retained = JSON.stringify(receipt);
  const custody = Object.freeze({
    kind: 'RETAINED_LOCAL_OPERATOR_PIN', keyId, hostedExternally: false,
    verify(candidate) {
      if (JSON.stringify(candidate) !== retained) throw Error('Retained custody receipt does not match');
      return structuredClone(body);
    }
  });
  retainedCustodies.add(custody);
  return {custody, checkpoint: structuredClone(checkpoint), receipt: structuredClone(receipt)};
}

export function beginRecoveryInspection(lockKey) {
  if (typeof lockKey !== 'string' || !lockKey.startsWith('/')) throw Error('Invalid interrupted recovery request');
  if (inflight.has(lockKey)) throw Error('Concurrent restoration is refused');
  inflight.add(lockKey);
  let released = false;
  return () => {
    if (released) return;
    released = true;
    inflight.delete(lockKey);
  };
}

function canonicalRecoveryPath(path) {
  const parts = typeof path === 'string' ? path.split('/') : [];
  if (parts[0] !== '' || parts.length < 2 || parts.slice(1).some(part => part === '' || part === '.' || part === '..') || path.includes('\0')) {
    throw Error('Interrupted recovery path is not canonical');
  }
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

const identity = stat => ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs', 'mode', 'nlink', 'uid'].map(key => stat[key]).join(':');

async function readExact(fd, size) {
  const bytes = Buffer.alloc(Number(size));
  let offset = 0;
  while (offset < bytes.length) {
    const {bytesRead} = await fd.read(bytes, offset, bytes.length - offset, offset);
    if (!bytesRead) throw Error('Interrupted recovery store changed during inspection');
    offset += bytesRead;
  }
  return bytes;
}

export async function readInactiveDatabase(path, workspaceRoot, read, {maxStoreBytes: limit = maxStoreBytes, afterByteRead, temporarySnapshot = false} = {}) {
  canonicalRecoveryPath(path);
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > maxStoreBytes) throw Error('Invalid interrupted recovery request');
  let current;
  try {
    current = await lstat(path);
  } catch (error) {
    if (error.code === 'ENOENT') throw Error('Partial restoration is refused');
    throw error;
  }
  if (current.isSymbolicLink()) throw Error('Symlink substitution is refused');
  await requireProtectedDatabase(path, workspaceRoot);
  await rejectLiveSidecars(path);
  const fd = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  let snapshot, scratch;
  try {
    const before = await fd.stat({bigint: true});
    if (!before.isFile() || before.nlink !== 1n || before.size < 1n || before.size > BigInt(limit)) {
      throw Error('Interrupted recovery store exceeds its byte budget');
    }
    const bytes = await readExact(fd, before.size);
    if (afterByteRead) await afterByteRead();
    const again = await fd.stat({bigint: true});
    let pathNow;
    try {
      pathNow = await lstat(path, {bigint: true});
    } catch {
      throw Error('Interrupted recovery store changed during inspection');
    }
    if (identity(before) !== identity(again) || identity(before) !== identity(pathNow)) {
      throw Error('Interrupted recovery store changed during inspection');
    }
    await rejectLiveSidecars(path);
    if (temporarySnapshot) {
      const tempRoot = '/dev/shm';
      if (await realpath(tempRoot) !== tempRoot || (await statfs(tempRoot, {bigint: true})).type !== 0x01021994n) {
        throw Error('Interrupted recovery snapshot requires canonical Linux tmpfs');
      }
      scratch = await mkdtemp(join(tempRoot, 'testlab-inactive-db-'));
    }
    snapshot = join(scratch ?? dirname(path), `.interrupted-read-${randomUUID()}.sqlite`);
    const output = await open(snapshot, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    try {
      let offset = 0;
      while (offset < bytes.length) {
        const {bytesWritten} = await output.write(bytes, offset, bytes.length - offset, offset);
        if (!bytesWritten) throw Error('Interrupted recovery store changed during inspection');
        offset += bytesWritten;
      }
      await output.sync();
    } finally {
      await output.close();
    }
    const databaseUri = pathToFileURL(snapshot);
    databaseUri.searchParams.set('immutable', '1');
    databaseUri.searchParams.set('mode', 'ro');
    let database;
    try {
      database = new DatabaseSync(databaseUri.href, {readOnly: true});
    } catch {
      throw Error('Interrupted recovery store could not be read');
    }
    try {
      database.exec('PRAGMA query_only=ON');
      const result = read(database, createHash('sha256').update(bytes).digest('hex'));
      await rejectLiveSidecars(path);
      if (identity(before) !== identity(await lstat(path, {bigint: true}))) {
        throw Error('Interrupted recovery store changed during inspection');
      }
      return result;
    } catch (error) {
      if (/^(Interrupted |Evidence |Use an inactive|Partial )/.test(error?.message ?? '')) throw error;
      throw Error('Interrupted recovery store could not be read');
    } finally {
      database.close();
    }
  } finally {
    await fd.close();
    if (scratch) await rm(scratch, {recursive: true, force: true});
    else if (snapshot) await rm(snapshot, {force: true});
  }
}

function hold(database, tenantId, runId) {
  const ready = ['api_execution_jobs', 'api_ownership', 'api_credit_jobs', 'api_credit_accounts'].every(name =>
    database.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name));
  if (!ready) return null;
  return database.prepare(`
    SELECT j.state AS executionState, c.state AS creditState, c.reserved, c.consumed, c.refunded,
      c.revision AS sourceRevision, a.held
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
    if (item?.body?.seq !== row.seq || item.body.runId !== row.run_id || digest(item) !== row.hash) {
      throw Error('Evidence checkpoint does not cover the interrupted execution');
    }
    return item;
  });
}

function authorizePolicy({policy, registry, ledgerKeyId, tenantId, now}) {
  if (!policy || typeof policy !== 'object' || Array.isArray(policy) || policy.publicKey || policy.retentionPublicKey) {
    throw Error('Retention policy does not preserve financial and evidence records');
  }
  if (!validPolicyBody(policy.body) || policy.body.tenantId !== tenantId) {
    throw Error('Retention policy does not preserve financial and evidence records');
  }
  if (policy.body.authorityKeyId === ledgerKeyId) throw Error('Retention policy must be signed independently of the evidence ledger');
  const authority = registry.get(policy.body.authorityKeyId);
  if (!authority) throw Error('Unknown retention authority');
  if (authority.algorithm !== 'Ed25519' || policy.body.algorithm !== 'Ed25519') throw Error('Invalid retention trust configuration');
  if (typeof policy.signature !== 'string' || policy.signature.length !== 88) throw Error('Malformed retention signature');
  if (!authentic(policy, authority.publicKey)) throw Error('Retention policy signature is not authentic');
  if (authority.status !== 'ACTIVE') throw Error('Revoked retention authority');
  if (now < authority.notBefore || now >= authority.notAfter || now < policy.body.notBefore || now >= policy.body.notAfter) {
    throw Error('Retention policy is expired or not yet valid');
  }
}

// Qualifies an inactive restoration. It never settles, releases, deletes or activates.
// Custody is simulated in-process storage, not an external hosted provider.
export async function qualifyInterruptedRecovery({
  tenantId, runId, manifestSha256, reviewSha256, workspaceRoot, apiDatabase, ledgerDatabase,
  checkpoint, ledgerPublicKey, retentionPolicy, retentionTrust, custodyReceipt, custody, replayJournal, now = Date.now(),
  maxStoreBytes: limit
} = {}) {
  const registry = requireTrust(retentionTrust);
  const provider = requireCustody(custody);
  const journal = requireReplay(replayJournal, workspaceRoot);
  if (typeof tenantId !== 'string' || !tenantPattern.test(tenantId) || typeof runId !== 'string' || !runPattern.test(runId) ||
      typeof manifestSha256 !== 'string' || !shaPattern.test(manifestSha256) || typeof reviewSha256 !== 'string' || !shaPattern.test(reviewSha256) ||
      !checkpoint || typeof checkpoint !== 'object' || Array.isArray(checkpoint) || !Number.isSafeInteger(now)) {
    throw Error('Invalid interrupted recovery request');
  }
  let ledgerKeyId;
  try {
    ledgerKeyId = retentionKeyId(ledgerPublicKey);
  } catch {
    throw Error('Invalid interrupted recovery request');
  }
  const release = beginRecoveryInspection(apiDatabase);
  try {
    authorizePolicy({policy: retentionPolicy, registry, ledgerKeyId, tenantId, now});
    if (retainedCustodies.has(provider) &&
        (provider.keyId === ledgerKeyId || provider.keyId === retentionPolicy.body.authorityKeyId)) {
      throw Error('Distinct retained custody signer required');
    }
    const trusted = provider.verify(custodyReceipt);
    const checkpointDigest = digest(checkpoint);
    if (trusted.tenantId !== tenantId || trusted.runId !== runId) throw Error('Cross-tenant checkpoint is refused');
    if (trusted.manifestSha256 !== manifestSha256 || trusted.reviewSha256 !== reviewSha256 || trusted.ledgerKeyId !== ledgerKeyId ||
        trusted.retentionPolicyId !== digest(retentionPolicy.body) || trusted.checkpointDigest !== checkpointDigest) {
      throw Error('Custody receipt does not match the interrupted execution');
    }
    const replayScope = {tenantId, runId, apiDatabase, ledgerDatabase, checkpointDigest};
    const prior = journal.lookup(trusted.receiptId);
    if (prior && !sameReplayScope(prior, replayScope)) {
      throw Error('Duplicate restoration is refused');
    }
    const {usage, apiSha256} = await readInactiveDatabase(apiDatabase, workspaceRoot,
      (database, apiSha256) => ({usage: hold(database, tenantId, runId), apiSha256}), {maxStoreBytes: limit});
    if (!usage || usage.executionState !== 'NEEDS_RECONCILIATION' || usage.creditState !== 'RECONCILIATION' ||
        !Number.isSafeInteger(usage.reserved) || usage.reserved < 1 || usage.reserved > maximumGuestMilliseconds ||
        usage.consumed !== 0 || usage.refunded !== 0 || !Number.isSafeInteger(usage.held) || usage.held < usage.reserved ||
        usage.sourceRevision !== trusted.sourceRevision) {
      throw Error('Interrupted execution hold was released or is uncertain');
    }
    const {records, ledgerSha256} = await readInactiveDatabase(ledgerDatabase, workspaceRoot,
      (database, ledgerSha256) => ({records: ledgerRecords(database), ledgerSha256}), {maxStoreBytes: limit});
    const covered = records.find(item => item.body.runId === runId);
    const verified = verifyEvidenceLedger({records, publicKey: ledgerPublicKey, checkpoint});
    if (!covered || !verified.valid || !verified.checkpointVerified || covered.body.seq > checkpoint.body?.count ||
        checkpoint.body?.keyId !== ledgerKeyId || trusted.checkpointCount < covered.body.seq) {
      throw Error('Evidence checkpoint does not cover the interrupted execution');
    }
    if (covered.body.manifestSha256 !== manifestSha256 || covered.body.reviewSha256 !== reviewSha256) {
      throw Error('Evidence digest does not match the retained ledger record');
    }
    const snapshotSha256 = digest({apiSha256, ledgerSha256});
    journal.remember({receiptId: trusted.receiptId, ...replayScope, snapshotSha256, recorded: now});
    return {
      schemaVersion: 1,
      mode: 'INACTIVE_INTERRUPTED_RECOVERY',
      activationAuthorized: false,
      deletionAuthorized: false,
      custody: retainedCustodies.has(provider) ? 'RETAINED_LOCAL_OPERATOR_PIN' : 'SIMULATED_LOCAL_NOT_EXTERNAL',
      replay: 'DURABLE_LOCAL_JOURNAL',
      snapshotSha256,
      tenantId,
      runId,
      sourceRevision: usage.sourceRevision,
      executionState: usage.executionState,
      creditState: usage.creditState,
      heldUnits: usage.reserved,
      accountHeld: usage.held,
      ledgerSequence: covered.body.seq,
      manifestSha256,
      reviewSha256,
      retention: {
        authorityKeyId: retentionPolicy.body.authorityKeyId,
        financialRecords: 'RETAIN',
        evidenceRecords: 'RETAIN',
        permittedActions: [...permittedActions],
        minimumRetentionDays: retentionPolicy.body.minimumRetentionDays
      }
    };
  } finally {
    release();
  }
}
