import {createHash, createPublicKey, randomUUID, sign, verify} from 'node:crypto';
import {constants} from 'node:fs';
import {chmod, lstat, open, rm} from 'node:fs/promises';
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
const replayBrand = Symbol('testlab.recoveryReplay');
const inflight = new Set();
const receiptPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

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

export async function openRecoveryReplayJournal(path) {
  if (typeof path !== 'string' || !isAbsolute(path)) throw Error('Absolute recovery replay journal required');
  const database = new DatabaseSync(path);
  await chmod(path, 0o600);
  database.exec(`
    CREATE TABLE IF NOT EXISTS recovery_replay(
      receipt_id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      run_id TEXT NOT NULL,
      api_database TEXT NOT NULL,
      checkpoint_digest TEXT NOT NULL,
      recorded INTEGER NOT NULL
    );
  `);
  const read = database.prepare('SELECT tenant_id, run_id, api_database, checkpoint_digest FROM recovery_replay WHERE receipt_id=?');
  const insert = database.prepare('INSERT INTO recovery_replay(receipt_id, tenant_id, run_id, api_database, checkpoint_digest, recorded) VALUES (?,?,?,?,?,?)');
  const transaction = operation => {
    database.exec('BEGIN IMMEDIATE');
    try {
      const value = operation();
      database.exec('COMMIT');
      return value;
    } catch (error) {
      database.exec('ROLLBACK');
      throw error;
    }
  };
  let closed = false;
  const journal = {
    lookup(receiptId) {
      if (closed) throw Error('Durable recovery replay journal required');
      if (typeof receiptId !== 'string' || !receiptPattern.test(receiptId)) throw Error('Invalid recovery replay binding');
      const row = read.get(receiptId);
      return row ? {tenantId: row.tenant_id, runId: row.run_id, apiDatabase: row.api_database, checkpointDigest: row.checkpoint_digest} : null;
    },
    remember({receiptId, tenantId, runId, apiDatabase, checkpointDigest, recorded}) {
      if (closed) throw Error('Durable recovery replay journal required');
      if (typeof receiptId !== 'string' || !receiptPattern.test(receiptId) || typeof tenantId !== 'string' || !tenantPattern.test(tenantId) ||
          typeof runId !== 'string' || !runPattern.test(runId) || typeof apiDatabase !== 'string' || !isAbsolute(apiDatabase) ||
          typeof checkpointDigest !== 'string' || !shaPattern.test(checkpointDigest) || !Number.isSafeInteger(recorded) || recorded < 0) {
        throw Error('Invalid recovery replay binding');
      }
      return transaction(() => {
        const prior = read.get(receiptId);
        if (prior) {
          if (prior.tenant_id !== tenantId || prior.run_id !== runId || prior.api_database !== apiDatabase || prior.checkpoint_digest !== checkpointDigest) {
            throw Error('Duplicate restoration is refused');
          }
          return false;
        }
        insert.run(receiptId, tenantId, runId, apiDatabase, checkpointDigest, recorded);
        return true;
      });
    },
    close() {
      if (closed) return;
      closed = true;
      database.close();
    }
  };
  Object.defineProperty(journal, replayBrand, {value: true});
  return journal;
}

function requireReplay(journal) {
  if (!journal || journal[replayBrand] !== true) throw Error('Durable recovery replay journal required');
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
  if (!custody || custody[custodyBrand] !== true || custody.kind !== 'SIMULATED_LOCAL_CUSTODY' || custody.hostedExternally !== false) {
    throw Error('Configured simulated custody provider required');
  }
  return custody;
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

export async function readInactiveDatabase(path, workspaceRoot, read, {maxStoreBytes: limit = maxStoreBytes, afterByteRead} = {}) {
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
  let snapshot;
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
    snapshot = join(dirname(path), `.interrupted-read-${randomUUID()}.sqlite`);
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
      return read(database);
    } catch (error) {
      if (/^(Interrupted |Evidence |Use an inactive|Partial )/.test(error?.message ?? '')) throw error;
      throw Error('Interrupted recovery store could not be read');
    } finally {
      database.close();
    }
  } finally {
    await fd.close();
    if (snapshot) await rm(snapshot, {force: true});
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
  const journal = requireReplay(replayJournal);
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
    const trusted = provider.verify(custodyReceipt);
    const checkpointDigest = digest(checkpoint);
    if (trusted.tenantId !== tenantId || trusted.runId !== runId) throw Error('Cross-tenant checkpoint is refused');
    if (trusted.manifestSha256 !== manifestSha256 || trusted.reviewSha256 !== reviewSha256 || trusted.ledgerKeyId !== ledgerKeyId ||
        trusted.retentionPolicyId !== digest(retentionPolicy.body) || trusted.checkpointDigest !== checkpointDigest) {
      throw Error('Custody receipt does not match the interrupted execution');
    }
    const prior = journal.lookup(trusted.receiptId);
    if (prior && (prior.tenantId !== tenantId || prior.runId !== runId || prior.apiDatabase !== apiDatabase || prior.checkpointDigest !== checkpointDigest)) {
      throw Error('Duplicate restoration is refused');
    }
    const usage = await readInactiveDatabase(apiDatabase, workspaceRoot, database => hold(database, tenantId, runId), {maxStoreBytes: limit});
    if (!usage || usage.executionState !== 'NEEDS_RECONCILIATION' || usage.creditState !== 'RECONCILIATION' ||
        !Number.isSafeInteger(usage.reserved) || usage.reserved < 1 || usage.reserved > maximumGuestMilliseconds ||
        usage.consumed !== 0 || usage.refunded !== 0 || !Number.isSafeInteger(usage.held) || usage.held < usage.reserved ||
        usage.sourceRevision !== trusted.sourceRevision) {
      throw Error('Interrupted execution hold was released or is uncertain');
    }
    const records = await readInactiveDatabase(ledgerDatabase, workspaceRoot, ledgerRecords, {maxStoreBytes: limit});
    const covered = records.find(item => item.body.runId === runId);
    const verified = verifyEvidenceLedger({records, publicKey: ledgerPublicKey, checkpoint});
    if (!covered || !verified.valid || !verified.checkpointVerified || covered.body.seq > checkpoint.body?.count ||
        checkpoint.body?.keyId !== ledgerKeyId || trusted.checkpointCount < covered.body.seq) {
      throw Error('Evidence checkpoint does not cover the interrupted execution');
    }
    if (covered.body.manifestSha256 !== manifestSha256 || covered.body.reviewSha256 !== reviewSha256) {
      throw Error('Evidence digest does not match the retained ledger record');
    }
    journal.remember({receiptId: trusted.receiptId, tenantId, runId, apiDatabase, checkpointDigest, recorded: now});
    return {
      schemaVersion: 1,
      mode: 'INACTIVE_INTERRUPTED_RECOVERY',
      activationAuthorized: false,
      deletionAuthorized: false,
      custody: 'SIMULATED_LOCAL_NOT_EXTERNAL',
      replay: 'DURABLE_LOCAL_JOURNAL',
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
