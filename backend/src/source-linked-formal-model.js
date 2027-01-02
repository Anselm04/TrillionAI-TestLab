import {DatabaseSync} from 'node:sqlite';
import {isAbsolute} from 'node:path';
import {randomUUID} from 'node:crypto';
import {formalDigest, normalizeFormalModel} from './formal-model.js';
import {inspectFormalEvidence} from './formal-evidence.js';

const sha = /^[a-f0-9]{64}$/;
const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const kinds = new Set(['submission', 'hcie']);

function sourceOf(source) {
  if (!kinds.has(source?.kind) || typeof source.tenantId !== 'string' || !id.test(source.tenantId) ||
      typeof source.recordId !== 'string' || !id.test(source.recordId) ||
      typeof source.revisionSha256 !== 'string' || !sha.test(source.revisionSha256)) {
    throw Error('Recorded source revision required');
  }
  return {kind: source.kind, tenantId: source.tenantId, recordId: source.recordId, revisionSha256: source.revisionSha256};
}

function view(status, reason, evidenceCurrent) {
  return {schemaVersion: 1, status, reason, evidenceCurrent, implementationLinked: false, sourceProved: false};
}

export function openSourceLinkedModels(path) {
  if (typeof path !== 'string' || !isAbsolute(path)) throw Error('Absolute source-link database required');
  const database = new DatabaseSync(path);
  database.exec(`PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
    CREATE TABLE IF NOT EXISTS source_formal_links(
      id TEXT PRIMARY KEY, model_id TEXT NOT NULL, model_sha256 TEXT NOT NULL,
      source_kind TEXT NOT NULL, tenant TEXT NOT NULL, record_id TEXT NOT NULL,
      revision_sha256 TEXT NOT NULL, status TEXT NOT NULL, linked INTEGER NOT NULL,
      CHECK(status IN ('CURRENT','INVALIDATED')));
    CREATE UNIQUE INDEX IF NOT EXISTS source_formal_link_current
      ON source_formal_links(model_id, source_kind, tenant, record_id) WHERE status='CURRENT';
    CREATE INDEX IF NOT EXISTS source_formal_link_history
      ON source_formal_links(model_id, source_kind, tenant, record_id, model_sha256) WHERE status='INVALIDATED';
    CREATE INDEX IF NOT EXISTS source_formal_source_history
      ON source_formal_links(model_id, source_kind, tenant, record_id, revision_sha256) WHERE status='INVALIDATED';`);
  const current = database.prepare(`SELECT id, model_sha256 AS modelSha256, revision_sha256 AS revisionSha256
    FROM source_formal_links WHERE model_id=? AND source_kind=? AND tenant=? AND record_id=? AND status='CURRENT'`);
  const superseded = database.prepare(`SELECT 1 FROM source_formal_links
    WHERE model_id=? AND source_kind=? AND tenant=? AND record_id=? AND model_sha256=?
      AND status='INVALIDATED' LIMIT 1`);
  const historicalSource = database.prepare(`SELECT 1 FROM source_formal_links
    WHERE model_id=? AND source_kind=? AND tenant=? AND record_id=? AND revision_sha256=?
      AND status='INVALIDATED' LIMIT 1`);
  const invalidate = database.prepare("UPDATE source_formal_links SET status='INVALIDATED' WHERE id=? AND status='CURRENT'");
  const insert = database.prepare('INSERT INTO source_formal_links VALUES (?,?,?,?,?,?,?,?,?)');
  function bound(model) {
    const registered = normalizeFormalModel(model);
    return {registered, modelSha256: formalDigest(registered)};
  }
  function transaction(operation) {
    database.exec('BEGIN IMMEDIATE');
    try {
      const value = operation();
      database.exec('COMMIT');
      return value;
    } catch (error) {
      try { database.exec('ROLLBACK'); } catch { /* already closed */ }
      throw error;
    }
  }
  function keys(registered, recorded) {
    return [registered.id, recorded.kind, recorded.tenantId, recorded.recordId];
  }
  function assessCurrent(registered, modelSha256, recorded, evidence) {
    const binding = keys(registered, recorded);
    const existing = current.get(...binding);
    if (!existing) return view('NOT_LINKED', 'NO_SOURCE_LINK', false);
    const sameSource = existing.revisionSha256 === recorded.revisionSha256;
    const sameModel = existing.modelSha256 === modelSha256;
    if (sameSource && registered.revisionSha256 !== recorded.revisionSha256) {
      return view('INVALIDATED', 'MODEL_REVISION_MISMATCH', false);
    }
    if (!sameSource || !sameModel) {
      // Historical reads cannot invalidate the replacement. An unknown changed
      // authoritative input still invalidates the current binding.
      if (!sameModel && superseded.get(...binding, modelSha256)) {
        return view('INVALIDATED', 'SUPERSEDED_MODEL_LINK', false);
      }
      if (!sameSource && historicalSource.get(...binding, recorded.revisionSha256)) {
        return view('INVALIDATED', 'SUPERSEDED_SOURCE_LINK', false);
      }
      invalidate.run(existing.id);
      return view('INVALIDATED', sameSource ? 'MODEL_DIGEST_CHANGED' : 'SOURCE_DIGEST_CHANGED', false);
    }
    // Legacy callers can compare digest metadata; this does not authenticate an
    // observation. Use assessVerified for independent signed evidence.
    const evidenceCurrent = Boolean(evidence) && evidence.modelSha256 === modelSha256 &&
      evidence.revisionSha256 === recorded.revisionSha256 && evidence.modelId === registered.id;
    return view('CURRENT', 'MODEL_BOUND_TO_SOURCE_REVISION', evidenceCurrent);
  }
  return {
    link(model, source) {
      const {registered, modelSha256} = bound(model);
      const recorded = sourceOf(source);
      if (registered.revisionSha256 !== recorded.revisionSha256) throw Error('Model revision does not match the recorded source');
      return transaction(() => {
        const binding = keys(registered, recorded);
        const existing = current.get(...binding);
        if (existing?.modelSha256 === modelSha256 && existing.revisionSha256 === recorded.revisionSha256) {
          return view('CURRENT', 'MODEL_BOUND_TO_SOURCE_REVISION', false);
        }
        if (superseded.get(...binding, modelSha256)) return view('INVALIDATED', 'SUPERSEDED_MODEL_LINK', false);
        if (existing && existing.revisionSha256 !== recorded.revisionSha256 && historicalSource.get(...binding, recorded.revisionSha256)) {
          return view('INVALIDATED', 'SUPERSEDED_SOURCE_LINK', false);
        }
        if (existing) invalidate.run(existing.id);
        insert.run(randomUUID(), registered.id, modelSha256, recorded.kind, recorded.tenantId, recorded.recordId,
          recorded.revisionSha256, 'CURRENT', Date.now());
        return view('CURRENT', 'MODEL_BOUND_TO_SOURCE_REVISION', false);
      });
    },
    assess(model, source, evidence = null) {
      const {registered, modelSha256} = bound(model);
      const recorded = sourceOf(source);
      return transaction(() => assessCurrent(registered, modelSha256, recorded, evidence));
    },
    // Trusted coordinator enrollment only: keys and run scope must come from
    // the protected authority, rather than a submitted source or client.
    assessVerified(model, source, enrollment = {}) {
      const input = structuredClone(model);
      const {registered, modelSha256} = bound(input);
      const recorded = sourceOf(source);
      return transaction(() => {
        const currentLink = assessCurrent(registered, modelSha256, recorded, null);
        const unverified = {...currentLink, evidenceReview: null, formalStatus: null, evidenceSha256: null};
        if (currentLink.status !== 'CURRENT' || enrollment?.scope?.tenantId !== recorded.tenantId) return unverified;
        const {scope, bundle, workerPublicKey, reviewerPublicKey} = enrollment;
        const checked = inspectFormalEvidence({model:input, scope, bundle, workerPublicKey, reviewerPublicKey});
        if (!checked || checked.review !== 'INDEPENDENTLY_REPRODUCED') return unverified;
        return {...currentLink, evidenceCurrent:true, evidenceReview:checked.review,
          formalStatus:checked.status, evidenceSha256:formalDigest(bundle)};
      });
    },
    close() { database.close(); }
  };
}
