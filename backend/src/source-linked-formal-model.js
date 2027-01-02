import {DatabaseSync} from 'node:sqlite';
import {isAbsolute} from 'node:path';
import {randomUUID} from 'node:crypto';
import {formalDigest, normalizeFormalModel} from './formal-model.js';
import {inspectFormalEvidence} from './formal-evidence.js';
import {analyzeSubmittedDependencies,compareSubmittedDependencyImpact} from './submitted-dependency-impact.js';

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
      ON source_formal_links(model_id, source_kind, tenant, record_id, revision_sha256) WHERE status='INVALIDATED';
    CREATE TABLE IF NOT EXISTS source_formal_dependency_manifests(
      link_id TEXT PRIMARY KEY, analysis_sha256 TEXT NOT NULL,
      roots_json TEXT NOT NULL, manifest_sha256 TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS source_formal_current_revision
      ON source_formal_links(source_kind, tenant, record_id, revision_sha256) WHERE status='CURRENT';
    CREATE TABLE IF NOT EXISTS source_formal_retired_revisions(
      source_kind TEXT NOT NULL, tenant TEXT NOT NULL, record_id TEXT NOT NULL,
      revision_sha256 TEXT NOT NULL, replacement_sha256 TEXT NOT NULL, impact_sha256 TEXT NOT NULL,
      PRIMARY KEY(source_kind,tenant,record_id,revision_sha256));`);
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
  const manifest = database.prepare(`SELECT analysis_sha256 AS analysisSha256, roots_json AS rootsJson,
    manifest_sha256 AS manifestSha256 FROM source_formal_dependency_manifests WHERE link_id=?`);
  const insertManifest = database.prepare('INSERT INTO source_formal_dependency_manifests VALUES (?,?,?,?)');
  const revisionLinks = database.prepare(`SELECT id, model_id AS modelId FROM source_formal_links
    WHERE source_kind=? AND tenant=? AND record_id=? AND revision_sha256=? AND status='CURRENT'
    ORDER BY model_id LIMIT 257`);
  const retiredRevision=database.prepare(`SELECT replacement_sha256 AS replacementSha256, impact_sha256 AS impactSha256
    FROM source_formal_retired_revisions WHERE source_kind=? AND tenant=? AND record_id=? AND revision_sha256=?`);
  const retireRevision=database.prepare('INSERT INTO source_formal_retired_revisions VALUES (?,?,?,?,?,?)');
  const sourceKeys=recorded=>[recorded.kind,recorded.tenantId,recorded.recordId,recorded.revisionSha256];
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
    if(retiredRevision.get(...sourceKeys(recorded)))return view('INVALIDATED','SOURCE_REVISION_RETIRED',false);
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
        if(retiredRevision.get(...sourceKeys(recorded)))return view('INVALIDATED','SOURCE_REVISION_RETIRED',false);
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
    // Trusted coordinator enrollment, never a submitted-client authorization.
    // Bind a proof's explicitly declared dependency roots to the actual
    // analysis of its exact source revision. This is advisory and cannot
    // establish completeness of the proof assumptions or authorize reuse.
    bindDependencyRoots(model, source, {snapshot, roots} = {}) {
      const {registered, modelSha256} = bound(model);
      const recorded = sourceOf(source);
      if (registered.revisionSha256 !== recorded.revisionSha256 ||
          snapshot?.revisionSha256 !== recorded.revisionSha256) throw Error('Dependency revision mismatch');
      if (!Array.isArray(roots) || roots.length < 1 || roots.length > 32 ||
          new Set(roots).size !== roots.length || roots.some(path => typeof path !== 'string')) {
        throw Error('Bounded unique proof dependency roots required');
      }
      const analysis = analyzeSubmittedDependencies(structuredClone(snapshot));
      const paths = new Set(analysis.rows.map(row => row.path));
      if (roots.some(path => !paths.has(path))) throw Error('Proof dependency root not in analyzed inventory');
      const canonical = [...roots].sort(), analysisSha256 = formalDigest(analysis);
      const manifestSha256 = formalDigest({revisionSha256: recorded.revisionSha256, roots: canonical, analysisSha256});
      return transaction(() => {
        const row = current.get(...keys(registered, recorded));
        if (!row || row.modelSha256 !== modelSha256 || row.revisionSha256 !== recorded.revisionSha256) {
          throw Error('Exact current formal source link required');
        }
        const existing = manifest.get(row.id);
        if (existing && (existing.manifestSha256 !== manifestSha256 || existing.rootsJson !== JSON.stringify(canonical) ||
            existing.analysisSha256 !== analysisSha256)) throw Error('Proof dependency manifest changed');
        if (!existing) insertManifest.run(row.id, analysisSha256, JSON.stringify(canonical), manifestSha256);
        return {status:'BOUND', manifestSha256, analysisSha256, roots:canonical, cacheReuseAuthorized:false};
      });
    },
    // Derive actual reverse impact from immutable before/after inventories;
    // do not trust a caller-provided list of changed files. Every old-revision
    // link is invalidated, even when its declared roots are unaffected. An
    // unaffected result prioritizes re-linking; it is not new-revision proof.
    invalidateDependencyRevision({source, before, after} = {}) {
      const recorded=sourceOf(source);
      if (before?.revisionSha256 !== recorded.revisionSha256 ||
          typeof after?.revisionSha256 !== 'string' || !sha.test(after.revisionSha256) ||
          after.revisionSha256 === recorded.revisionSha256) throw Error('Dependency revision mismatch');
      const prior=structuredClone(before), next=structuredClone(after);
      const analysisSha256=formalDigest(analyzeSubmittedDependencies(prior));
      const impact=compareSubmittedDependencyImpact(prior,next);
      const changes=new Set([...impact.changed,...impact.recheck,...impact.removed]);
      return transaction(()=>{
        const identity=sourceKeys(recorded);
        const impactSha256=formalDigest(impact),retired=retiredRevision.get(...identity);
        if(retired&&(retired.replacementSha256!==next.revisionSha256||retired.impactSha256!==impactSha256)) {
          throw Error('Conflicting dependency revision transition');
        }
        const rows=revisionLinks.all(...identity);
        if(rows.length>256)throw Error('Formal dependency invalidation budget exceeded');
        if(!retired)retireRevision.run(...identity,next.revisionSha256,impactSha256);
        const affected=[],relinkRequired=[],unresolved=[];
        for(const row of rows){
          const enrolled=manifest.get(row.id);
          let roots=null;
          if(enrolled && enrolled.analysisSha256===analysisSha256){
            try{
              const parsed=JSON.parse(enrolled.rootsJson);
              if(Array.isArray(parsed)&&parsed.length>0&&parsed.length<=32&&
                 formalDigest({revisionSha256:recorded.revisionSha256,roots:parsed,analysisSha256})===enrolled.manifestSha256)roots=parsed;
            }catch{/* changed/malformed manifest has no reusable claim */}
          }
          if(impact.status!=='DECLARED_IMPACT_RECORDED'||!roots)unresolved.push(row.modelId);
          else if(roots.some(path=>changes.has(path)))affected.push(row.modelId);
          else relinkRequired.push(row.modelId);
          invalidate.run(row.id);
        }
        return {status:rows.length?'OLD_REVISION_INVALIDATED':'NO_CURRENT_OLD_LINKS',beforeRevisionSha256:recorded.revisionSha256,
          afterRevisionSha256:next.revisionSha256,affected,relinkRequired,unresolved,impactSha256,
          evidenceCurrent:false,cacheReuseAuthorized:false,sourceProved:false};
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
