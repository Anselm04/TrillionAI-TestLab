import {AccessError, requirePermission} from './api-access.js';
import {inspectFormalEvidence,normalizeFormalAssuranceScope} from './formal-evidence.js';
import {normalizeProjectExecutionScope} from './project-execution-scope.js';
import {formalDigest, normalizeFormalModel} from './formal-model.js';
import {readProtectedConfig, requireProtectedDatabase} from './protected-config.js';
import {loadServiceKey} from './service-keys.js';

const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const sha = /^[a-f0-9]{64}$/;
const matches = (value, pattern) => typeof value === 'string' && pattern.test(value);

async function loadFormalTrustRoot(path, workspaceRoot) {
  await requireProtectedDatabase(path, workspaceRoot);
  return loadServiceKey(path, {protectedFile: true});
}

export async function openFormalResultsCatalog({path, workspaceRoot} = {}) {
  await requireProtectedDatabase(path, workspaceRoot);
  const {version, entries} = await readProtectedConfig(path);
  if (version !== 1 || !Array.isArray(entries) || !entries.length || entries.length > 200) {
    throw Error('Invalid protected formal result catalog');
  }
  const records = new Map();
  for (const entry of entries) {
    const {scope, project, model, evidenceFile} = entry ?? {};
    if (!matches(scope?.runId, uuid) || !matches(scope.tenantId, id) || !matches(scope.solverSha256, sha) ||
        !matches(project, id) || records.has(scope.runId)) throw Error('Invalid formal result registration');
    const assurance=normalizeFormalAssuranceScope(scope.assurance);
    if(assurance&&assurance.projectId!==project)throw Error('Formal catalog project differs from signed assurance scope');
    const registered = normalizeFormalModel(model);
    await requireProtectedDatabase(evidenceFile, workspaceRoot);
    const [workerPublicKey, reviewerPublicKey] = await Promise.all([
      loadFormalTrustRoot(entry.workerPublicKey, workspaceRoot),
      loadFormalTrustRoot(entry.reviewerPublicKey, workspaceRoot)
    ]);
    if (workerPublicKey.equals(reviewerPublicKey)) throw Error('Distinct formal worker and reviewer trust roots required');
    records.set(scope.runId, {scope, project, model, registered, evidenceFile, workerPublicKey, reviewerPublicKey,assurance});
  }
  async function read(record){
    try {
      const bundle = await readProtectedConfig(record.evidenceFile);
      const evidence = inspectFormalEvidence({...record, bundle});
      if (!evidence) throw Error('Invalid formal signature');
      const {report, review, status} = evidence;
      return {
        schemaVersion: 1, runId:record.scope.runId, modelId: record.registered.id, revisionSha256: record.registered.revisionSha256,
        modelSha256: report.modelSha256, evidenceSha256: formalDigest(bundle),
        requirementIds: [...record.registered.requirements],
        bound: {transitions: record.registered.steps, booleanVariables: record.registered.variables.length},
        review, status, assumptions: report.assumptions, tool: report.tool,
        ...(record.assurance?{assurance:{...record.assurance}}:{}),
        ...(report.implementation ? {implementation: report.implementation} : {}),
        ...(status === 'DISPROVEN_WITH_COUNTEREXAMPLE' ? {counterexample: report.counterexample} : {})
      };
    } catch {
      throw new AccessError(503, 'FORMAL_EVIDENCE_UNAVAILABLE');
    }
  }
  return Object.freeze({
    async get(principal, runId) {
      requirePermission(principal, 'runs:read');
      const record = records.get(runId);
      if (!record || principal.local || principal.tenantId !== record.scope.tenantId ||
          !principal.projects?.includes(record.project)) return null;
      return read(record);
    },
    // Scope mismatch is checked *before* opening the private evidence file.
    // Having permission to both projects is not permission to use one
    // project's evidence for a different project's approved property.
    async getForComponent(principal,runId,{scope,componentId,propertyId,revisionSha256,cycleSha256}={}){
      const projectScope=normalizeProjectExecutionScope(scope);
      const expected=normalizeFormalAssuranceScope({projectId:projectScope?.projectId,componentId,cycleSha256});
      if(!projectScope||!matches(revisionSha256,sha)||typeof propertyId!=='string')throw Error('Invalid formal component scope');
      if(principal?.local!==false||principal.tenantId!==projectScope.tenantId||
         !Array.isArray(principal.projects)||!principal.projects.includes(projectScope.projectId))
        throw new AccessError(403,'ACCESS_DENIED');
      requirePermission(principal,'runs:read',projectScope.projectId);
      const record=records.get(runId);
      if(!record||record.scope.tenantId!==projectScope.tenantId||record.project!==projectScope.projectId||
         !record.assurance||JSON.stringify(record.assurance)!==JSON.stringify(expected)||
         record.registered.revisionSha256!==revisionSha256||!record.registered.requirements.includes(propertyId))return null;
      return read(record);
    },
  });
}
