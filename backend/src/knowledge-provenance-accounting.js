const id = /^[A-Za-z0-9._:-]{1,128}$/;
const digest = /^[a-f0-9]{64}$/;
function record(value, fields) {
  return value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).sort().join() === fields;
}
// Classify one supplied knowledge retrieval. This does not store, retrieve or delete knowledge.
export function assessKnowledgeRetrieval(recordFact, retrieval) {
  if (!record(recordFact, ['deleted', 'id', 'poisoned', 'revision', 'sourceDigest', 'tenant'].join()) || !record(retrieval, ['isolated', 'reproduced', 'revision', 'sourceDigest', 'tenant'].join()) || typeof recordFact.id !== 'string' || !id.test(recordFact.id) || ![recordFact.tenant, retrieval.tenant].every(value => typeof value === 'string' && id.test(value)) || ![recordFact.sourceDigest, recordFact.revision, retrieval.sourceDigest, retrieval.revision].every(value => typeof value === 'string' && digest.test(value)) || typeof recordFact.deleted !== 'boolean' || typeof recordFact.poisoned !== 'boolean' || typeof retrieval.isolated !== 'boolean' || typeof retrieval.reproduced !== 'boolean') throw new Error('Invalid knowledge observation');
  const reason = recordFact.deleted ? 'DELETED' : recordFact.poisoned ? 'POISONED' : retrieval.tenant !== recordFact.tenant ? 'TENANT_MISMATCH' : retrieval.sourceDigest !== recordFact.sourceDigest ? 'PROVENANCE_MISMATCH' : retrieval.revision !== recordFact.revision ? 'REVISION_MISMATCH' : !retrieval.isolated ? 'NOT_ISOLATED' : !retrieval.reproduced ? 'NOT_REPRODUCED' : 'RETAINED';
  return {schemaVersion: 1, scope: 'Supplied knowledge retrieval only', recordId: recordFact.id, status: reason === 'RETAINED' ? 'RETAINED' : 'REJECTED', reason, productionReady: false, deploymentAuthorized: false};
}
