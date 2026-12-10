const id = /^[A-Za-z0-9._:-]{1,128}$/;
const names = value => Array.isArray(value) && value.length > 0 && value.length <= 32 && value.every(item => typeof item === 'string' && id.test(item)) && new Set(value).size === value.length;
function record(value, fields) {
  return value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).every(key => fields.has(key));
}
// Classify one supplied credential use. This does not issue, store or verify a live credential.
export function assessWorkloadCredential(credential, use, now) {
  if (!Number.isSafeInteger(now) || now < 0 || !record(credential, new Set(['id', 'subject', 'tenant', 'audience', 'scopes', 'expiresAt', 'revoked'])) || !record(use, new Set(['subject', 'tenant', 'audience', 'scopes', 'replay'])) || typeof credential.id !== 'string' || !id.test(credential.id) || ![credential.subject, credential.tenant, credential.audience, use.subject, use.tenant, use.audience].every(value => typeof value === 'string' && id.test(value)) || !names(credential.scopes) || !names(use.scopes) || !Number.isSafeInteger(credential.expiresAt) || credential.expiresAt < 0 || typeof credential.revoked !== 'boolean' || typeof use.replay !== 'boolean') throw new Error('Invalid workload credential observation');
  const reason = credential.revoked ? 'REVOKED' : now >= credential.expiresAt ? 'EXPIRED' : use.replay ? 'REPLAY' : use.subject !== credential.subject ? 'SUBJECT_MISMATCH' : use.tenant !== credential.tenant ? 'TENANT_MISMATCH' : use.audience !== credential.audience ? 'AUDIENCE_MISMATCH' : use.scopes.some(scope => !credential.scopes.includes(scope)) ? 'SCOPE_ESCALATION' : 'ACCEPTED';
  return {schemaVersion: 1, scope: 'Supplied workload credential observation only', credentialId: credential.id, status: reason === 'ACCEPTED' ? 'ACCEPTED' : 'REJECTED', reason, productionReady: false, deploymentAuthorized: false};
}
