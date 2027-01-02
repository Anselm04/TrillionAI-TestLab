import {createHash, sign, verify} from 'node:crypto';
import {inventoryAccountRetention} from './retention-inventory.js';

function stable(value) {
  if (Array.isArray(value)) return `[${value.map(stable).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${stable(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function requireRetained(inventory) {
  const api = inventory?.stores?.api;
  if (inventory?.schemaVersion !== 1 || inventory.mode !== 'INACTIVE_RETENTION_INVENTORY' ||
      inventory.disposition !== 'OPERATOR_REVIEW_REQUIRED' || inventory.deletionAuthorized !== false ||
      api?.status !== 'INVENTORIED' || api.sharedAssetsDisposition !== 'RETAIN_TENANT_CUSTODY' ||
      api.financialDisposition !== 'RETAIN_FINANCIAL_RECORDS') {
    throw Error('Inactive retention inventory required');
  }
  const {mobile} = inventory.stores;
  if (mobile || api.tenantAssets.some(row => row.kind === 'mobile')) {
    if (mobile?.status !== 'INVENTORIED' || mobile.mode !== 'MANAGED' ||
        mobile.disposition !== 'RETAIN_TENANT_CUSTODY' || mobile.receiptVerification !== 'NOT_PERFORMED') {
      throw Error('Managed mobile retention inventory required');
    }
  }
  for (const name of ['submissions', 'hcie']) {
    const store = inventory.stores?.[name];
    if (store?.status === 'INVENTORIED' && store.disposition !== 'RETAIN_TENANT_CUSTODY') {
      throw Error('Inactive retention inventory required');
    }
  }
}

const sha256 = value => createHash('sha256').update(value).digest('hex');
const inventoryDigest = inventory => sha256(stable(inventory));
const requestPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const rolePayload = (role, body) => Buffer.from('TestLab retained account inventory v1\0' + role + '\0' + stable(body));

function reviewBody(requestId, inventory) {
  return {schemaVersion: 1, requestId, scope: inventory.scope, inventorySha256: inventoryDigest(inventory)};
}

// Each enrolled signer runs this against its own protected inactive restoration.
export async function attestAccountRetentionInventory({
  role, privateKey, requestId, tenantId, subjectId, workspaceRoot, stores, backupBinding, reservationAuthority, currentCreditEvidence, sandboxReview, submissionCustodyRoot
} = {}) {
  if (!['collector', 'reviewer'].includes(role) || privateKey?.type !== 'private' ||
      privateKey.asymmetricKeyType !== 'ed25519' || typeof requestId !== 'string' || !requestPattern.test(requestId)) {
    throw Error('Registered retention signer and request required');
  }
  const inventory = await inventoryAccountRetention({tenantId, subjectId, workspaceRoot, stores, backupBinding, reservationAuthority, currentCreditEvidence, sandboxReview, submissionCustodyRoot});
  requireRetained(inventory);
  const body = reviewBody(requestId, inventory);
  return {body, signature: sign(null, rolePayload(role, body), privateKey).toString('base64')};
}

function verifyReview(review, body) {
  const {collectorKey, reviewerKey, collector, reviewer} = review ?? {};
  if (![collectorKey, reviewerKey].every(key => key?.type === 'public' && key.asymmetricKeyType === 'ed25519') ||
      collectorKey.equals(reviewerKey)) throw Error('Distinct registered retention signers required');
  const fingerprints = {};
  const signatures = {};
  for (const [role, key, receipt] of [['collector', collectorKey, collector], ['reviewer', reviewerKey, reviewer]]) {
    const signature = receipt?.signature;
    const bytes = typeof signature === 'string' && /^[A-Za-z0-9+/]{86}==$/.test(signature)
      ? Buffer.from(signature, 'base64') : null;
    if (!bytes || bytes.toString('base64') !== signature ||
        stable(receipt.body) !== stable(body) || !verify(null, rolePayload(role, body), key, bytes)) {
      throw Error('Retention receipt did not match the pending request and inactive stores');
    }
    fingerprints[role] = sha256(key.export({type: 'spki', format: 'der'}));
    signatures[role] = signature;
  }
  return sha256(stable({body, fingerprints, signatures}));
}

function bindingSummary(inventory) {
  const {subjectExecutions, unattributedExecutions, creditReconciliation} = inventory.stores.api;
  const {mobile} = inventory.stores;
  return {
    openSubjectExecutions: subjectExecutions?.filter(row => row.state !== 'COMPLETE') ?? null,
    unattributedExecutions, creditReconciliation,
    ...(mobile ? {mobile: {
      subjectJobs: mobile.subjectJobs, subjectCustodyHolds: mobile.subjectCustodyHolds,
      disposition: mobile.disposition, receiptVerification: mobile.receiptVerification
    }} : {}),
    ...(inventory.backup ? {backup: inventory.backup} : {}),
    ...(inventory.reservationCheckpoint?{reservationCheckpoint:inventory.reservationCheckpoint}:{}),
    ...(inventory.stores.submissions.stagedFileCustody?{stagedSubmissionCustody:inventory.stores.submissions.stagedFileCustody}:{}),
    unaccountedHcieRuns: inventory.stores.hcie.unaccountedRuns ?? null,
    ...(inventory.stores.submissions.reservationReconciliation?{submissionReservationReconciliation:inventory.stores.submissions.reservationReconciliation}:{}),
    ...(inventory.stores.hcie.reservationReconciliation?{hcieReservationReconciliation:inventory.stores.hcie.reservationReconciliation}:{}),
    financialRecords: 'RETAIN',
    evidenceRecords: 'RETAIN',
    sharedAssets: 'RETAIN_TENANT_CUSTODY',
    omittedStores: ['submissions', 'hcie'].filter(name => inventory.stores[name]?.status !== 'INVENTORIED')
  };
}

// Associates an existing authenticated deletion request with an inactive inventory.
// It never deletes tenant assets, financial records, evidence or the Identity account.
export async function bindAccountDeletionInventory({resources, principal, workspaceRoot, stores, expectedRequestId, review, backupBinding, reservationAuthority, currentCreditEvidence, sandboxReview, submissionCustodyRoot} = {}) {
  if (!resources || typeof resources.getAccountDeletion !== 'function' || typeof resources.recordDeletionInventoryBinding !== 'function') {
    throw Error('Deletion request store required');
  }
  const request = resources.getAccountDeletion(principal);
  if (!request || request.status !== 'REQUESTED') throw Error('Open deletion request required');
  if (expectedRequestId !== undefined && expectedRequestId !== request.id) {
    throw Error('The specified deletion request is no longer pending');
  }
  const inventory = await inventoryAccountRetention({
    tenantId: principal.tenantId, subjectId: principal.userId, workspaceRoot, stores, backupBinding, reservationAuthority, currentCreditEvidence, sandboxReview, submissionCustodyRoot
  });
  requireRetained(inventory);
  const body = reviewBody(request.id, inventory);
  const reviewSha256 = review === undefined ? undefined : verifyReview(review, body);
  const binding = resources.recordDeletionInventoryBinding(principal, {
    requestId: request.id, inventorySha256: body.inventorySha256, summary: bindingSummary(inventory), reviewSha256
  });
  if (binding.deletionAuthorized !== false || binding.erasureExecuted !== false) {
    throw Error('Deletion remains unauthorized');
  }
  return binding;
}
