import {createHash} from 'node:crypto';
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
  for (const name of ['submissions', 'hcie']) {
    const store = inventory.stores?.[name];
    if (store?.status === 'INVENTORIED' && store.disposition !== 'RETAIN_TENANT_CUSTODY') {
      throw Error('Inactive retention inventory required');
    }
  }
}

function bindingSummary(inventory) {
  const executions = Array.isArray(inventory.stores.api.subjectExecutions) ? inventory.stores.api.subjectExecutions : [];
  return {
    openSubjectExecutions: executions.filter(row => ['PENDING', 'BLOCKED', 'NEEDS_RECONCILIATION'].includes(row.state)),
    financialRecords: 'RETAIN',
    evidenceRecords: 'RETAIN',
    sharedAssets: 'RETAIN_TENANT_CUSTODY',
    omittedStores: ['submissions', 'hcie'].filter(name => inventory.stores[name]?.status !== 'INVENTORIED')
  };
}

// Associates an existing authenticated deletion request with an inactive inventory.
// It never deletes tenant assets, financial records, evidence or the Identity account.
export async function bindAccountDeletionInventory({resources, principal, workspaceRoot, stores, expectedRequestId} = {}) {
  if (!resources || typeof resources.getAccountDeletion !== 'function' || typeof resources.recordDeletionInventoryBinding !== 'function') {
    throw Error('Deletion request store required');
  }
  const request = resources.getAccountDeletion(principal);
  if (!request || request.status !== 'REQUESTED') throw Error('Open deletion request required');
  if (expectedRequestId !== undefined && expectedRequestId !== request.id) {
    throw Error('The specified deletion request is no longer pending');
  }
  const inventory = await inventoryAccountRetention({
    tenantId: principal.tenantId, subjectId: principal.userId, workspaceRoot, stores
  });
  requireRetained(inventory);
  const inventorySha256 = createHash('sha256').update(stable(inventory)).digest('hex');
  const binding = resources.recordDeletionInventoryBinding(principal, {
    requestId: request.id, inventorySha256, summary: bindingSummary(inventory)
  });
  if (binding.deletionAuthorized !== false || binding.erasureExecuted !== false) {
    throw Error('Deletion remains unauthorized');
  }
  return binding;
}
