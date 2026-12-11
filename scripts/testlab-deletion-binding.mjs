import {lstat} from 'node:fs/promises';
import {ApiResources} from '../backend/src/api-resources.js';
import {readProtectedConfig, requireProtectedDatabase} from '../backend/src/protected-config.js';
import {bindAccountDeletionInventory} from '../backend/src/deletion-inventory-binding.js';

try {
  const [configPath, expectedRequestId, ...extra] = process.argv.slice(2);
  if (!configPath || extra.length) throw Error('Usage: node scripts/testlab-deletion-binding.mjs CONFIG [REQUEST_ID]');
  const config = await readProtectedConfig(configPath);
  const keys = Object.keys(config).sort().join(',');
  if (keys !== 'requestDatabase,stores,subjectId,tenantId,workspaceRoot') throw Error('Deletion binding configuration required');
  if (!config.stores || typeof config.stores !== 'object' || Array.isArray(config.stores)) {
    throw Error('Restored retention stores are required');
  }
  if (Object.values(config.stores).includes(config.requestDatabase)) {
    throw Error('The request database must be separate from the inactive retention stores');
  }
  await requireProtectedDatabase(config.requestDatabase, config.workspaceRoot);
  const requestStore = await lstat(config.requestDatabase);
  if (requestStore.size === 0) throw Error('An existing request database is required');
  const resources = new ApiResources(config.requestDatabase);
  try {
    const binding = await bindAccountDeletionInventory({
      resources,
      principal: {tenantId: config.tenantId, userId: config.subjectId, permissions: ['account:erasure'], aal2: true},
      workspaceRoot: config.workspaceRoot,
      stores: config.stores,
      expectedRequestId
    });
    console.log(JSON.stringify(binding, null, 2));
  } finally {
    resources.close();
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
