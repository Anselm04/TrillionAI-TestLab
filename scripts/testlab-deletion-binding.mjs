import {ApiResources} from '../backend/src/api-resources.js';
import {readProtectedConfig} from '../backend/src/protected-config.js';
import {bindAccountDeletionInventory} from '../backend/src/deletion-inventory-binding.js';

try {
  const [configPath, ...extra] = process.argv.slice(2);
  if (!configPath || extra.length) throw Error('Usage: node scripts/testlab-deletion-binding.mjs CONFIG');
  const config = await readProtectedConfig(configPath);
  const keys = Object.keys(config).sort().join(',');
  if (keys !== 'requestDatabase,stores,subjectId,tenantId,workspaceRoot') throw Error('Deletion binding configuration required');
  const resources = new ApiResources(config.requestDatabase);
  try {
    const binding = await bindAccountDeletionInventory({
      resources,
      principal: {tenantId: config.tenantId, userId: config.subjectId, permissions: ['account:erasure'], aal2: true},
      workspaceRoot: config.workspaceRoot,
      stores: config.stores
    });
    console.log(JSON.stringify(binding, null, 2));
  } finally {
    resources.close();
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
