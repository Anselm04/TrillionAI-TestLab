import {createPublicKey} from 'node:crypto';
import {lstat} from 'node:fs/promises';
import {ApiResources} from '../backend/src/api-resources.js';
import {readProtectedConfig, requireProtectedDatabase} from '../backend/src/protected-config.js';
import {bindAccountDeletionInventory} from '../backend/src/deletion-inventory-binding.js';

try {
  const [configPath, expectedRequestId, ...extra] = process.argv.slice(2);
  if (!configPath || extra.length) throw Error('Usage: node scripts/testlab-deletion-binding.mjs CONFIG [REQUEST_ID]');
  const config = await readProtectedConfig(configPath);
  const required=['requestDatabase','stores','subjectId','tenantId','workspaceRoot'],optional=['backupBinding','review','reservationAuthority','currentCreditEvidence','sandboxReview','submissionCustodyRoot'];
  if(required.some(k=>!Object.hasOwn(config,k))||Object.keys(config).some(k=>!required.includes(k)&&!optional.includes(k)))throw Error('Deletion binding configuration required');
  let review;
  if (config.review !== undefined) {
    const {collectorPublicKeyPem, reviewerPublicKeyPem, collector, reviewer} = config.review ?? {};
    if (![collectorPublicKeyPem, reviewerPublicKeyPem].every(key => typeof key === 'string' &&
        key.length <= 4096 && key.startsWith('-----BEGIN PUBLIC KEY-----'))) {
      throw Error('Registered retention review public keys required');
    }
    review = {collector, reviewer, collectorKey: createPublicKey(collectorPublicKeyPem),
      reviewerKey: createPublicKey(reviewerPublicKeyPem)};
  }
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
      expectedRequestId, review, backupBinding: config.backupBinding, reservationAuthority:config.reservationAuthority,currentCreditEvidence:config.currentCreditEvidence,sandboxReview:config.sandboxReview,submissionCustodyRoot:config.submissionCustodyRoot
    });
    console.log(JSON.stringify(binding, null, 2));
  } finally {
    resources.close();
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
