import {createPrivateKey} from 'node:crypto';
import {attestAccountRetentionInventory} from '../backend/src/deletion-inventory-binding.js';
import {readProtectedConfig} from '../backend/src/protected-config.js';
import {inventoryAccountRetention} from '../backend/src/retention-inventory.js';

let mobile = false;
try {
  const [configPath, ...extra] = process.argv.slice(2);
  if (!configPath || extra.length) throw Error('Usage: node scripts/testlab-retention.mjs CONFIG');
  const config = await readProtectedConfig(configPath);
  mobile = Object.hasOwn(config.stores ?? {}, 'mobile');
  let result;
  if (config.attestation === undefined) {
    result = await inventoryAccountRetention(config);
  } else {
    const {role, requestId, privateKeyPem} = config.attestation ?? {};
    if (typeof privateKeyPem !== 'string' || privateKeyPem.length > 4096 ||
        !privateKeyPem.startsWith('-----BEGIN PRIVATE KEY-----')) throw Error('Protected retention signing key required');
    result = await attestAccountRetentionInventory({...config, role, requestId, privateKey: createPrivateKey(privateKeyPem)});
  }
  console.log(JSON.stringify(result, null, 2));
} catch (error) {
  // Protected mobile restoration paths can contain subject or device names.
  console.error(mobile ? 'Managed mobile retention inventory unavailable' : error.message);
  process.exitCode = 1;
}
