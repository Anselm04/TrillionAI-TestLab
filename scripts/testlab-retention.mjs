import {readProtectedConfig} from '../backend/src/protected-config.js';
import {inventoryAccountRetention} from '../backend/src/retention-inventory.js';

try {
  const [configPath, ...extra] = process.argv.slice(2);
  if (!configPath || extra.length) throw Error('Usage: node scripts/testlab-retention.mjs CONFIG');
  const config = await readProtectedConfig(configPath);
  console.log(JSON.stringify(await inventoryAccountRetention(config), null, 2));
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
