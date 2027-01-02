import {fileURLToPath} from 'node:url';
import {capturePreparedRestorePoint, inspectPreparedRestore} from '../backend/src/prepared-restore.js';
import {readProtectedConfig, requireProtectedDatabase} from '../backend/src/protected-config.js';

try {
  const [operation, path, ...extra] = process.argv.slice(2);
  if (!['capture', 'inspect'].includes(operation) || !path || extra.length) {
    throw Error('Usage: node scripts/testlab-prepared-restore.mjs capture|inspect CONFIG');
  }
  await requireProtectedDatabase(path, fileURLToPath(new URL('../', import.meta.url)));
  const options = await readProtectedConfig(path);
  const fields = ['workspaceRoot', 'tenantId', 'userId', 'jobId', ...(operation === 'capture'
    ? ['apiDatabase', 'journalDatabase']
    : ['restorePath', 'expectedPairSha256', 'expectedBackupId', 'expectedManifestSha256'])];
  if (Object.keys(options).some(k=>!fields.includes(k)&&k!=='currentCreditEvidence') ||
      options.currentCreditEvidence!==undefined&&(!options.currentCreditEvidence||typeof options.currentCreditEvidence!=='object'||Array.isArray(options.currentCreditEvidence)) ||
      fields.some(key => typeof options[key] !== 'string' || !options[key])) {
    throw Error('Invalid prepared restoration configuration');
  }
  await requireProtectedDatabase(path, options.workspaceRoot);
  const inspect = operation === 'capture' ? capturePreparedRestorePoint : inspectPreparedRestore;
  console.log(JSON.stringify(await inspect(options)));
} catch (error) {
  // Avoid printing operator paths, identities or partial reports on failure.
  console.error(error.code ? 'Protected restoration inspection unavailable' : error.message);
  process.exitCode = 1;
}
