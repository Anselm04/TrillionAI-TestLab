import {createFormalAuditExporter} from '../backend/src/formal-audit-export.js';
import {readProtectedConfig, requireProtectedDatabase} from '../backend/src/protected-config.js';
import {loadServiceKey} from '../backend/src/service-keys.js';

let service;
try {
  const [configPath, bundlePath, ...extra] = process.argv.slice(2);
  if (!configPath || !bundlePath || extra.length) throw Error('Usage: node scripts/testlab-formal-audit.mjs CONFIG BUNDLE');
  const config = await readProtectedConfig(configPath);
  const {database, workspaceRoot, model, scope} = config;
  const bundle = await readProtectedConfig(bundlePath);
  await requireProtectedDatabase(database, workspaceRoot);
  await requireProtectedDatabase(config.auditPrivateKey, workspaceRoot);
  process.umask(0o077);
  service = createFormalAuditExporter({
    database,
    privateKey: await loadServiceKey(config.auditPrivateKey, {privateKey: true, expectedKeyId: config.auditKeyId}),
    workerPublicKey: await loadServiceKey(config.workerPublicKey, {expectedKeyId: config.workerKeyId}),
    reviewerPublicKey: await loadServiceKey(config.reviewerPublicKey, {expectedKeyId: config.reviewerKeyId})
  });
  console.log(JSON.stringify(service.retain({model, scope, bundle})));
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
} finally {
  service?.close();
}
