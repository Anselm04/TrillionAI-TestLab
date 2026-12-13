import {createPublicKey} from 'node:crypto';
import {reconcileInactiveExecutionCredits} from '../backend/src/execution-credit-reconciliation.js';
import {readProtectedConfig} from '../backend/src/protected-config.js';

try {
  const [config, ...extra] = process.argv.slice(2);
  if (!config || extra.length) throw Error('Usage: node scripts/testlab-credit-reconciliation.mjs CONFIG');
  const request = await readProtectedConfig(config);
  if (request.providerEvidence !== undefined) {
    const {collectorPublicKeyPem, reviewerPublicKeyPem, ...evidence} = request.providerEvidence ?? {};
    const publicPem = value => typeof value === 'string' && value.length <= 4096 &&
      value.startsWith('-----BEGIN PUBLIC KEY-----');
    if (![collectorPublicKeyPem, reviewerPublicKeyPem].every(publicPem)) throw Error('Provider review public keys required');
    request.providerEvidence = {...evidence,
      collectorKey: createPublicKey(collectorPublicKeyPem), reviewerKey: createPublicKey(reviewerPublicKeyPem)};
  }
  const report = await reconcileInactiveExecutionCredits(request);
  console.log(JSON.stringify(report));
  if (report.status !== 'MATCHED') process.exitCode = 1;
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
