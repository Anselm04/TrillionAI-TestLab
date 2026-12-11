import {readProtectedConfig, requireProtectedDatabase} from '../backend/src/protected-config.js';
import {loadServiceKey} from '../backend/src/service-keys.js';
import {createRegisteredFormalVerifier} from '../backend/src/registered-formal-verifier.js';
import {createFormalEvidenceWorker, createFormalEvidenceReviewer, verifyFormalEvidence} from '../backend/src/formal-evidence.js';

let service;
try {
  const [action, configPath, input, ...extra] = process.argv.slice(2);
  if (!['produce', 'review', 'verify'].includes(action) || !configPath || extra.length ||
      (action !== 'produce') !== Boolean(input)) {
    throw Error('Usage: node scripts/testlab-formal-evidence.mjs produce|review|verify CONFIG [INPUT]');
  }
  const config = await readProtectedConfig(configPath);
  const {model, scope, database, workspaceRoot} = config;
  if (action === 'verify') {
    const bundle = await readProtectedConfig(input);
    const verified = verifyFormalEvidence({
      model, scope, bundle, workerPublicKey: await loadServiceKey(config.workerPublicKey, {expectedKeyId: config.workerKeyId}),
      reviewerPublicKey: await loadServiceKey(config.reviewerPublicKey, {expectedKeyId: config.reviewerKeyId})
    });
    console.log(JSON.stringify({verified, status: verified ? bundle.observation.report.status : 'NO_INDEPENDENT_VERDICT'}));
    if (!verified) process.exitCode = 1;
  } else {
    if (config.solver?.librarySha256 !== scope?.solverSha256) throw Error('Formal solver scope mismatch');
    await requireProtectedDatabase(database, workspaceRoot);
    await requireProtectedDatabase(config.privateKey, workspaceRoot);
    process.umask(0o077);
    const options = {
      database, verifier: createRegisteredFormalVerifier(config.solver),
      privateKey: await loadServiceKey(config.privateKey, {privateKey: true, expectedKeyId: config.privateKeyId})
    };
    if (action === 'produce') {
      service = createFormalEvidenceWorker(options);
      console.log(JSON.stringify(await service.produce({model, scope})));
    } else {
      service = createFormalEvidenceReviewer({...options, workerPublicKey: await loadServiceKey(config.workerPublicKey, {expectedKeyId: config.workerKeyId})});
      console.log(JSON.stringify(await service.review({model, scope, observation: await readProtectedConfig(input)})));
    }
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 2;
} finally {
  service?.close();
}
