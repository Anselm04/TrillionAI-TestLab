import {readProtectedConfig} from '../backend/src/protected-config.js';
import {createRegisteredFormalVerifier} from '../backend/src/registered-formal-verifier.js';

try {
  const [action, configPath, evidencePath, ...extra] = process.argv.slice(2);
  if (!['evaluate', 'verify'].includes(action) || !configPath || extra.length ||
      (action === 'verify') !== Boolean(evidencePath)) {
    throw Error('Usage: node scripts/testlab-formal.mjs evaluate CONFIG or verify CONFIG EVIDENCE');
  }
  const {solver, model} = await readProtectedConfig(configPath);
  const verifier = createRegisteredFormalVerifier(solver);
  if (action === 'evaluate') {
    const result = await verifier.evaluate(model);
    console.log(JSON.stringify(result, null, 2));
    if (result.status === 'DISPROVEN_WITH_COUNTEREXAMPLE') process.exitCode = 1;
    else if (result.status === 'BOUNDED_VERIFICATION_PASSED') process.exitCode = 3;
    else if (result.status !== 'PROVEN_WITHIN_STATED_ASSUMPTIONS') process.exitCode = 2;
  } else {
    const evidence = await readProtectedConfig(evidencePath);
    const verified = await verifier.verify(model, evidence);
    console.log(JSON.stringify({verified, modelId: model.id}));
    if (!verified) process.exitCode = 1;
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 2;
}
