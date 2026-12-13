import {reconcileInactiveExecutionCredits} from '../backend/src/execution-credit-reconciliation.js';
import {readProtectedConfig} from '../backend/src/protected-config.js';

try {
  const [config, ...extra] = process.argv.slice(2);
  if (!config || extra.length) throw Error('Usage: node scripts/testlab-credit-reconciliation.mjs CONFIG');
  const report = await reconcileInactiveExecutionCredits(await readProtectedConfig(config));
  console.log(JSON.stringify(report));
  if (report.status !== 'MATCHED') process.exitCode = 1;
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
