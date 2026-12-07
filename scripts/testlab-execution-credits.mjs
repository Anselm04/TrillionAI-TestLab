import {ApiResources} from '../backend/src/api-resources.js';
import {readProtectedConfig, requireProtectedDatabase} from '../backend/src/protected-config.js';

let resources;
try {
  const [database, workspaceRoot, eventFile, ...extra] = process.argv.slice(2);
  if (!database || !workspaceRoot || !eventFile || extra.length) {
    throw Error('Usage: node scripts/testlab-execution-credits.mjs DATABASE WORKSPACE_ROOT EVENT_FILE');
  }
  const event = await readProtectedConfig(eventFile);
  await requireProtectedDatabase(database, workspaceRoot);
  process.umask(0o077);
  resources = new ApiResources(database);
  resources.configureExecutionCredits(true);
  const applied = resources.applyExecutionCreditEvent(event);
  console.log(JSON.stringify({applied, id: event.id}));
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
} finally {
  resources?.close();
}
