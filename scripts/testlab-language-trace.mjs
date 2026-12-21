import {languageRequirementTrace} from '../backend/src/language-requirement-trace.js';

const [languageId, extra] = process.argv.slice(2);
if (extra !== undefined) throw new TypeError('Usage: node scripts/testlab-language-trace.mjs [language-id]');
process.stdout.write(JSON.stringify(languageRequirementTrace({languageId}), null, 2) + '\n');
