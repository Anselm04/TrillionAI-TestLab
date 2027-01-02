import {languageTraceCheckout} from './language-trace-checkout.mjs';
import {fileURLToPath} from 'node:url';
import {languageRequirementTrace} from '../backend/src/language-requirement-trace.js';

const [languageId, extra] = process.argv.slice(2);
if (extra !== undefined) throw new TypeError('Usage: node scripts/testlab-language-trace.mjs [language-id]');

const cwd = fileURLToPath(new URL('..', import.meta.url));
const before=languageTraceCheckout(cwd);
const trace=languageRequirementTrace({languageId});
const after=languageTraceCheckout(cwd);
if(JSON.stringify(before)!==JSON.stringify(after))throw Error('Language trace checkout changed during collection');
process.stdout.write(JSON.stringify({...after,...trace},null,2)+'\n');
