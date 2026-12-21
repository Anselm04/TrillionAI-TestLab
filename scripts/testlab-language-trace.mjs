import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {languageRequirementTrace} from '../backend/src/language-requirement-trace.js';

const [languageId, extra] = process.argv.slice(2);
if (extra !== undefined) throw new TypeError('Usage: node scripts/testlab-language-trace.mjs [language-id]');

const cwd = fileURLToPath(new URL('..', import.meta.url));
const git = args => execFileSync('git', args, {cwd, encoding: 'utf8'}).trim();
const sourceRevision = git(['rev-parse', 'HEAD']);
const trackedChanges = git(['status', '--porcelain', '--untracked-files=no']) !== '';
const trace = languageRequirementTrace({languageId});
process.stdout.write(JSON.stringify({sourceRevision, trackedChanges, ...trace}, null, 2) + '\n');
