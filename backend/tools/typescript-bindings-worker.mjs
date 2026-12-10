import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolveIntraFileBindings} from '../src/typescript-bindings.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const bytes = readFileSync(new URL(import.meta.url));

const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const request = JSON.parse(Buffer.concat(chunks).toString('utf8'));
if (request?.schemaVersion !== 1 || typeof request.path !== 'string' || typeof request.sourceBase64 !== 'string' ||
    request.revisionSha256 !== request.revisionSha256?.toLowerCase() || !/^[a-f0-9]{64}$/.test(request.revisionSha256 ?? '') ||
    !/^[a-f0-9]{64}$/.test(request.sourceSha256 ?? '')) {
  process.stdout.write(JSON.stringify({schemaVersion: 1, status: 'FAILED', parseStatus: 'FAILED', executed: false, semanticAnalysis: 'INTRA_FILE_BINDINGS_ONLY', diagnostics: [{severity: 'error', message: 'Invalid worker request'}]}));
  process.exit(0);
}
const sourceBytes = Buffer.from(request.sourceBase64, 'base64');
if (hash(sourceBytes) !== request.sourceSha256) {
  process.stdout.write(JSON.stringify({schemaVersion: 1, status: 'FAILED', parseStatus: 'FAILED', executed: false, semanticAnalysis: 'INTRA_FILE_BINDINGS_ONLY', diagnostics: [{severity: 'error', message: 'Source digest mismatch'}]}));
  process.exit(0);
}
const decoded = sourceBytes.toString('utf8');
if (!sourceBytes.equals(Buffer.from(decoded, 'utf8'))) {
  process.stdout.write(JSON.stringify({schemaVersion: 1, status: 'FAILED', parseStatus: 'FAILED', executed: false, semanticAnalysis: 'INTRA_FILE_BINDINGS_ONLY', diagnostics: [{severity: 'error', message: 'Source is not valid UTF-8'}]}));
  process.exit(0);
}
let resolved;
try { resolved = resolveIntraFileBindings(decoded, request.path); }
catch (error) {
  resolved = {schemaVersion: 1, status: 'FAILED', parseStatus: 'FAILED', executed: false, semanticAnalysis: 'INTRA_FILE_BINDINGS_ONLY', diagnostics: [{severity: 'error', message: String(error.message).slice(0, 180)}]};
}
process.stdout.write(JSON.stringify({
  ...resolved, revisionSha256: request.revisionSha256, executed: false,
  analyzer: {analyzerId: 'testlab-typescript-bindings', analyzerVersion: '0.1.0', analyzerSha256: hash(bytes)},
}));
