import {createHash} from 'node:crypto';
import {identifySourceLanguage} from './language-intelligence.js';
import {sampleAssuranceAdapter} from './sample-assurance-adapters.js';
import {validateSubmissionManifest} from './submission-manifest.js';

const maximumSourceBytes = 1024 * 1024;
const scriptExtensions = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts']);

// Operator-selected component paths are the only files passed to the
// compiler. The full bounded inventory binds those bytes to staged intake.
export function prepareSubmittedScriptCheck({
  admission, tenantId, submissionId, files, componentPaths, approvedAdapters,
} = {}) {
  const row = admission?.get(tenantId, submissionId);
  if (row?.state !== 'STAGED' || row.tenantId !== tenantId ||
      !Array.isArray(files) || files.length !== row.fileCount || files.length > 100 ||
      !Array.isArray(componentPaths) || componentPaths.length === 0 || componentPaths.length > 32 ||
      new Set(componentPaths).size !== componentPaths.length || !Array.isArray(approvedAdapters)) {
    throw Error('Staged submission and registered script component required');
  }
  let totalBytes = 0;
  const byPath = new Map();
  const entries = files.map(file => {
    if (!(file?.source instanceof Uint8Array) || file.source.byteLength > maximumSourceBytes - totalBytes) {
      throw Error('Script check source budget exceeded');
    }
    const source = Buffer.from(file.source);
    totalBytes += source.length;
    const sha256 = createHash('sha256').update(source).digest('hex');
    byPath.set(file.path, source);
    return {type: 'file', path: file.path, bytes: source.length, sha256};
  });
  const manifest = validateSubmissionManifest({tenantId, entries, maxFiles: 100, maxTotalBytes: maximumSourceBytes});
  if (manifest.revisionSha256 !== row.revisionSha256 || manifest.totalBytes !== row.totalBytes) {
    throw Error('Submission source integrity mismatch');
  }

  const languages = [];
  const selected = [];
  for (const path of componentPaths) {
    const bytes = byPath.get(path);
    if (bytes === undefined) throw Error('Script component path missing from submission');
    const result = identifySourceLanguage({path, bytes});
    languages.push({path, status: result.status, language: result.language, sourceSha256: result.sourceSha256});
    if (result.status !== 'IDENTIFIED' || !['javascript', 'typescript'].includes(result.language) ||
        !scriptExtensions.has(path.slice(path.lastIndexOf('.'))) || !bytes.length) continue;
    try {
      selected.push({path, source: new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes)});
    } catch {
      languages.at(-1).status = 'INVALID_UTF8';
    }
  }
  const {revisionSha256} = row;
  if (selected.length !== componentPaths.length) return {status: 'UNSUPPORTED_COMPONENT', revisionSha256, languages};

  const mixed = languages.some(result => result.language === 'javascript');
  const adapterName = mixed ? 'javascript-typescript-submitted-types' : 'typescript-submitted-types';
  if (!approvedAdapters.includes(adapterName)) return {status: 'NO_APPROVED_ADAPTER', revisionSha256, languages};
  const source = Buffer.from(JSON.stringify({schemaVersion: 1, files: selected}));
  if (source.length > maximumSourceBytes) return {status: 'COMPILER_INPUT_LIMIT', revisionSha256, languages};
  const sample = {path: mixed ? 'submitted-javascript-typescript.json' : 'submitted-typescript.json', revisionSha256, source};
  return {status: 'SELECTED', revisionSha256, languages, adapterName, adapter: sampleAssuranceAdapter(adapterName), sample};
}
