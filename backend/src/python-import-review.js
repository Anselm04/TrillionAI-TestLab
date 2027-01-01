import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {checkedPythonObservation} from './python-semantic-replay.js';
import {matchSubmittedPythonMemberDeclarations} from './python-submitted-imports.js';
import {createSemanticEvidenceBundle} from './semantic-evidence.js';
import {copySemanticMetadata, reviewSemanticSourcesAndReplay} from './semantic-source-review.js';

const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const fail = () => { throw Error('Incomplete Python import review'); };
const maxFiles = 128;
const maxRecords = 100000;

// A canonical bundle covers the full submitted set. A previous observation
// of an unchanged client is still ineligible if its provider revision changed.
function prepare(bundle, observations) {
  if (bundle.schemaVersion !== 3 || !Array.isArray(observations) ||
      observations.length < 2 || observations.length > maxFiles ||
      bundle.sourceFiles.length !== observations.length || bundle.inventoryEntries.length !== observations.length ||
      bundle.dependencies.length > 4096 || !['AST', 'SYMBOLS', 'IMPORTS'].every(c => bundle.completedCapabilities.includes(c))) fail();
  const reports = new Set(), byPath = new Map();
  const toolchain = bundle.sourceFiles[0].toolchain;
  const files = copySemanticMetadata(observations);
  for (const observation of files) {
    const original = checkedPythonObservation(observation);
    const {sourceFile: file, parserEvidence: evidence, executionReportId: id} = observation;
    if (reports.has(id) || byPath.has(file.path) || file.language !== 'python' ||
        file.parseStatus !== 'PARSED' || toolchain.analyzerId !== 'testlab-python-ast' ||
        !isDeepStrictEqual(file.toolchain, toolchain) || evidence.schemaVersion !== 1 ||
        evidence.language !== 'python' || evidence.languageVersion !== file.languageVersion ||
        evidence.sourcePath !== file.path || evidence.sourceSha256 !== file.sourceSha256 ||
        evidence.revisionSha256 !== bundle.revisionSha256 ||
        ['analyzerSha256', 'runtimeSha256', 'grammarSha256'].some(key => evidence[key] !== toolchain[key]) ||
        !isDeepStrictEqual([...original.completedCapabilities].sort(), bundle.completedCapabilities) ||
        original.symbols.some(row => row.path !== file.path) ||
        original.references.some(row => row.path !== file.path) ||
        original.dependencies.some(row => row.fromPath !== file.path || row.kind !== 'PYTHON_IMPORT')) fail();
    reports.add(id);
    byPath.set(file.path, {original, id});
  }
  // Rebuild from the observations, including alias names that are not part of
  // dependency IDs. Source review separately verifies the supplied seal.
  const projection = createSemanticEvidenceBundle({
    ...bundle, sourceFiles: files.map(file => file.sourceFile),
    dependencies: files.flatMap(file => file.dependencies),
    symbols: files.flatMap(file => file.symbols), references: files.flatMap(file => file.references),
  });
  if (projection.bundleSha256 !== bundle.bundleSha256) fail();
  const ordered = projection.sourceFiles.map(file => byPath.get(file.path).original);
  return {ordered, byPath, reports, toolchain: projection.sourceFiles[0].toolchain};
}

function candidates(files, revisionSha256, sourceRoot) {
  const locations = new Map();
  for (const file of files) {
    const direct = new Set(file.parserEvidence.topLevelNodes.filter(node => node.kind === 'ImportFrom')
      .map(node => node.startByte + ':' + node.endByte));
    for (const edge of file.dependencies) {
      if (locations.has(edge.dependencyId)) fail();
      locations.set(edge.dependencyId, {edge, nextMember: 0, direct: direct.has(edge.startByte + ':' + edge.endByte)});
    }
  }
  // Preserve the original arrays for exact replay comparison. Output order
  // must be independent of the order in which workers returned their records.
  const sorted = files.map(file => ({...file, dependencies: [...file.dependencies].sort(
    (a, b) => a.startByte - b.startByte || a.endByte - b.endByte ||
      Buffer.compare(Buffer.from(a.dependencyId), Buffer.from(b.dependencyId)),
  )}));
  const result = matchSubmittedPythonMemberDeclarations({files: sorted, revisionSha256, sourceRoot});
  return result.members.map(member => {
    // A parenthesized from-import has one statement range and one ID.
    // Preserve the CPython member position even for identical spellings.
    const location = locations.get(member.dependencyId);
    const {edge, direct} = location;
    const memberIndex = location.nextMember++;
    const {startByte, endByte, startLine, endLine} = edge;
    const range = {startByte, endByte, startLine, endLine};
    return direct ? {...member, memberIndex, range} :
      {...member, memberIndex, range, symbolId: null, status: 'NON_TOP_LEVEL_IMPORT_UNRESOLVED'};
  });
}

// The coordinator selects the expected tenant, run, revision, inventory,
// policy, seal, source root and replay service independently of the worker.
// Replaying the same parser checks reproducibility, not runtime binding.
export async function reviewPythonImports({
  bundle, expected, store, observations, replay, reviewerId, checkCapacity, signal, sourceRoot = '',
} = {}) {
  const incomplete = {status: 'INCOMPLETE', members: [], executed: false, runtimeResolution: 'NOT_EVALUATED'};
  try {
    if (signal?.aborted || typeof checkCapacity !== 'function' || typeof replay !== 'function' ||
        typeof reviewerId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}$/.test(reviewerId)) fail();
    const sealed = copySemanticMetadata(bundle);
    if (['tenantId', 'runId', 'revisionSha256', 'inventoryDigest', 'policySha256', 'bundleSha256']
      .some(key => typeof expected?.[key] !== 'string' || expected[key] !== sealed[key])) fail();
    const {revisionSha256} = sealed;
    const {ordered, byPath, reports, toolchain} = prepare(sealed, observations);
    const members = candidates(ordered, revisionSha256, sourceRoot);
    const replays = [];
    const sourceReview = await reviewSemanticSourcesAndReplay({
      bundle: sealed, expected, store, signal, checkCapacity, maxFiles, maxRecords,
      maxFileBytes: 8 * 1024 * 1024, maxTotalBytes: 128 * 1024 * 1024,
    }, async (path, sourceBytes) => {
      const {original, id} = byPath.get(path);
      const response = await replay({path, sourceBytes, revisionSha256, signal});
      if (signal?.aborted) fail();
      const repeated = copySemanticMetadata(response);
      if (reports.has(repeated.executionReportId) ||
          !isDeepStrictEqual(checkedPythonObservation(repeated), original)) fail();
      reports.add(repeated.executionReportId);
      replays.push({path, originalReportId: id, replayReportId: repeated.executionReportId});
    });
    if (signal?.aborted || sourceReview.status !== 'SOURCE_RANGES_VERIFIED' ||
        sourceReview.verifiedFiles !== ordered.length || replays.length !== ordered.length ||
        sourceReview.verifiedPythonImports !== sealed.dependencies.length) fail();
    const reviewerDefinitionSha256 = hash(['python-import-review-v1', reviewerId, sourceRoot,
      toolchain, sealed.policySha256]);
    return {
      schemaVersion: 1, scope: 'SUBMITTED_IMPORT_DECLARATION_CANDIDATES',
      status: 'DECLARATION_CANDIDATES_REVIEWED', executed: false, runtimeResolution: 'NOT_EVALUATED',
      reviewerId, reviewerDefinitionSha256, revisionSha256, sourceRoot, sourceReview, replays, members,
      candidateSha256: hash([reviewerDefinitionSha256, sealed.bundleSha256, members]),
    };
  } catch {
    return incomplete;
  }
}
