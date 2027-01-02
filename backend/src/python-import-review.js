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

function candidates(files, revisionSha256, sourceRoot, lexical) {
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
  const members = result.members.map(member => {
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
  if (lexical === undefined) return members;
  return {members, occurrences: classifyImportOccurrences(members, lexical, revisionSha256)};
}

// The coordinator selects the expected tenant, run, revision, inventory,
// policy, seal, source root and replay service independently of the worker.
// Replaying the same parser checks reproducibility, not runtime binding.
export async function reviewPythonImports({
  bundle, expected, store, observations, replay, reviewerId, checkCapacity, signal, sourceRoot = '', lexical,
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
    const produced = candidates(ordered, revisionSha256, sourceRoot, lexical);
    const members = Array.isArray(produced) ? produced : produced.members;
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
      ...(Array.isArray(produced) ? {} : {occurrences: produced.occurrences}),
      candidateSha256: hash([reviewerDefinitionSha256, sealed.bundleSha256, members]),
    };
  } catch {
    return incomplete;
  }
}

const moduleScope = {scopeName: '<module>', scopeLine: 1};
const digestText = /^[a-f0-9]{64}$/;

function occurrenceRange(row, named = true) {
  if (!row || !Number.isSafeInteger(row.startByte) || !Number.isSafeInteger(row.endByte) ||
      row.startByte < 0 || row.endByte <= row.startByte || row.endByte > 8 * 1024 * 1024) return false;
  if (!named) return true;
  return typeof row.name === 'string' && row.name.length > 0 && row.name.length <= 256 &&
    typeof row.scopeName === 'string' && row.scopeName.length > 0 && row.scopeName.length <= 256 &&
    Number.isSafeInteger(row.scopeLine) && row.scopeLine >= 1 && row.scopeLine <= 1000000;
}

function encloses(outer, inner) {
  return inner.startByte >= outer.startByte && inner.endByte <= outer.endByte;
}

// Caller-supplied lexical rows are joined to an already reviewed import
// candidate only for one module-scope occurrence that has no earlier
// assignment of that name in the same scope. A later read, a nested
// shadow, a conditional import and an ambiguous declaration stay unresolved.
// Nothing here executes the submitted program or authorizes cache reuse.
function classifyImportOccurrences(members, lexical, revisionSha256) {
  if (!Array.isArray(members) || members.length > 4096 || !Array.isArray(lexical) ||
      lexical.length < 1 || lexical.length > maxFiles || typeof revisionSha256 !== 'string' ||
      !digestText.test(revisionSha256)) fail();
  const files = new Map();
  for (const file of lexical) {
    if (!file || files.has(file.path) || typeof file.path !== 'string' || file.path.length > 4096 ||
        file.revisionSha256 !== revisionSha256 || !Array.isArray(file.loads) ||
        !Array.isArray(file.assignments) || !Array.isArray(file.conditionalImportRanges) ||
        file.loads.length + file.assignments.length + file.conditionalImportRanges.length > 4096) fail();
    const seen = new Set();
    const loads = file.loads.map(row => {
      if (!occurrenceRange(row)) fail();
      const key = row.name + ':' + row.startByte + ':' + row.endByte;
      if (seen.has(key)) fail();
      seen.add(key);
      return row;
    });
    const assignments = file.assignments.map(row => {
      if (!occurrenceRange(row)) fail();
      return row;
    });
    const conditionalImportRanges = file.conditionalImportRanges.map(row => {
      if (!occurrenceRange(row, false)) fail();
      return row;
    });
    files.set(file.path, {loads, assignments, conditionalImportRanges});
  }
  const reads = [];
  for (const file of [...files.keys()].sort()) {
    const evidence = files.get(file);
    const ordered = [...evidence.loads].sort((a, b) => a.startByte - b.startByte || a.endByte - b.endByte);
    for (const load of ordered) {
      const priorAssignment = evidence.assignments.some(assignment =>
        assignment.name === load.name && assignment.scopeName === load.scopeName &&
        assignment.scopeLine === load.scopeLine && assignment.endByte <= load.startByte);
      const sameScope = load.scopeName === moduleScope.scopeName && load.scopeLine === moduleScope.scopeLine;
      const related = members.filter(member => member.fromPath === file && member.localName === load.name);
      for (const member of related) {
        if (evidence.conditionalImportRanges.length && !member.range) fail();
      }
      const conditional = member => evidence.conditionalImportRanges.some(range => member.range && encloses(range, member.range));
      const matches = related.filter(member =>
        member.status === 'DECLARATION_CANDIDATE' && typeof member.symbolId === 'string' && !conditional(member));
      let status = 'NO_IMPORT_CANDIDATE';
      let symbolId = null, dependencyId = null, memberIndex = null;
      if (!sameScope) status = 'DIFFERENT_SCOPE_UNRESOLVED';
      else if (priorAssignment) status = 'OCCURRENCE_AFTER_ASSIGNMENT_UNRESOLVED';
      else if (matches.length > 1 || related.some(member => member.status === 'AMBIGUOUS_DECLARATION')) {
        status = 'AMBIGUOUS_BINDING_UNRESOLVED';
      } else if (matches.length === 1) {
        status = 'SAME_SCOPE_OCCURRENCE_CANDIDATE';
        ({symbolId, dependencyId, memberIndex} = matches[0]);
      } else if (related.some(member => member.status !== 'DECLARATION_CANDIDATE' || conditional(member))) {
        status = 'CONDITIONAL_OR_NESTED_IMPORT_UNRESOLVED';
      }
      reads.push({
        path: file, name: load.name, startByte: load.startByte, endByte: load.endByte,
        scopeName: load.scopeName, scopeLine: load.scopeLine, status,
        reason: status === 'SAME_SCOPE_OCCURRENCE_CANDIDATE' ? null : status,
        symbolId, dependencyId, memberIndex,
      });
    }
  }
  return reads;
}

export function joinPythonImportOccurrences({review, lexical} = {}) {
  const incomplete = {
    status: 'INCOMPLETE', reads: [], executed: false, runtimeResolution: 'NOT_EVALUATED',
    cacheReuseAuthorized: false, productionReady: false, deploymentAuthorized: false,
  };
  try {
    if (!review || review.schemaVersion !== 1 || review.status !== 'DECLARATION_CANDIDATES_REVIEWED' ||
        review.executed !== false || review.runtimeResolution !== 'NOT_EVALUATED' ||
        review.scope !== 'SUBMITTED_IMPORT_DECLARATION_CANDIDATES' ||
        typeof review.candidateSha256 !== 'string' || !digestText.test(review.candidateSha256)) fail();
    const reads = classifyImportOccurrences(review.members, lexical, review.revisionSha256);
    return {
      schemaVersion: 1, scope: 'SAME_SCOPE_IMPORT_OCCURRENCES', status: 'OCCURRENCES_CLASSIFIED',
      executed: false, runtimeResolution: 'NOT_EVALUATED', cacheReuseAuthorized: false,
      productionReady: false, deploymentAuthorized: false, revisionSha256: review.revisionSha256,
      candidateSha256: review.candidateSha256, reads, occurrenceSha256: hash([review.candidateSha256, reads]),
    };
  } catch {
    return incomplete;
  }
}

// A changed provider must invalidate the previous client observation.
// Declared dependency impact never becomes permission to reuse a result.
export function assessPythonReviewFreshness({review, impact} = {}) {
  const incomplete = {
    status: 'INCOMPLETE', stale: [], executed: false, runtimeResolution: 'NOT_EVALUATED',
    cacheReuseAuthorized: false, productionReady: false, deploymentAuthorized: false,
  };
  try {
    if (!review || review.status !== 'DECLARATION_CANDIDATES_REVIEWED' || !Array.isArray(review.members) ||
        !impact || impact.cacheReuseAuthorized !== false || impact.productionReady !== false ||
        impact.deploymentAuthorized !== false || !Array.isArray(impact.changed) || !Array.isArray(impact.recheck) ||
        !Array.isArray(impact.removed) || !Array.isArray(impact.unresolved)) fail();
    const touched = new Set([...impact.changed, ...impact.recheck, ...impact.removed, ...impact.unresolved]);
    const paths = new Set();
    for (const member of review.members) {
      if (typeof member.fromPath === 'string') paths.add(member.fromPath);
      if (typeof member.toPath === 'string') paths.add(member.toPath);
    }
    const stale = [...paths].filter(path => touched.has(path)).sort();
    return {
      schemaVersion: 1, status: stale.length ? 'PROVIDER_OBSERVATION_STALE' : 'NO_DECLARED_DEPENDENCY_IMPACT',
      stale, executed: false, runtimeResolution: 'NOT_EVALUATED', cacheReuseAuthorized: false,
      productionReady: false, deploymentAuthorized: false,
    };
  } catch {
    return incomplete;
  }
}

