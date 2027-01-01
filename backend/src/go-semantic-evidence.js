import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {canonicalGoSample, canonicalGoSyntaxReport, goSampleDefinition, verifyGoSampleDecision} from './go-sample-assurance.js';
import {createSemanticEvidenceBundle} from './semantic-evidence.js';
import {reviewSemanticSources} from './semantic-source-review.js';

const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const sha = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const invalid = () => { throw Error('Unverified Go semantic evidence'); };
const profile = 'go-1.27.5-syntax-sample';
const pinKeys = ['analyzerSha256', 'grammarSha256', 'runtimeSha256'];

function toolchain(pins) {
  if (!pinKeys.every(key => sha(pins?.[key])) || Object.keys(pins).length !== pinKeys.length) invalid();
  return {
    analyzerId: 'testlab-go-syntax', analyzerVersion: '1', analyzerSha256: pins.analyzerSha256,
    grammarId: 'go/parser', grammarVersion: 'go1.27.5', grammarSha256: pins.grammarSha256,
    runtimeSha256: pins.runtimeSha256
  };
}

// The signed syntax profile reports whole top-level declarations. A grouped
// var, type or const has no member names in this profile. Never synthesize
// them from the source text. Check even the ranges with no v2 symbol record.
function project(report, sample, scope, inventoryEntries, pins) {
  const {source, sourceSha256, path} = sample;
  const symbols = [];
  let position = 0, line = 1;
  const lineAt = offset => {
    while (position < offset) if (source[position++] === 10) line++;
    return line;
  };
  for (const row of report.declarations) {
    const {kind, name, startByte, endByte, startLine, endLine} = row;
    const named = kind === 'FUNCTION' || kind === 'METHOD';
    const keyword = named ? 'func' : kind;
    if (startByte < position || startByte >= endByte || endByte > source.length ||
        (source[startByte] & 192) === 128 || (source[endByte] & 192) === 128 ||
        (source[endByte - 1] === 13 && source[endByte] === 10) ||
        lineAt(startByte) !== startLine || lineAt(endByte - 1) !== endLine ||
        source.toString('utf8', startByte, startByte + keyword.length) !== keyword ||
        named !== (name !== undefined)) invalid();
    lineAt(endByte);
    if (!named || name === '_' || (kind === 'FUNCTION' && name === 'init')) continue;
    symbols.push({
      symbolId: hash(['testlab-go-declaration-v1', path, sourceSha256, kind, name, startByte, endByte]),
      name, kind, path, sourceSha256, startByte, endByte, startLine, endLine,
      scopeId: null, exported: /^[A-Z]/.test(name), visibilityBasis: 'GO_EXPORTED_IDENTIFIER_SPELLING'
    });
  }
  // v2 represents a dependency edge once. Keep the full ordered occurrence
  // list in the signed report for the independent replay comparison.
  const dependencies = Array.from(new Set(report.imports), requested => ({
    kind: 'GO_IMPORT', fromPath: path, toPath: null, status: 'UNRESOLVED', requested,
    unresolvedReason: 'PACKAGE_AND_BUILD_SELECTION_NOT_EVALUATED'
  }));
  return createSemanticEvidenceBundle({
    schemaVersion: 2, ...scope, inventoryEntries,
    sourceFiles: [{path, sourceSha256, bytes: source.length, language: 'go',
      languageVersion: 'go1.27.5', parseStatus: 'PARSED', frameworks: [], toolchain: toolchain(pins)}],
    symbols, references: [], dependencies, completedCapabilities: []
  });
}

// Trusted coordinator inputs: the sealed inventory, original journal receipt,
// enrollment keys, toolchain pins and a callback to replay the registered
// parser. The sample decision itself only binds its Go version, not the build.
export async function reviewGoSemanticEvidence({
  sample, expected, observation, reviewed, inventoryEntries, workerPublicKey, reviewerPublicKey,
  approvedToolchain, replay, store, checkCapacity, signal
} = {}) {
  signal?.throwIfAborted();
  if (typeof replay !== 'function' || typeof checkCapacity !== 'function' ||
      workerPublicKey?.type !== 'public' || reviewerPublicKey?.type !== 'public' ||
      !Array.isArray(inventoryEntries) || inventoryEntries.length !== 1 ||
      inventoryEntries[0]?.status !== 'INDEXED' || inventoryEntries[0].reason !== null) invalid();
  const bound = canonicalGoSample(sample);
  const {tenantId, runId, revisionSha256, policySha256, inventoryDigest, profileId, definitionSha256} = expected ?? {};
  if (!bound.path.isWellFormed() || /[\x00-\x1f\x7f]/.test(bound.path) ||
      /\r(?!\n)/.test(bound.source.toString('utf8')) ||
      profileId !== profile || definitionSha256 !== goSampleDefinition(bound) ||
      revisionSha256 !== bound.revisionSha256 || observation?.status !== 'PASSED' ||
      observation.runId !== runId || observation.evidenceId !== runId || observation.profileId !== profile ||
      observation.definitionSha256 !== definitionSha256 || observation.revisionSha256 !== revisionSha256) invalid();
  const {report, attestation, independentReport, decision} = reviewed ?? {};
  if (report?.status !== 'PARSED' || decision?.body?.decision !== 'ACCEPTED' ||
      decision.body.observationStatus !== 'PARSED' || !verifyGoSampleDecision({
        report, attestation, independentReport, decision, sample: bound, expected, workerPublicKey, reviewerPublicKey
      }) || observation.reportSha256 !== hash(report) || observation.attestationSha256 !== hash(attestation)) invalid();

  const scope = {tenantId, runId, revisionSha256, policySha256, inventoryDigest};
  const original = canonicalGoSyntaxReport(report, bound);
  const pins = structuredClone(approvedToolchain);
  const decisionSha256 = hash(decision), reportSha256 = hash(original);
  const bundle = project(original, bound, scope, inventoryEntries, pins);
  if (Object.hasOwn(expected, 'bundleSha256') && expected.bundleSha256 !== bundle.bundleSha256) invalid();
  if (await checkCapacity() !== true) throw Error('Go semantic replay paused');
  signal?.throwIfAborted();
  const result = await replay({sample: canonicalGoSample(bound), signal});
  signal?.throwIfAborted();
  const repeated = canonicalGoSyntaxReport(result?.report, bound);
  if (result?.truncated !== false || !isDeepStrictEqual(result.toolchain, pins) ||
      !isDeepStrictEqual(repeated, original) ||
      project(repeated, bound, scope, bundle.inventoryEntries, pins).bundleSha256 !== bundle.bundleSha256) invalid();

  const sourceReview = await reviewSemanticSources({
    bundle, store, expected: {...scope, bundleSha256: bundle.bundleSha256}, signal, checkCapacity,
    maxFiles: 1, maxFileBytes: 1048576, maxTotalBytes: 1048576, maxRecords: 20000
  });
  if (sourceReview.status !== 'SOURCE_RANGES_VERIFIED' || sourceReview.verifiedFiles !== 1 ||
      sourceReview.verifiedBytes !== bound.source.length || sourceReview.verifiedSymbols !== bundle.symbols.length) invalid();
  return Object.freeze({
    scope: 'SINGLE_FILE_GO_SYNTAX_PROJECTION', decisionSha256, reportSha256, bundle, sourceReview,
    declarations: Object.freeze(original.declarations.map(row => Object.freeze(row))),
    declarationsWithoutSymbols: original.declarations.length - bundle.symbols.length,
    importOccurrenceCount: original.imports.length, uniqueImportPathCount: bundle.dependencies.length,
    executed: false, semanticAnalysis: 'NOT_IMPLEMENTED', resolutionVerified: false,
    productionReady: false, deploymentAuthorized: false
  });
}
