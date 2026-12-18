import {createHash} from 'node:crypto';
import {PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256, PINNED_TYPESCRIPT_VERSION} from './typescript-syntax.js';

const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

export async function createReviewedScriptGrammarEvidence({runtime, observation, expected, signal} = {}) {
  if (typeof runtime?.readBundle !== 'function' || typeof runtime?.verifyStored !== 'function' ||
      observation?.status !== 'PASSED' || !expected?.runId) throw Error('Reviewed script syntax evidence required');

  signal?.throwIfAborted();
  const request = structuredClone(expected);
  const recorded = structuredClone(observation);
  const read = async () => {
    const bundle = await runtime.readBundle(request.runId);
    if (!await runtime.verifyStored(recorded, request, bundle)) throw Error('Reviewed script syntax evidence required');
    return bundle;
  };
  const initial = await read();
  signal?.throwIfAborted();
  const report = initial.report;
  const language = report.language;
  if (!['javascript', 'typescript'].includes(language) ||
      request.profileId !== `isolated-${language}-6.0.3-syntax` ||
      report.parseStatus !== 'PARSED' || report.executed !== false ||
      report.compiler?.implementationSha256 !== PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256 ||
      report.languageVersion !== `typescript@${PINNED_TYPESCRIPT_VERSION}` || !Array.isArray(report.topLevelNodes)) {
    throw Error('Reviewed script syntax evidence required');
  }

  const parserEvidence = {
    schemaVersion: 1,
    revisionSha256: request.revisionSha256,
    sourcePath: report.sourcePath,
    sourceSha256: report.sourceSha256,
    language,
    languageVersion: report.languageVersion,
    analyzerSha256: report.compiler.implementationSha256,
    // TypeScript ships its grammar implementation in the pinned compiler.
    grammarSha256: report.compiler.implementationSha256,
    topLevelNodes: report.topLevelNodes.map(({kind, startByte, endByte, startLine, endLine}) => {
      const range = {kind, startByte, endByte, startLine, endLine};
      return {nodeId: digest([report.sourceSha256, range]), ...range};
    }),
  };
  const expectedDigest = digest(parserEvidence);

  return {
    parserEvidence,
    async verifyParserEvidence({parserEvidence: candidate, parserEvidenceSha256, signal: reviewSignal}) {
      if (reviewSignal?.aborted || parserEvidenceSha256 !== expectedDigest || digest(candidate) !== expectedDigest) {
        return {accepted: false};
      }
      const bundle = await read();
      if (reviewSignal?.aborted) return {accepted: false};
      const reviewerId = bundle.decision.body.reviewerKeyId;
      return {
        accepted: true,
        parserEvidenceSha256,
        reviewerId,
        reviewerDefinitionSha256: digest(['reviewed-script-syntax-v1', request.definitionSha256, reviewerId]),
      };
    },
  };
}
