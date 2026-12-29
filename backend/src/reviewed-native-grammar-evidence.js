import {createHash} from 'node:crypto';
import {reviewedParserEvidence} from './reviewed-parser-evidence.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const sha = /^[a-f0-9]{64}$/;
const failure = 'Reviewed native grammar syntax evidence required';

export async function createReviewedNativeGrammarEvidence({runtime, observation, expected, source, signal} = {}) {
  if (!(source instanceof Uint8Array) || source.length < 1 || source.length > 65536) throw Error(failure);
  const bytes = Buffer.from(source);
  const sourceSha256 = hash(bytes);
  return reviewedParserEvidence({runtime, observation, expected, signal, failure,
    definition: 'reviewed-native-grammar-v1',
    project(report, request) {
      if (report?.schemaVersion !== 1 || report.status !== 'PARSED' || report.executed !== false ||
          report.productionReady !== false || report.semanticAnalysis !== 'NOT_IMPLEMENTED' ||
          request.profileId !== 'grammar-syntax:' + report.language || !sha.test(request.revisionSha256 ?? '') ||
          report.sourceSha256 !== sourceSha256 || report.sourceBytes !== bytes.length ||
          !sha.test(report.toolchainSha256 ?? '') || !Array.isArray(report.nodes) ||
          report.nodes.length < 1 || report.nodes.length > 2048 || report.nodes[0]?.[0] !== -1) throw Error(failure);

      const topLevelNodes = [];
      let cursor = 0;
      let line = 1;
      let previousEnd = 0;
      const lineAt = target => {
        while (cursor < target) if (bytes[cursor++] === 10) line++;
        return line;
      };
      for (const [parent, startByte, endByte, kind, , error, missing] of report.nodes) {
        if (error || missing) throw Error(failure);
        if (parent !== 0 || startByte === endByte) continue;
        if (!Number.isSafeInteger(startByte) || !Number.isSafeInteger(endByte) || startByte < previousEnd ||
            endByte <= startByte || endByte > bytes.length || typeof kind !== 'string' || !kind) throw Error(failure);
        const range = {kind, startByte, endByte, startLine: lineAt(startByte), endLine: lineAt(endByte - 1)};
        topLevelNodes.push({nodeId: hash(JSON.stringify([sourceSha256, range])), ...range});
        previousEnd = endByte;
      }
      return {
        schemaVersion: 1,
        revisionSha256: request.revisionSha256,
        sourcePath: report.sourcePath,
        sourceSha256,
        language: report.language,
        languageVersion: 'NOT_DETERMINED',
        // The approved toolchain fingerprint commits to the worker and grammar,
        // or to the compiler binary when the grammar is embedded.
        analyzerSha256: report.toolchainSha256,
        grammarSha256: report.toolchainSha256,
        topLevelNodes,
      };
    },
  });
}
