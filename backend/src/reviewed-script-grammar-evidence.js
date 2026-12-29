import {createHash} from 'node:crypto';
import {reviewedParserEvidence} from './reviewed-parser-evidence.js';
import {PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256, PINNED_TYPESCRIPT_VERSION} from './typescript-syntax.js';

const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const failure = 'Reviewed script syntax evidence required';

export async function createReviewedScriptGrammarEvidence({runtime, observation, expected, signal} = {}) {
  return reviewedParserEvidence({runtime, observation, expected, signal, failure,
    definition: 'reviewed-script-syntax-v1',
    project(report, request) {
      const language = report.language;
      if (!['javascript', 'typescript'].includes(language) ||
          request.profileId !== `isolated-${language}-6.0.3-syntax` ||
          report.parseStatus !== 'PARSED' || report.executed !== false ||
          report.compiler?.implementationSha256 !== PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256 ||
          report.languageVersion !== `typescript@${PINNED_TYPESCRIPT_VERSION}` || !Array.isArray(report.topLevelNodes)) {
        throw Error(failure);
      }
      return {
        schemaVersion: 1,
        revisionSha256: request.revisionSha256,
        sourcePath: report.sourcePath,
        sourceSha256: report.sourceSha256,
        language,
        languageVersion: report.languageVersion,
        analyzerSha256: report.compiler.implementationSha256,
        grammarSha256: report.compiler.implementationSha256,
        topLevelNodes: report.topLevelNodes.map(({kind, startByte, endByte, startLine, endLine}) => {
          const range = {kind, startByte, endByte, startLine, endLine};
          return {nodeId: digest([report.sourceSha256, range]), ...range};
        }),
      };
    },
  });
}
