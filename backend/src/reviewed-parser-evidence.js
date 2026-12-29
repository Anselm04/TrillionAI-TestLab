import {createHash} from 'node:crypto';

const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

// A parser report is consumed only after the existing stored-bundle verifier
// accepts it. Recheck the same bundle when the chunk store requests review.
export async function reviewedParserEvidence({runtime, observation, expected, signal, project, definition, failure}) {
  if (typeof runtime?.readBundle !== 'function' || typeof runtime?.verifyStored !== 'function' ||
      observation?.status !== 'PASSED' || !expected?.runId) throw Error(failure);

  signal?.throwIfAborted();
  const request = structuredClone(expected);
  const recorded = structuredClone(observation);
  const read = async () => {
    const bundle = await runtime.readBundle(request.runId);
    if (!await runtime.verifyStored(recorded, request, bundle)) throw Error(failure);
    return bundle;
  };
  const initial = await read();
  signal?.throwIfAborted();
  const parserEvidence = project(initial.report, request);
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
        accepted: true, parserEvidenceSha256, reviewerId,
        reviewerDefinitionSha256: digest([definition, request.definitionSha256, reviewerId]),
      };
    },
  };
}
