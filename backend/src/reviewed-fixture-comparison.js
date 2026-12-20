const sha = /^[a-f0-9]{64}$/;

// Compare only evidence independently reproduced by both registered profiles.
export async function compareReviewedFixtureRevisions({before, after, signal, findings} = {}) {
  const records = [before, after].map(entry => structuredClone(entry?.record));
  const profiles = [before?.profile, after?.profile];
  const contractSha256 = profiles[0]?.contractSha256;
  const result = (status, checks = []) => ({
    schemaVersion: 1, status, checks, productionReady: false, deploymentAuthorized: false
  });
  if (typeof contractSha256 !== 'string' || !sha.test(contractSha256) || profiles.some(profile =>
    profile?.contractSha256 !== contractSha256 || typeof profile.verify !== 'function')) {
    return result('CONTRACT_MISMATCH');
  }
  if (records.some(record => record?.state !== 'VERIFIED' || record.integrity !== true)) {
    return result('UNVERIFIED_EVIDENCE');
  }
  const [baseline, candidate] = records;
  if (baseline.runId === candidate.runId || baseline.revisionSha256 === candidate.revisionSha256) {
    return result('DISTINCT_REVISIONS_REQUIRED');
  }
  const observations = records.map(record => record.result?.observation);
  if (!observations[0] || !observations[1] || observations[0].evidenceId === observations[1].evidenceId) {
    return result('UNVERIFIED_EVIDENCE');
  }
  for (const [index, profile] of profiles.entries()) {
    try {
      if (signal?.aborted || await profile.verify(observations[index], records[index], signal) !== true || signal?.aborted) {
        return result('UNVERIFIED_EVIDENCE');
      }
    } catch {
      return result('UNVERIFIED_EVIDENCE');
    }
  }
  const prior = findings(observations[0].report);
  const current = findings(observations[1].report);
  if (!prior?.length || !current?.length) return result('UNVERIFIED_EVIDENCE');
  if (prior.length !== current.length || prior.some((item, index) => item.checkId !== current[index].checkId)) {
    return result('CONTRACT_MISMATCH');
  }
  return {
    ...result('REVIEWED_COMPARISON', prior.map((item, index) => {
      const failed = current[index].issues.length > 0;
      const status = item.issues.length
        ? failed ? 'FAILURE_PRESENT_IN_BOTH' : 'OBSERVED_FAILURE_CLEARED'
        : failed ? 'NEW_FAILURE_OBSERVED' : 'PASSED_IN_BOTH';
      return {checkId: item.checkId, status};
    })),
    contractSha256,
    before: {revisionSha256: baseline.revisionSha256, evidenceId: observations[0].evidenceId},
    after: {revisionSha256: candidate.revisionSha256, evidenceId: observations[1].evidenceId}
  };
}
