// The original job context is the only scope a worker receipt may restore.
// The registered runtime looks up the receipt without dispatching new work.
export async function recoverReviewedNodeRun({job, journal, runtime, signal}) {
  if (signal?.aborted || !job?.integrity || job.state !== 'BLOCKED' ||
      !['INTERRUPTED_EXECUTION_REQUIRES_REVIEW', 'EXECUTION_OR_VERIFICATION_FAILED', 'CANCEL_REQUESTED'].includes(job.result?.reason) ||
      typeof runtime?.recover !== 'function') return null;
  const {runId, profileId, definitionSha256, revisionSha256} = job;
  const restored = await runtime.recover({runId, profileId, definitionSha256, revisionSha256}, signal);
  if (!restored || signal?.aborted) return null;
  const recovered = await journal.confirmRecovered({
    runId, observation: restored.observation,
    verifyStored: async (observation, expected) =>
      !signal?.aborted && await runtime.verifyStored(observation, expected, restored.bundle) === true && !signal?.aborted,
  });
  return recovered ? {job: recovered, bundle: restored.bundle} : null;
}
