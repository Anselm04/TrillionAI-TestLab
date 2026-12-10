// Compare matched route observations. Vendor rank is rejected, not used as quality.
// This does not select a route, call a model, or qualify production routing.
const idPattern = /^[A-Za-z0-9._:-]{1,128}$/;
const digest = /^[a-f0-9]{64}$/;
const forbidden = new Set(['rank', 'vendorRank', 'qualityRank', 'score', 'preference']);

export function assessRouteComparison(workloads, observations) {
  if (!Array.isArray(workloads) || workloads.length < 1 || workloads.length > 100 || !Array.isArray(observations) || observations.length > workloads.length * 8) {
    throw new Error('Invalid route comparison inputs');
  }
  const expected = new Map();
  for (const workload of workloads) {
    if (typeof workload?.id !== 'string' || !idPattern.test(workload.id) || expected.has(workload.id) || typeof workload.expected !== 'string' || !digest.test(workload.expected)) {
      throw new Error('Invalid or duplicate workload');
    }
    expected.set(workload.id, workload.expected);
  }
  const seen = new Set();
  const byWorkload = new Map();
  for (const observation of observations) {
    if (!observation || typeof observation !== 'object' || Object.keys(observation).some(key => forbidden.has(key))) {
      throw new Error('Vendor rank cannot decide route quality');
    }
    const key = `${observation.workloadId}\0${observation.routeId}`;
    if (!expected.has(observation.workloadId) || typeof observation.routeId !== 'string' || !idPattern.test(observation.routeId) || seen.has(key)) {
      throw new Error('Invalid or duplicate route observation');
    }
    if (!['MATCH_DIGEST', 'MISMATCH', 'TIMEOUT', 'INFRASTRUCTURE_ERROR'].includes(observation.actual) ||
        !Number.isSafeInteger(observation.latencyMs) || observation.latencyMs < 0 || observation.latencyMs > 600000 ||
        !Number.isSafeInteger(observation.memoryBytes) || observation.memoryBytes < 0 || observation.memoryBytes > 8 * 1024 * 1024 * 1024 ||
        typeof observation.fallback !== 'boolean' || !['ADHERED', 'VIOLATED', 'UNKNOWN'].includes(observation.policy)) {
      throw new Error('Invalid route measurement');
    }
    if (observation.actual === 'MATCH_DIGEST' && observation.digest !== expected.get(observation.workloadId)) {
      throw new Error('Matched digest does not equal the independent expected value');
    }
    seen.add(key);
    const rows = byWorkload.get(observation.workloadId) ?? [];
    rows.push(observation);
    byWorkload.set(observation.workloadId, rows);
  }
  const counts = {match: 0, mismatch: 0, timeout: 0, infrastructureError: 0, fallback: 0, policyViolation: 0, policyUnknown: 0, missingRoute: 0};
  const results = [];
  for (const [workloadId, want] of expected) {
    const rows = byWorkload.get(workloadId) ?? [];
    if (rows.length < 2) counts.missingRoute++;
    for (const row of rows) {
      const category = row.policy === 'VIOLATED' ? 'policyViolation'
        : row.actual === 'TIMEOUT' ? 'timeout'
        : row.actual === 'INFRASTRUCTURE_ERROR' ? 'infrastructureError'
        : row.actual === 'MISMATCH' ? 'mismatch'
        : 'match';
      counts[category]++;
      if (row.fallback) counts.fallback++;
      if (row.policy === 'UNKNOWN') counts.policyUnknown++;
      results.push({
        workloadId, routeId: row.routeId, expected: want, actual: row.actual, category,
        latencyMs: row.latencyMs, memoryBytes: row.memoryBytes, fallback: row.fallback, policy: row.policy,
      });
    }
  }
  const failed = counts.mismatch || counts.policyViolation || counts.timeout || counts.infrastructureError;
  const incomplete = counts.missingRoute || counts.policyUnknown || observations.length === 0;
  return {
    schemaVersion: 1,
    scope: 'Supplied matched-route measurements only',
    status: failed ? 'ROUTE_COMPARISON_FAILED' : incomplete ? 'ROUTE_COMPARISON_INCOMPLETE' : 'ROUTE_COMPARISON_RECORDED',
    selectedRoute: null,
    counts,
    results,
    productionReady: false,
    deploymentAuthorized: false,
  };
}
