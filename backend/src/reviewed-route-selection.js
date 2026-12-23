import { assessRouteComparison } from './route-comparison-accounting.js';

// Select only among operator-enrolled routes with complete matched observations.
// This is offline selection, not authorization to invoke a provider.
export function selectReviewedRoute(workloads, observations, enrolledRoutes, limits) {
  if (!Array.isArray(enrolledRoutes) || enrolledRoutes.length < 2 || enrolledRoutes.length > 8 ||
      enrolledRoutes.some(id => typeof id !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(id)) ||
      new Set(enrolledRoutes).size !== enrolledRoutes.length ||
      !Number.isSafeInteger(limits?.latencyMs) || limits.latencyMs < 0 || limits.latencyMs > 600000 ||
      !Number.isSafeInteger(limits?.memoryBytes) || limits.memoryBytes < 0 || limits.memoryBytes > 8 * 1024 ** 3) {
    throw new Error('Invalid route enrollment or limits');
  }
  const comparison = assessRouteComparison(workloads, observations);
  const enrolled = new Set(enrolledRoutes);
  if (comparison.results.some(row => !enrolled.has(row.routeId))) throw new Error('Unenrolled route observation');
  const candidates = enrolledRoutes.map(routeId => {
    const rows = comparison.results.filter(row => row.routeId === routeId);
    const eligible = rows.length === workloads.length && rows.every(row =>
      row.category === 'match' && row.policy === 'ADHERED' && !row.fallback &&
      row.latencyMs <= limits.latencyMs && row.memoryBytes <= limits.memoryBytes);
    return {routeId, eligible, worstLatencyMs: Math.max(0, ...rows.map(row => row.latencyMs)),
      worstMemoryBytes: Math.max(0, ...rows.map(row => row.memoryBytes))};
  });
  const complete = comparison.results.length === workloads.length * enrolledRoutes.length;
  const ranked = candidates.filter(row => row.eligible).sort((a,b) =>
    a.worstLatencyMs - b.worstLatencyMs || a.worstMemoryBytes - b.worstMemoryBytes ||
    (a.routeId < b.routeId ? -1 : a.routeId > b.routeId ? 1 : 0));
  const selectedRoute = complete ? ranked[0]?.routeId ?? null : null;
  return {schemaVersion: 1, scope: 'Offline selection from supplied observations',
    status: selectedRoute === null ? 'NO_QUALIFIED_ROUTE' : 'ROUTE_SELECTED',
    selectedRoute, candidates, comparison, executionAuthorized: false, productionReady: false};
}
