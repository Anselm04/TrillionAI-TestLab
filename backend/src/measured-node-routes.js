import {fileURLToPath} from 'node:url';
import {isAbsolute} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
import {selectReviewedRoute} from './reviewed-route-selection.js';

const worker = fileURLToPath(new URL('../tools/measure-node-route.mjs', import.meta.url));
const sha = /^[a-f0-9]{64}$/;

// The operator enrolls trusted local modules and reviews execution policy.
// A child process provides measurement and lifecycle bounds, not a sandbox.
export async function measureReviewedNodeRoutes({
  workloads, routes, limits, reviewPolicy, timeoutMs = 5000, deadlineMs = 30000, signal,
} = {}) {
  if (!Array.isArray(routes) || !Array.isArray(workloads) || routes.length * workloads.length > 32 ||
      typeof reviewPolicy !== 'function' ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 10 || timeoutMs > 60000 ||
      !Number.isSafeInteger(deadlineMs) || deadlineMs < timeoutMs || deadlineMs > 120000 ||
      !Array.from(routes).every(route => typeof route?.modulePath === 'string' &&
        isAbsolute(route.modulePath) && !route.modulePath.includes('\0') && route.modulePath.length <= 4096 &&
        typeof route.moduleSha256 === 'string' && sha.test(route.moduleSha256))) {
    throw Error('Invalid measured route enrollment');
  }
  const enrolled = routes.map(({id, modulePath, moduleSha256}) => ({id, modulePath, moduleSha256}));
  const routeIds = enrolled.map(({id}) => id);
  const budgets = {...limits};
  const cases = Array.from(workloads, workload => {
    const input = JSON.stringify(workload?.input);
    if (typeof input !== 'string' || Buffer.byteLength(input) > 8192) throw Error('Invalid route workload input');
    return {id: workload.id, expected: workload.expected, input};
  });
  // Reject malformed enrollments and oracles before running any command.
  selectReviewedRoute(cases, [], routeIds, budgets);
  const deadline = AbortSignal.timeout(deadlineMs);
  const bounded = signal ? AbortSignal.any([signal, deadline]) : deadline;
  const observations = [];
  const unmeasured = [];
  for (const workload of cases) {
    for (const route of enrolled) {
      const identity = {workloadId: workload.id, routeId: route.id};
      if (bounded.aborted) {
        unmeasured.push({...identity, status: 'NOT_EXECUTED'});
        continue;
      }
      const result = await runBoundedProcess({
        binary: process.execPath, args: ['--max-old-space-size=128', worker,
          route.modulePath, route.moduleSha256, workload.input], signal: bounded,
        timeoutMs, outputLimit: 4096,
      });
      if (result.status !== 'COMMAND_SUCCEEDED' || result.outputTruncated || !result.terminationConfirmed) {
        unmeasured.push({...identity, status: result.outputTruncated ? 'OUTPUT_TRUNCATED' : result.status});
        if (!result.terminationConfirmed) throw Error('Route process termination unconfirmed');
        continue;
      }
      let measured;
      try { measured = JSON.parse(result.output); } catch { /* malformed worker output */ }
      if (!measured || typeof measured.digest !== 'string' || !sha.test(measured.digest) ||
          !Number.isSafeInteger(measured.memoryBytes) || measured.memoryBytes < 1 ||
          measured.memoryBytes > 8 * 1024 ** 3) {
        unmeasured.push({...identity, status: 'MEASUREMENT_INVALID'});
        continue;
      }
      const sample = {...identity, moduleSha256: route.moduleSha256, latencyMs: result.elapsedMs,
        memoryBytes: measured.memoryBytes, digest: measured.digest};
      const decision = await reviewPolicy({...sample}, bounded);
      const policy = bounded.aborted ? 'UNKNOWN' : decision === true ? 'ADHERED' : decision === false ? 'VIOLATED' : 'UNKNOWN';
      observations.push({...sample, actual: sample.digest === workload.expected ? 'MATCH_DIGEST' : 'MISMATCH',
        policy, fallback: false});
    }
  }
  const selection = selectReviewedRoute(cases, observations, routeIds, budgets);
  return {
    schemaVersion: 1, scope: 'Local trusted Node.js route measurements',
    measurement: {latency: 'Child process elapsed time including startup', memory: 'Child peak resident set size'},
    observations, unmeasured, selection, productionReady: false,
  };
}
