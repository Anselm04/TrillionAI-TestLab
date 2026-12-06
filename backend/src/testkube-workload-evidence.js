import {createHash} from 'node:crypto';
import {isAbsolute} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';

const namespacePattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const uidPattern = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const jobPattern = /^[a-z0-9][a-z0-9-]{10,126}[a-z0-9]$/;
const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

function canonical(value) {
 if (Array.isArray(value)) return value.map(canonical);
 if (value && typeof value === 'object') {
  return Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])]));
 }
 return value;
}

// Compute this from the admitted Job's workload specification in the
// qualification environment and pin it in the operator's profile.
export function testkubeWorkloadFixtureDigest(spec, jobName) {
 if (!spec || !jobPattern.test(jobName ?? '')) throw Error('Missing workload fixture');
 // Testkube uses the execution ID in container names and claim references.
 const canonicalSpec = JSON.stringify(canonical(spec)).replaceAll(jobName, '<execution-id>');
 return createHash('sha256').update(canonicalSpec).digest('hex');
}

export function createTestkubeKubernetesWitness({
 binary, kubeconfig, context, namespace, runCommand = runBoundedProcess
} = {}) {
 if (typeof binary !== 'string' || !isAbsolute(binary) || typeof kubeconfig !== 'string' || !isAbsolute(kubeconfig) ||
     typeof context !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(context) ||
     typeof namespace !== 'string' || !namespacePattern.test(namespace) || typeof runCommand !== 'function') {
  throw Error('Invalid isolated Kubernetes witness configuration');
 }
 async function read(args, signal, mayBeAbsent = false) {
  const result = await runCommand({
   binary, args:['--kubeconfig',kubeconfig,'--context',context,'--namespace',namespace,
    '--request-timeout=5s','get', ...args,'-o','json'],
   timeoutMs:8000, outputLimit:262144, signal
  });
  if (result.status !== 'COMMAND_SUCCEEDED' || result.outputTruncated || signal?.aborted) {
   throw Error('Independent Kubernetes read did not complete');
  }
  if (mayBeAbsent && result.output.trim() === '') return null;
  return JSON.parse(result.output);
 }
 async function readJob(execution, scope, signal) {
  if (execution?.engine !== 'testkube-v1.16.0' || execution.testName !== scope?.testName ||
      typeof execution.executionId !== 'string' || !jobPattern.test(execution.executionId)) {
   throw Error('Invalid pinned workload identity');
  }
  const jobName = execution.executionId;
  const job = await read(['job', jobName, '--ignore-not-found'], signal, true);
  if (!job) return null;
  const {uid:jobUid} = job.metadata ?? {};
  const expectedContainers = job.spec?.template?.spec?.containers?.filter(container => container.name === jobName) ?? [];
  if (job.kind !== 'Job' || job.metadata?.namespace !== namespace || job.metadata.name !== jobName ||
      typeof jobUid !== 'string' || !uidPattern.test(jobUid) ||
      job.metadata.labels?.['test-name'] !== scope.testName ||
      testkubeWorkloadFixtureDigest(job.spec?.template?.spec, jobName) !== scope.fixtureSha256 ||
      expectedContainers.length !== 1 ||
      !/@sha256:[a-f0-9]{64}$/.test(expectedContainers[0].image ?? '')) {
   throw Error('Unverified Kubernetes Job or fixture');
  }
  return {job,jobName,jobUid,container:expectedContainers[0]};
 }
 const readOwnedPods = (uid,signal) => read(['pods','--selector=batch.kubernetes.io/controller-uid=' + uid,'--chunk-size=8'],signal);
 async function observe(execution, scope, signal) {
  const observed = await readJob(execution,scope,signal);
  if (!observed) throw Error('Independent workload unavailable');
  const {job,jobName,jobUid,container} = observed;
  const conditions = job.status?.conditions?.filter(condition =>
   ['Complete','Failed'].includes(condition.type) && condition.status === 'True') ?? [];
  if (conditions.length !== 1) throw Error('Workload has not reached a terminal state');
  const list = await readOwnedPods(jobUid, signal);
  if (!Array.isArray(list.items) || list.metadata?.continue || list.items.length !== 1) {
   throw Error('Ambiguous Kubernetes workload');
  }
  const [pod] = list.items;
  if (pod.kind !== 'Pod' || pod.metadata?.namespace !== namespace || !['Succeeded','Failed'].includes(pod.status?.phase) ||
      typeof pod.metadata.uid !== 'string' || !uidPattern.test(pod.metadata.uid) ||
      !pod.metadata.ownerReferences?.some(owner => owner.controller === true && owner.kind === 'Job' &&
       owner.uid === jobUid && owner.name === jobName)) throw Error('Independent workload ownership mismatch');
  const observedContainers = pod.spec?.containers?.filter(container => container.name === jobName) ?? [];
  if (observedContainers.length !== 1 ||
      hash(canonical(observedContainers[0])) !== hash(canonical(container))) {
   throw Error('Kubernetes Pod executable mismatch');
  }
  const containers = pod.status?.containerStatuses?.filter(container => container.name === jobName) ?? [];
  const termination = containers[0]?.state?.terminated;
  const expectedJobCondition = termination?.exitCode === 0 ? 'Complete' : 'Failed';
  const expectedPodPhase = termination?.exitCode === 0 ? 'Succeeded' : 'Failed';
  if (containers.length !== 1 || !Number.isInteger(termination?.exitCode) ||
      termination.exitCode < 0 || termination.exitCode > 255 ||
      conditions[0].type !== expectedJobCondition || pod.status.phase !== expectedPodPhase) {
   throw Error('Workload termination unavailable');
  }
  const fact = {
   runId:scope.runId, revisionSha256:scope.revisionSha256, definitionSha256:scope.definitionSha256,
   fixtureSha256:scope.fixtureSha256, environmentId:scope.environmentId, executionId:jobName,
   engineExecutionName:execution.engineExecutionName, namespace, jobUid, podUid:pod.metadata.uid, exitCode:termination.exitCode
  };
  return {...fact, artifactSha256:hash(fact)};
 }
 return {
  collectEvidence: observe,
  async captureWorkload(execution, scope, signal) {
   const found = await readJob(execution,scope,signal);
   return found ? {namespace, jobName:found.jobName, jobUid:found.jobUid} : null;
  },
  async verifyEvidence(report, scope, signal) {
   try {
    const witnessed = await observe(report.execution, scope, signal);
    return hash(witnessed) === hash(report.evidence);
   } catch { return false; }
  },
  async verifyStopped(execution, scope, signal, prior) {
   try {
    const found = await readJob(execution,scope,signal);
    if (found) {
     if (prior && (prior.jobUid !== found.jobUid || prior.jobName !== found.jobName || prior.namespace !== namespace)) return false;
     const current = await observe(execution,scope,signal);
     return current.jobUid === found.jobUid;
    }
    if (prior?.namespace !== namespace || prior.jobName !== execution.executionId || !uidPattern.test(prior.jobUid ?? '')) return false;
    const list = await readOwnedPods(prior.jobUid,signal);
    return Array.isArray(list.items) && !list.metadata?.continue && list.items.length === 0;
   } catch { return false; }
  }
 };
}
