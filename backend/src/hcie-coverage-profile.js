import {hcieMapReviewerKeySha256,verifySignedHcieMapReview} from './hcie-review-evidence.js';
import {createHash} from 'node:crypto';
import {resolve,relative,isAbsolute,sep} from 'node:path';
import {observeHcieStorageIdentity} from './hcie-storage-identity.js';
import {isDeepStrictEqual} from 'node:util';
import {deriveSchedulingManifest} from './hcie-scheduling-manifest.js';
import {createHcieDistributedRun} from './hcie-distributed-run.js';
import {HcieReductionStore,reductionNodeBudget} from './hcie-reduction-store.js';

const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sha = /^[a-f0-9]{64}$/;
const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

function coverageGrammarPolicy(configuration) {
  const enrolled = configuration?.reviewedGrammar;
  const custom = configuration?.options?.grammarEvidence;
  if (enrolled === undefined && custom === undefined) return null;
  const policySha256 = (enrolled ?? custom)?.policySha256;
  if (typeof policySha256 !== 'string' || !sha.test(policySha256) ||
      (enrolled !== undefined ? custom !== undefined || typeof enrolled?.lookup !== 'function'
        : typeof custom?.resolve !== 'function')) {
    throw Error('Invalid HCIE coverage grammar policy');
  }
  return hash([enrolled === undefined ? 'custom' : 'reviewed-native-v1', policySha256]);
}

function separateWorkers(collector, reviewer) {
  const ids = new Set(), credentials = new Set();
  for (const workers of [collector?.workers, reviewer?.workers]) {
    if (!Array.isArray(workers) || !workers.length || workers.length > 1024) return false;
    for (const worker of workers) {
      if (typeof worker?.workerId !== 'string' || !id.test(worker.workerId) ||
          typeof worker.token !== 'string' || !sha.test(worker.token) ||
          ids.has(worker.workerId) || credentials.has(worker.token)) return false;
      ids.add(worker.workerId);
      credentials.add(worker.token);
    }
  }
  return true;
}

export function createHcieCoverageProfile({
  profileId, environmentId, collector, reviewer, driveWorker, checkCapacity, maxSteps = 1000, timeoutMs = 30000,
} = {}) {
  const scope = collector?.options;
  const grammarPolicySha256 = coverageGrammarPolicy(collector);
  const sameScope = ['tenantId', 'revisionSha256', 'policySha256', 'expectedInventoryDigest', 'expectedFileCount',
    'maxTasks', 'maxSourceBytes', 'maxChunkBytes', 'fanout'];
  if (![profileId, environmentId].every(value => typeof value === 'string' && id.test(value)) ||
      !scope || !separateWorkers(collector, reviewer) || reviewer.incremental ||
      !sameScope.every(key => scope[key] === reviewer?.options?.[key]) ||
      grammarPolicySha256 !== coverageGrammarPolicy(reviewer) ||
      ![scope.revisionSha256, scope.policySha256, scope.expectedInventoryDigest].every(value => sha.test(value ?? '')) ||
      typeof collector.coordinatorPath !== 'string' || typeof reviewer?.coordinatorPath !== 'string' ||
      typeof scope.reductionPath !== 'string' || typeof reviewer.options.reductionPath !== 'string' ||
      resolve(collector.coordinatorPath) === resolve(reviewer.coordinatorPath) || resolve(scope.reductionPath) === resolve(reviewer.options.reductionPath) ||
      collector.runId === reviewer.runId || ['queue','chunks','inventory','store'].some(key=>collector[key]===reviewer[key]||typeof collector[key]?.storageIdentity!=='function'||typeof reviewer[key]?.storageIdentity!=='function') ||
      typeof driveWorker !== 'function' || typeof checkCapacity !== 'function' ||
      !Number.isSafeInteger(scope.maxTasks) || scope.maxTasks < 1 || scope.maxTasks > 100000 ||
      !Number.isSafeInteger(maxSteps) || maxSteps < 1 || maxSteps > 100000 ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 120000) {
    throw Error('Separate bounded HCIE coverage registrations required');
  }
  const policy = Object.fromEntries(sameScope.map(key => [key, scope[key]]));
  const registered = [collector, reviewer].map(configuration => ({
    ...configuration,
    workers: configuration.workers.map(worker => ({...worker})),
    options: {...configuration.options,
      ...(configuration.options.grammarEvidence ? {grammarEvidence: {...configuration.options.grammarEvidence}} : {})},
    ...(configuration.reviewedGrammar ? {reviewedGrammar: {...configuration.reviewedGrammar}} : {}),
  }));
  const signedAuthorities=registered.map(configuration=>configuration.mapReviewAuthority);
  const signedMode=signedAuthorities.some(a=>a!==undefined);
  if(signedMode){
    if(signedAuthorities.some(a=>!a||typeof a.reviewerId!=='string'||!id.test(a.reviewerId)||!sha.test(a.reviewerDefinitionSha256??'')))throw Error('Both independent map review authorities required');
    const keyIds=signedAuthorities.map(a=>hcieMapReviewerKeySha256(a.publicKey));
    if(new Set(keyIds).size!==2||signedAuthorities[0].reviewerId===signedAuthorities[1].reviewerId||signedAuthorities.some(a=>registered.some(cfg=>cfg.workers.some(w=>w.workerId===a.reviewerId))))throw Error('Distinct signed map reviewers required');
    for(let i=0;i<2;i++)registered[i].mapReviewAuthority=Object.freeze({...signedAuthorities[i]});
  }
  const reviewAuthority=report=>signedMode?(report?.incomplete||!report?.analyzed?'SIGNED_MAP_REVIEW_INCOMPLETE':'DISTINCT_ENROLLED_MAP_SIGNATURES_VERIFIED'):undefined;
  const reviewerPins=signedMode?signedAuthorities.map(a=>({reviewerId:a.reviewerId,reviewerDefinitionSha256:a.reviewerDefinitionSha256,keySha256:hcieMapReviewerKeySha256(a.publicKey)})):undefined;
  const roles = registered.map(configuration => configuration.workers.map(worker => worker.workerId).sort());
  const workerIds = new Set(roles.flat());
  const definitionSha256 = hash({kind: 'hcie-coverage', version: 4, profileId, environmentId, roles, ...policy,...(signedMode?{reviewerPins}:{}),
    ...(grammarPolicySha256 === null ? {} : {grammarPolicySha256}), maxSteps, timeoutMs});
  const contextMatches = context => context?.profileId === profileId && id.test(context.runId ?? '') &&
    context.revisionSha256 === policy.revisionSha256 && context.definitionSha256 === definitionSha256;
  const allowed = async signal => !signal?.aborted && await checkCapacity() === true && !signal?.aborted;
  const statusOf = report => report.incomplete ? 'FAILED' : 'PASSED';
  const enclosed=(root,path)=>{const rel=relative(root,path);return rel&&rel!=='..'&&!rel.startsWith('..'+sep)&&!isAbsolute(rel);};
  // Independently opened wrappers can still point at the same database or
  // source directory. Check actual backing identities, not object equality
  // or syntactically different paths, before collection and on every review.
  const retainedFileIdentities=new Map();
  async function assertSeparatedStorage(requireCompleted=false){
    const roles=[];
    for(const configuration of registered){
      const identities=await Promise.all(['inventory','chunks','queue','store'].map(key=>configuration[key].storageIdentity()));
      for(const path of [configuration.coordinatorPath,configuration.options.reductionPath]){
        const key=configuration.runId+':'+resolve(path),prior=retainedFileIdentities.get(key);
        try{
          const identity=observeHcieStorageIdentity(path);
          if(identity.links!=='1'||prior&&(prior.path!==identity.path||prior.device!==identity.device||prior.inode!==identity.inode))throw Error('HCIE backing file identity changed or aliased');
          retainedFileIdentities.set(key,identity);identities.push(identity);
        }catch(e){if(requireCompleted||prior||e.code!=='ENOENT')throw e;identities.push({path:resolve(path),kind:'file'});}
      }
      roles.push(identities);
    }
    const flat=roles.flat();
    for(let i=0;i<flat.length;i++)for(let j=i+1;j<flat.length;j++){
      const a=flat[i],b=flat[j];
      if(a.path===b.path||(a.device!==undefined&&a.device===b.device&&a.inode===b.inode)||
       (a.kind==='directory'&&enclosed(a.path,b.path))||(b.kind==='directory'&&enclosed(b.path,a.path)))throw Error('HCIE independent evidence stores are aliased');
    }
  }

  const deadline = signal => {
    const limit = AbortSignal.timeout(timeoutMs);
    return signal ? AbortSignal.any([signal, limit]) : limit;
  };

  async function recheck(configuration, report, signal) {
    if (report?.revisionSha256 !== policy.revisionSha256 || report.policySha256 !== policy.policySha256 ||
        report.inventoryDigest !== policy.expectedInventoryDigest || report.fileCount !== policy.expectedFileCount ||
        !Number.isSafeInteger(report.expectedCount) || report.expectedCount < 0 || report.expectedCount > policy.maxTasks) {
      throw Error('HCIE coverage revision or policy mismatch');
    }
    if (report.status !== 'REDUCED' || report.mapCoverageComplete !== true ||
        report.sourceCoverageComplete !== true || !report.expectedCount || report.productCertified !== false) {
      throw Error('HCIE coverage is incomplete');
    }
    // Reconstruct the task manifest from the sealed inventory. A valid tree
    // alone cannot establish that the original source and observations remain.
    const {inventory, chunks, queue, store} = configuration;
    inventory.assertSealed(report);
    queue.assertWorkerScope({...policy,runId: configuration.runId});
    const enrolled = new Set(configuration.workers.map(worker => worker.workerId));
    const manifest = await deriveSchedulingManifest({
      ...policy, inventory, chunks, checkCapacity, signal,
      verifySource: entry => store.verify(entry, {signal,checkCapacity,requirePrivateLink:true}),
    });
    if (Object.keys(manifest).some(key => manifest[key] !== report[key])) {
      throw Error('HCIE coverage does not match retained scheduling evidence');
    }
    let cursor = 0, reused = 0, page = [], position = 0;
    function reviewLeaf(node) {
      if(position===page.length){
        const batch=queue.page({after:cursor,limit:128});
        if(!Array.isArray(batch.entries)||batch.entries.length>128||
           batch.nextCursor!==(batch.entries.at(-1)?.cursor??cursor)||
           typeof batch.hasMore!=='boolean'||(batch.hasMore&&batch.entries.length!==128))return false;
        page=batch.entries;position=0;
      }
      const task=page[position++];
      if (!task || task.cursor !== ++cursor || task.state !== node.status ||
          ['taskId', 'chunkId', 'chunkSha256', 'manifestSha256', 'path', 'index'].some(key => task[key] !== node[key])) {
        return false;
      }
      const result = task.result;
      if (result?.reuseEvidence) {
        if (!configuration.incremental || result.reuseEvidence.dependencyPlanSha256 !== report.incrementalSha256) return false;
        reused++;
      } else if (result && !enrolled.has(result.workerId)) return false;
      if(signedMode&&task.state==='ANALYZED'&&!verifySignedHcieMapReview(result?.reviewEvidence,{tenantId:policy.tenantId,runId:configuration.runId,taskId:task.taskId,revisionSha256:task.revisionSha256,policySha256:task.policySha256},configuration.mapReviewAuthority))return false;
      return (!result || result.status === task.state) &&
        (result?.summary ?? null) === node.summary &&
        !workerIds.has(node.reviewEvidence?.reviewerId) &&
        isDeepStrictEqual(result?.reviewEvidence ?? null, node.reviewEvidence) &&
        isDeepStrictEqual(result?.reuseEvidence, node.reuseEvidence);
    }
    const reduction = new HcieReductionStore(configuration.options.reductionPath, {
      ...report, fanout: policy.fanout,
    });
    try {
      const counts = await reduction.verifyCoverage(report.rootId, {checkCapacity, signal, maxNodes: reductionNodeBudget(report.expectedCount,policy.fanout??32), reviewLeaf});
      if (counts.analyzed !== report.analyzed || counts.incomplete !== report.incomplete ||
          (position!==page.length||queue.page({after: cursor, limit: 1}).entries.length)) {
        throw Error('HCIE coverage summary disagrees with reduction');
      }
      if (configuration.incremental && (typeof report.incrementalSha256 !== 'string' || !sha.test(report.incrementalSha256))) {
        throw Error('Invalid HCIE coverage reuse policy');
      }
      const reuse = configuration.incremental ? {incrementalSha256: report.incrementalSha256, reused} : {};
      const expectedReport = {
        ...manifest, ...reuse, status: 'REDUCED', rootId: report.rootId, analyzed: counts.analyzed,
        incomplete: counts.incomplete, mapCoverageComplete: true, productCertified: false,
        ...(Object.hasOwn(report, 'outcomeSha256') ? {outcomeSha256: counts.outcomeSha256} : {}),
      };
      if (!isDeepStrictEqual(report, expectedReport)) throw Error('Unsubstantiated HCIE coverage fields');
      return counts;
    } finally { reduction.close(); }
  }

  async function collect(configuration, role, signal) {
    const run = createHcieDistributedRun({...configuration,checkCapacity,requirePrivateObjects:true});
    try {
      const {port} = await run.service.listen();
      for (let attempt = 0; attempt < maxSteps; attempt++) {
        if (!await allowed(signal)) throw Error('HCIE fixture capacity unavailable');
        const state = run.status();
        if (state.phase === 'DONE') break;
        if (['ANALYZE', 'REDUCE'].includes(state.phase)) {
          await driveWorker({role, origin: 'http://127.0.0.1:' + port, signal});
        }
        await run.step({signal});
      }
      const state = run.status();
      if (state.phase !== 'DONE' || !await allowed(signal)) throw Error('HCIE coverage budget exhausted');
      const report = state.report;
      const {outcomeSha256} = await recheck(configuration, report, signal);
      return {...report, outcomeSha256};
    } finally {
      run.service.server.closeAllConnections();
      if (run.service.server.listening) await new Promise(resolve => run.service.server.close(resolve));
      run.close();
    }
  }

  return Object.freeze({
    id: profileId, definitionSha256,
    async execute(context, signal) {
      if (!contextMatches(context)) throw Error('Unregistered HCIE coverage run');
      await assertSeparatedStorage();
      const report = await collect(registered[0], 'collector', deadline(signal));
      await assertSeparatedStorage();
      return {...context, testId: profileId, environmentId, status: statusOf(report),...(signedMode?{reviewAuthority:reviewAuthority(report),evidenceKind:'STATIC_SIGNED_HCIE_MAP_COVERAGE',executedCustomerSource:false}:{}),
        evidenceId: hash({runId: context.runId, report}), report};
    },
    async verify(observation, context, signal) {
      try {
        if (!contextMatches(context) || !contextMatches(observation) || observation.runId !== context.runId ||
            observation.testId !== profileId || observation.environmentId !== environmentId || observation.reviewAuthority!==reviewAuthority(observation.report) || (signedMode?(observation.evidenceKind!=='STATIC_SIGNED_HCIE_MAP_COVERAGE'||observation.executedCustomerSource!==false):observation.evidenceKind!==undefined||observation.executedCustomerSource!==undefined) ||
            observation.evidenceId !== hash({runId: context.runId, report: observation.report}) ||
            observation.status !== statusOf(observation.report)) return false;
        await assertSeparatedStorage();
        const limited = deadline(signal);
        const stored = await recheck(registered[0], observation.report, limited);
        if (stored.outcomeSha256 !== observation.report.outcomeSha256) return false;
        const reviewed = await collect(registered[1], 'reviewer', limited);
        await assertSeparatedStorage(true);
        const keys = ['inventoryDigest', 'expectedTaskDigest', 'expectedCount', 'analyzed', 'incomplete',
          'sourceCoverageComplete', 'status', 'outcomeSha256'];
        return !limited.aborted && keys.every(key => reviewed[key] === observation.report[key]);
      } catch { return false; }
    },
  });
}
