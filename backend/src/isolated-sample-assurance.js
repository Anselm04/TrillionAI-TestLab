import {integerModelLanguages} from './integer-model-language-registry.js';
import {createHash, createPublicKey, randomUUID, sign, verify} from 'node:crypto';
import {spawn} from 'node:child_process';
import {constants} from 'node:fs';
import {mkdir, open, rename, rm, realpath, lstat} from 'node:fs/promises';
import {join, isAbsolute} from 'node:path';
import {fileURLToPath} from 'node:url';
import {requireSeparatedServiceIdentity} from './service-identity.js';

const sha = /^[a-f0-9]{64}$/;
const runIdPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const bundleLimit = 512 * 1024;
const roleOutputLimit = 512 * 1024;
const digest = value => createHash('sha256').update(value).digest('hex');
const workerMain = fileURLToPath(new URL('./sample-assurance-worker-main.js', import.meta.url));
const reviewerMain = fileURLToPath(new URL('./sample-assurance-reviewer-main.js', import.meta.url));

export function sampleKeyId(key) {
  const pub = key?.type === 'public' ? key : createPublicKey(key);
  if (pub.asymmetricKeyType !== 'ed25519') throw Error('Ed25519 key required');
  return digest(pub.export({type: 'spki', format: 'der'}));
}

const guestEnvironments = new Set([
  'QEMU_PYTHON_AST_V1', 'QEMU_PYTHON_FLOW_V1', 'QEMU_PYTHON_EXCEPTION_V1', 'QEMU_PYTHON_SCOPE_V1',
  'QEMU_PYTHON_LEXICAL_V1', 'QEMU_PYTHON_STRAIGHT_V1'
]);

function executionEnvironment(adapter) {
  const value = adapter?.executionEnvironment ?? 'HOST_ROLE_PROCESS';
  if (value !== 'HOST_ROLE_PROCESS' && !guestEnvironments.has(value)) throw Error('Invalid sample adapter');
  return value;
}

function adapterShape(adapter) {
  const passing = adapter?.passingStatuses;
  if (typeof adapter?.id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(adapter.id) ||
      typeof adapter.language !== 'string' || !adapter.language || adapter.language.length > 64 ||
      typeof adapter.mode !== 'string' || !adapter.mode || adapter.mode.length > 64 ||
      typeof adapter.toolchain !== 'string' || !adapter.toolchain || adapter.toolchain.length > 128 ||
      !Array.isArray(passing) || passing.length < 1 || passing.length > 8 || new Set(passing).size !== passing.length ||
      !passing.every(status => typeof status === 'string' && /^[A-Z][A-Z0-9_]{0,31}$/.test(status)) ||
      typeof adapter.bind !== 'function' || typeof adapter.canonicalize !== 'function' ||
      typeof adapter.observe !== 'function') {
    throw Error('Invalid sample adapter');
  }
  return adapter;
}

export function sampleDefinition(adapter, sample) {
  const bound = adapterShape(adapter).bind(sample);
  if (!bound?.source || !(bound.source instanceof Uint8Array) || typeof bound.path !== 'string' ||
      typeof bound.revisionSha256 !== 'string' || !sha.test(bound.revisionSha256) ||
      typeof bound.sourceSha256 !== 'string' || !sha.test(bound.sourceSha256) ||
      bound.sourceSha256 !== digest(Buffer.from(bound.source))) {
    throw Error('Invalid immutable sample');
  }
  return {
    bound: Object.freeze({
      path: bound.path,
      revisionSha256: bound.revisionSha256,
      sourceSha256: bound.sourceSha256,
      source: Buffer.from(bound.source)
    }),
    definitionSha256: digest(JSON.stringify({
      version: 1, profileId: adapter.id, language: adapter.language, mode: adapter.mode,
      toolchain: adapter.toolchain, passingStatuses: [...adapter.passingStatuses],
      executionEnvironment: executionEnvironment(adapter),
      path: bound.path, sourceSha256: bound.sourceSha256,
      revisionSha256: bound.revisionSha256
    }))
  };
}

function context(expected, bound, adapter) {
  const {definitionSha256} = sampleDefinition(adapter, bound);
  if (!runIdPattern.test(expected?.runId ?? '') || expected.profileId !== adapter.id ||
      expected.definitionSha256 !== definitionSha256 || expected.revisionSha256 !== bound.revisionSha256) {
    throw Error('Sample context mismatch');
  }
  return {
    runId: expected.runId, profileId: adapter.id, definitionSha256, revisionSha256: bound.revisionSha256,
    language: adapter.language, mode: adapter.mode, toolchain: adapter.toolchain,
    executionEnvironment: executionEnvironment(adapter),
    sourcePath: bound.path, sourceSha256: bound.sourceSha256
  };
}

function uid(value) {
  return Number.isSafeInteger(value) && value > 0;
}

function signed(body, privateKey) {
  return {body, signature: sign(null, Buffer.from(JSON.stringify(body)), privateKey).toString('base64')};
}

function signatureValid(envelope, key) {
  if (typeof envelope?.signature !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(envelope.signature)) return false;
  const bytes = Buffer.from(envelope.signature, 'base64');
  return bytes.length === 64 && bytes.toString('base64') === envelope.signature &&
    verify(null, Buffer.from(JSON.stringify(envelope.body)), key, bytes);
}

function attestationBody({expected, bound, adapter, report, workerPublicKey, workerUid}) {
  return {
    version: 1, ...context(expected, bound, adapter), reportSha256: digest(JSON.stringify(report)),
    executed: false, semanticAnalysis: 'NOT_IMPLEMENTED', workerUid, workerKeyId: sampleKeyId(workerPublicKey)
  };
}

export function attestSample({adapter, sample, report, expected, workerPrivateKey, workerUid}) {
  const active = adapterShape(adapter);
  const {bound} = sampleDefinition(active, sample);
  const canonical = active.canonicalize(report, bound);
  if (!canonical || !uid(workerUid) || workerPrivateKey?.type !== 'private' || workerPrivateKey.asymmetricKeyType !== 'ed25519') {
    throw Error('Sample evidence not eligible');
  }
  return signed(attestationBody({
    expected, bound, adapter: active, report: canonical, workerPublicKey: createPublicKey(workerPrivateKey), workerUid
  }), workerPrivateKey);
}

export function verifySampleAttestation({attestation, report, expected, sample, adapter, workerPublicKey, workerUid}) {
  try {
    const active = adapterShape(adapter);
    const {bound} = sampleDefinition(active, sample);
    const canonical = active.canonicalize(report, bound);
    const body = attestationBody({expected, bound, adapter: active, report: canonical, workerPublicKey, workerUid});
    return !!canonical && workerUid === attestation?.body?.workerUid &&
      JSON.stringify(body) === JSON.stringify(attestation.body) && signatureValid(attestation, workerPublicKey);
  } catch {
    return false;
  }
}

function decisionBody({expected, bound, adapter, attestation, independent, identities, workerPublicKey, reviewerPublicKey, matched}) {
  return {
    version: 1, kind: 'INTERNAL_RELEASE_DECISION', ...context(expected, bound, adapter),
    attestationSha256: digest(JSON.stringify(attestation)),
    workerReportSha256: attestation.body.reportSha256,
    independentReportSha256: digest(JSON.stringify(independent)),
    workerUid: identities.workerUid,
    reviewerUid: identities.reviewerUid,
    identitySeparation: 'OS_ACCOUNT',
    reviewerKeyId: sampleKeyId(reviewerPublicKey),
    decision: matched ? 'ACCEPTED' : 'BLOCKED',
    observationStatus: matched ? independent.status : 'INCONSISTENT',
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    catalogRunStatus: 'NOT_EXECUTED',
    qemuGuest: guestEnvironments.has(executionEnvironment(adapter)),
    certification: 'NOT_CERTIFICATION',
    productionReady: false,
    deploymentAuthorized: false,
    workerKeyId: sampleKeyId(workerPublicKey)
  };
}

function identitiesOf(identities) {
  for (const role of ['controller', 'worker', 'reviewer']) requireSeparatedServiceIdentity(identities, role, identities[role + 'Uid']);
  return identities;
}

export async function reviewSample({adapter, sample, report, attestation, expected, workerPublicKey, reviewerPrivateKey, identities, rerun, signal}) {
  const active = adapterShape(adapter);
  const roles = identitiesOf(identities);
  const {bound} = sampleDefinition(active, sample);
  if (typeof rerun !== 'function' || signal?.aborted || sampleKeyId(workerPublicKey) === sampleKeyId(reviewerPrivateKey) ||
      !verifySampleAttestation({
        attestation, report, expected, sample: bound, adapter: active, workerPublicKey, workerUid: roles.workerUid
      })) {
    throw Error('Independent review refused');
  }
  const independent = active.canonicalize(await rerun(structuredClone(bound), signal), bound);
  if (signal?.aborted || !independent) throw Error('Independent execution unavailable');
  const worker = active.canonicalize(report, bound);
  const matched = JSON.stringify(worker) === JSON.stringify(independent);
  const decision = signed(decisionBody({
    expected, bound, adapter: active, attestation, independent, identities: roles, workerPublicKey,
    reviewerPublicKey: createPublicKey(reviewerPrivateKey), matched
  }), reviewerPrivateKey);
  return {decision, independentReport: independent};
}

export function verifySampleDecision({decision, independentReport, attestation, report, expected, sample, adapter, workerPublicKey, reviewerPublicKey, identities}) {
  try {
    const active = adapterShape(adapter);
    const roles = identitiesOf(identities);
    const {bound} = sampleDefinition(active, sample);
    const independent = active.canonicalize(independentReport, bound);
    const worker = active.canonicalize(report, bound);
    if (!independent || !worker || sampleKeyId(workerPublicKey) === sampleKeyId(reviewerPublicKey) ||
        !verifySampleAttestation({
          attestation, report: worker, expected, sample: bound, adapter: active, workerPublicKey, workerUid: roles.workerUid
        })) return false;
    const matched = JSON.stringify(worker) === JSON.stringify(independent);
    const body = decisionBody({
      expected, bound, adapter: active, attestation, independent, identities: roles, workerPublicKey, reviewerPublicKey, matched
    });
    return JSON.stringify(body) === JSON.stringify(decision?.body) && signatureValid(decision, reviewerPublicKey);
  } catch {
    return false;
  }
}

function runRole({binary, args, uid, cwd, env, input, signal, timeoutMs}) {
  if (signal?.aborted) return Promise.reject(Error('Cancelled'));
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawn(binary, args, {uid, gid: uid, cwd, env, detached: true, shell: false, stdio: ['pipe', 'pipe', 'pipe']});
    } catch (error) {
      reject(error);
      return;
    }
    const chunks = [];
    let size = 0;
    let settled = false;
    const errChunks = [];
    let errSize = 0;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', cancel);
      if (error) reject(error);
      else resolve(value);
    };
    const kill = () => { try { process.kill(-child.pid, 'SIGKILL'); } catch { /* already gone */ } };
    const cancel = () => { kill(); finish(Error('Cancelled')); };
    const timer = setTimeout(() => { kill(); finish(Error('Sample role timed out')); }, timeoutMs);
    signal?.addEventListener('abort', cancel, {once: true});
    child.stdout.on('data', chunk => {
      size += chunk.length;
      if (size > roleOutputLimit) { kill(); finish(Error('Sample role output exceeded')); return; }
      chunks.push(chunk);
    });
    child.stderr.on('data', chunk => {
      if (errSize < 2000) { errChunks.push(chunk); errSize += chunk.length; }
    });
    child.on('error', error => finish(error));
    child.on('close', code => {
      if (settled) return;
      const detail = Buffer.concat(errChunks).toString('utf8').slice(0, 500);
      if (code !== 0) return finish(Error('Sample role failed' + (detail ? ': ' + detail : '')));
      try { finish(null, JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch { finish(Error('Sample role returned invalid evidence' + (detail ? ': ' + detail : ''))); }
    });
    child.stdin.on('error', () => {});
    child.stdin.end(input);
  });
}

async function writeBundle(root, id, value) {
  const data = JSON.stringify(value);
  if (Buffer.byteLength(data) > bundleLimit) throw Error('Sample bundle limit');
  const temporary = join(root, '.' + randomUUID());
  let fd;
  try {
    fd = await open(temporary, 'wx', 0o600);
    await fd.writeFile(data);
    await fd.sync();
    await fd.close();
    fd = null;
    await rename(temporary, join(root, id + '.json'));
    const dir = await open(root, 'r');
    try { await dir.sync(); } finally { await dir.close(); }
  } finally {
    await fd?.close();
    await rm(temporary, {force: true});
  }
}

async function readBundle(root, id) {
  if (!runIdPattern.test(id ?? '')) throw Error('Invalid evidence identity');
  const fd = await open(join(root, id + '.json'), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await fd.stat();
    if (!stat.isFile() || stat.size < 1 || stat.size > bundleLimit) throw Error('Invalid evidence bundle');
    return JSON.parse(await fd.readFile('utf8'));
  } finally { await fd.close(); }
}

// Private keys stay in the role account files. This process only checks the
// public keys and the signed results. It does not certify production.
export async function createIsolatedSampleRuntime({
  adapter, sample, identities, workerPublicKey, reviewerPublicKey, workerConfig, reviewerConfig,
  workerDirectory, reviewerDirectory, bundleRoot, nodeBinary = process.execPath, signal, roleTimeoutMs = 15000,
  traceTestId,
} = {}) {
  const active = adapterShape(adapter);
  const submittedTypeTrace=active.mode==='submitted-set-types'&&['typescript','javascript-typescript'].includes(active.language);
  const intervalTrace=active.mode==='closed-integer-interval'&&integerModelLanguages.includes(active.language)&&active.id==='isolated-'+active.language+'-closed-integer-interval'&&active.passingStatuses.includes('INTERVAL_BOUND_CONFIRMED');
  const pipelineTrace=active.mode==='declared-integer-model-composition'&&active.language==='closed-integer-pipeline'&&active.id==='isolated-closed-integer-pipeline-model'&&active.passingStatuses.includes('PIPELINE_MODELS_COMPOSED');
  const loopTrace=active.mode==='closed-monotone-loop-progress'&&['javascript','typescript','go','python','c','cpp','java','csharp','dart','rust'].includes(active.language)&&active.id==='isolated-'+active.language+'-closed-loop-progress'&&active.passingStatuses.includes('LOOP_BOUND_CONFIRMED');
  const finiteTrace=active.mode==='finite-source-specification'&&integerModelLanguages.includes(active.language)&&active.id==='isolated-finite-source-specification:'+active.language&&active.passingStatuses.includes('FINITE_SOURCE_SPEC_MATCHED');
  const artifactProfiles={
    javascript:{id:'isolated-fixed-javascript-v8-cache',mode:'opaque-native-cache-provenance',status:'FIXED_V8_CACHE_MATCHED'},
    typescript:{id:'isolated-fixed-typescript-v8-cache',mode:'opaque-native-cache-provenance',status:'FIXED_V8_CACHE_MATCHED'},
    kotlin:{id:'isolated-fixed-jvm-kotlin-artifact',mode:'fixed-jvm-language-artifact',status:'JVM_ARTIFACT_PROVENANCE_MATCHED'},
    scala:{id:'isolated-fixed-jvm-scala-artifact',mode:'fixed-jvm-language-artifact',status:'JVM_ARTIFACT_PROVENANCE_MATCHED'},
    csharp:{id:'isolated-fixed-csharp-il-provenance',mode:'fixed-csharp-il-provenance',status:'CSHARP_IL_PROVENANCE_MATCHED'},
    dart:{id:'isolated-fixed-dart-aot-provenance',mode:'fixed-dart-aot-provenance',status:'DART_AOT_PROVENANCE_MATCHED'},
    java:{id:'isolated-fixed-java-classfile-provenance',mode:'fixed-classfile-provenance',status:'CLASSFILE_PROVENANCE_MATCHED'},
    python:{id:'isolated-fixed-python-bytecode',mode:'fixed-bytecode-provenance',status:'PYTHON_BYTECODE_MATCHED'},
    zig:{id:'isolated-fixed-zig-object-provenance',mode:'fixed-elf-object-provenance',status:'SYSTEMS_OBJECT_MATCHED'},
    fortran:{id:'isolated-fixed-fortran-object-provenance',mode:'fixed-elf-object-provenance',status:'SYSTEMS_OBJECT_MATCHED'},
    rust:{id:'isolated-fixed-rust-object-provenance',mode:'fixed-elf-object-provenance',status:'RUST_OBJECT_PROVENANCE_MATCHED'}
  };
  const artifactProfile=Object.hasOwn(artifactProfiles,active.language)?artifactProfiles[active.language]:null;
  const nativeDependencyTrace=(active.language==='java'&&active.id==='isolated-java-native-dependency-review'&&active.mode==='native-dependency-closure'&&active.passingStatuses.length===1&&active.passingStatuses[0]==='JAVA_DEPENDENCY_RECORDED')||(['c','cpp'].includes(active.language)&&active.id==='isolated-'+active.language+'-native-include-closure'&&active.mode==='native-include-closure'&&active.passingStatuses.length===1&&active.passingStatuses[0]==='NATIVE_INCLUDE_CLOSURE_RECORDED');
  const submittedPrivacyTrace=['c','cpp'].includes(active.language)&&active.id==='isolated-'+active.language+'-native-privacy-flow'&&active.mode==='closed-native-privacy-flow'&&active.passingStatuses.length===1&&active.passingStatuses[0]==='SCOPED_FLOW_RECORDED';
  const fixedPrivacyTrace=['c','cpp'].includes(active.language)&&active.id==='isolated-fixed-'+active.language+'-privacy'&&active.mode==='fixed-native-privacy-controls'&&active.passingStatuses.length===1&&active.passingStatuses[0]==='FIXED_C_PRIVACY_MATCHED';
  const generatedTrace=active.mode==='fixed-generated-ast-origin'&&active.passingStatuses.length===1&&((active.language==='python'&&active.id==='isolated-fixed-python-generated-ast'&&active.passingStatuses[0]==='PYTHON_GENERATED_ORIGIN_MATCHED')||(active.language==='go'&&active.id==='isolated-fixed-go-generated-origin'&&active.passingStatuses[0]==='GO_GENERATED_ORIGIN_MATCHED')||(active.language==='java'&&active.id==='isolated-fixed-java-generated-origin'&&active.passingStatuses[0]==='JAVA_GENERATED_ORIGIN_MATCHED'));
  const artifactTrace=artifactProfile&&active.id===artifactProfile.id&&active.mode===artifactProfile.mode&&active.passingStatuses.length===1&&active.passingStatuses[0]===artifactProfile.status;
  if (traceTestId !== undefined && (typeof traceTestId !== 'string' ||
      !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(traceTestId) || !(submittedTypeTrace||intervalTrace||pipelineTrace||loopTrace||finiteTrace||artifactTrace||generatedTrace||fixedPrivacyTrace||submittedPrivacyTrace||nativeDependencyTrace))) {
    throw Error('Invalid trace registration for a registered static evidence check');
  }
  const trace = traceTestId === undefined ? null : Object.freeze({
    testId: traceTestId, environmentId: executionEnvironment(active),
  });
  const traceEligible = report => !trace || (intervalTrace?report?.status==='INTERVAL_BOUND_CONFIRMED':pipelineTrace?report?.status==='PIPELINE_MODELS_COMPOSED':loopTrace?report?.status==='LOOP_BOUND_CONFIRMED':finiteTrace?['FINITE_SOURCE_SPEC_MATCHED','FINITE_SOURCE_SPEC_MISMATCH'].includes(report?.status):nativeDependencyTrace?report?.status===active.passingStatuses[0]:submittedPrivacyTrace?report?.status==='SCOPED_FLOW_RECORDED':fixedPrivacyTrace?report?.status==='FIXED_C_PRIVACY_MATCHED':generatedTrace?report?.status===active.passingStatuses[0]:artifactTrace?report?.status===artifactProfile.status:['CHECKED','FAILED'].includes(report?.status));
  const intervalEvidence=trace&&(intervalTrace||pipelineTrace||loopTrace||finiteTrace||artifactTrace||generatedTrace||fixedPrivacyTrace||submittedPrivacyTrace||nativeDependencyTrace)?{evidenceKind:intervalTrace?'STATIC_REVIEWED_INTEGER_INTERVAL':pipelineTrace?'STATIC_REVIEWED_INTEGER_PIPELINE_MODELS':loopTrace?'STATIC_REVIEWED_MONOTONE_LOOP_BOUND':finiteTrace?'STATIC_REVIEWED_FINITE_SOURCE_SPECIFICATION':nativeDependencyTrace?'STATIC_REVIEWED_NATIVE_DEPENDENCY_IMPACT':submittedPrivacyTrace?'STATIC_REVIEWED_DECLARED_PRIVACY_FLOW':fixedPrivacyTrace?'STATIC_REVIEWED_FIXED_PRIVACY_CONTROLS':generatedTrace?'STATIC_REVIEWED_GENERATED_AST_ORIGIN':'STATIC_REVIEWED_FIXED_ARTIFACT_PROVENANCE',executedCustomerSource:false}:null;
  if (!Number.isSafeInteger(roleTimeoutMs) || roleTimeoutMs < 1000 || roleTimeoutMs > 180000) {
    throw Error('Invalid sample role timeout');
  }
  const roles = identitiesOf(identities);
  const orchestrator = process.getuid?.();
  if (orchestrator !== 0 && orchestrator !== roles.controllerUid) throw Error('Controller account required');
  if (sampleKeyId(workerPublicKey) === sampleKeyId(reviewerPublicKey) ||
      workerPublicKey?.type !== 'public' || reviewerPublicKey?.type !== 'public' ||
      ![workerConfig, reviewerConfig, workerDirectory, reviewerDirectory, bundleRoot, nodeBinary].every(isAbsolute)) {
    throw Error('Isolated sample runtime required');
  }
  const {bound, definitionSha256} = sampleDefinition(active, sample);
  await mkdir(bundleRoot, {recursive: true, mode: 0o700});
  const info = await lstat(bundleRoot);
  if (await realpath(bundleRoot) !== bundleRoot || !info.isDirectory() || (info.mode & 0o077) !== 0 || info.uid !== orchestrator) {
    throw Error('Private sample bundle directory required');
  }
  const roleEnv = config => ({PATH: '/usr/bin:/bin', LANG: 'C.UTF-8', TESTLAB_SAMPLE_ASSURANCE_CONFIG: config});
  let lastRoleError = null;
  async function invoke(role, config, directory, input, roleSignal) {
    try {
      return await runRole({
        binary: nodeBinary, args: [role === 'worker' ? workerMain : reviewerMain], uid: roles[role + 'Uid'],
        cwd: directory, env: roleEnv(config), input, signal: roleSignal, timeoutMs: roleTimeoutMs
      });
    } catch (error) {
      lastRoleError = error;
      throw error;
    }
  }
  async function verifyStored(observation, expected, bundle) {
    try {
      const stored = bundle ?? await readBundle(bundleRoot, expected.runId);
      const canonical = active.canonicalize(stored.report, bound);
      return traceEligible(canonical) &&
        (!intervalEvidence||(observation?.evidenceKind===intervalEvidence.evidenceKind&&observation.executedCustomerSource===false))&&
        (!trace || (observation?.testId === trace.testId && observation.environmentId === trace.environmentId)) &&
        observation?.runId === expected.runId && observation.profileId === active.id &&
        observation.definitionSha256 === definitionSha256 && observation.revisionSha256 === bound.revisionSha256 &&
        observation.evidenceId === expected.runId && observation.reportSha256 === digest(JSON.stringify(canonical)) &&
        observation.attestationSha256 === digest(JSON.stringify(stored.attestation)) &&
        observation.status === (active.passingStatuses.includes(canonical?.status) ? 'PASSED' : 'FAILED') &&
        stored.decision?.body?.decision === 'ACCEPTED' && stored.decision.body.identitySeparation === 'OS_ACCOUNT' &&
        stored.decision.body.certification === 'NOT_CERTIFICATION' && stored.decision.body.productionReady === false &&
        verifySampleDecision({
          decision: stored.decision, independentReport: stored.independentReport, attestation: stored.attestation,
          report: stored.report, expected, sample: bound, adapter: active, workerPublicKey, reviewerPublicKey, identities: roles
        });
    } catch { return false; }
  }
  return {
    profiles: [{
      id: active.id,
      definitionSha256,
      ...(trace ? {trace} : {}),
      async execute(expected, roleSignal) {
        const current = roleSignal && signal ? AbortSignal.any([roleSignal, signal]) : roleSignal ?? signal;
        if (expected?.profileId !== active.id || expected.definitionSha256 !== definitionSha256 ||
            expected.revisionSha256 !== bound.revisionSha256 || !runIdPattern.test(expected.runId ?? '')) {
          throw Error('Unregistered sample');
        }
        current?.throwIfAborted();
        const produced = await invoke('worker', workerConfig, workerDirectory, JSON.stringify({
          expected, sample: {
            path: bound.path, revisionSha256: bound.revisionSha256,
            sourceBase64: Buffer.from(bound.source).toString('base64')
          }
        }), current);
        const report = active.canonicalize(produced?.report, bound);
        if (!report || !verifySampleAttestation({
          attestation: produced.attestation, report, expected, sample: bound, adapter: active,
          workerPublicKey, workerUid: roles.workerUid
        })) throw Error('Sample worker evidence rejected');
        if (!traceEligible(report)) {
          // Preserve a bounded categorical reason for qualification diagnosis;
          // don't expose source, paths or untrusted raw role output.
          const status=/^[A-Z][A-Z0-9_]{0,63}$/.test(report?.status??'')?report.status:'INVALID_STATUS';
          const reason=/^[A-Z][A-Z0-9_]{0,79}$/.test(report?.reason??'')?report.reason:null;
          lastRoleError=Error('Static check outside approved coverage: '+status+(reason?' ('+reason+')':''));
          throw lastRoleError;
        }
        await writeBundle(bundleRoot, expected.runId, {report, attestation: produced.attestation});
        return {
          ...expected, ...trace, ...intervalEvidence, evidenceId: expected.runId,
          status: active.passingStatuses.includes(report.status) ? 'PASSED' : 'FAILED',
          reportSha256: digest(JSON.stringify(report)), attestationSha256: digest(JSON.stringify(produced.attestation))
        };
      },
      async verify(observation, expected, roleSignal) {
        const current = roleSignal && signal ? AbortSignal.any([roleSignal, signal]) : roleSignal ?? signal;
        if (current?.aborted) return false;
        try {
          const stored = await readBundle(bundleRoot, expected.runId);
          const reviewed = await invoke('reviewer', reviewerConfig, reviewerDirectory, JSON.stringify({
            expected, sample: {
              path: bound.path, revisionSha256: bound.revisionSha256,
              sourceBase64: Buffer.from(bound.source).toString('base64')
            },
            report: stored.report, attestation: stored.attestation
          }), current);
          const accepted = verifySampleDecision({
            decision: reviewed?.decision, independentReport: reviewed?.independentReport,
            attestation: stored.attestation, report: stored.report, expected, sample: bound, adapter: active,
            workerPublicKey, reviewerPublicKey, identities: roles
          }) && reviewed.decision.body.decision === 'ACCEPTED';
          if (reviewed?.decision) await writeBundle(bundleRoot, expected.runId, {...stored, ...reviewed});
          return accepted && !current?.aborted && await verifyStored(observation, expected);
        } catch { return false; }
      }
    }],
    verifyStored,
    readBundle: id => readBundle(bundleRoot, id),
    lastRoleError: () => lastRoleError
  };
}
