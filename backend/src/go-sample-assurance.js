import {createHash, createPublicKey, randomUUID, sign, verify} from 'node:crypto';
import {constants} from 'node:fs';
import {mkdir, open, rename, rm, realpath, lstat} from 'node:fs/promises';
import {join, isAbsolute} from 'node:path';

const sha = /^[a-f0-9]{64}$/;
const runId = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const identifier = /^[A-Za-z_][A-Za-z0-9_]*$/;
const profileId = 'go-1.27.5-syntax-sample';
const toolchain = 'go1.27.5';
const maxSource = 1024 * 1024;
const bundleLimit = 256 * 1024;
const digest = value => createHash('sha256').update(value).digest('hex');
const matches = (value, pattern) => typeof value === 'string' && pattern.test(value);

export function goSampleKeyId(key) {
  const pub = key?.type === 'public' ? key : createPublicKey(key);
  if (pub.asymmetricKeyType !== 'ed25519') throw Error('Ed25519 key required');
  return digest(pub.export({type: 'spki', format: 'der'}));
}

function validPath(path) {
  if (typeof path !== 'string' || !path.endsWith('.go') || path.length > 4096 || path.includes('\\') || path.includes('\0')) return false;
  return path.split('/').every(part => part && part !== '.' && part !== '..');
}

export function canonicalGoSample(sample) {
  const source = sample?.source;
  if (!validPath(sample?.path) || !matches(sample?.revisionSha256, sha) ||
      !(source instanceof Uint8Array) || source.length < 1 || source.length > maxSource) {
    throw Error('Invalid immutable Go sample');
  }
  const bytes = Buffer.from(source);
  try {
    new TextDecoder('utf-8', {fatal: true}).decode(bytes);
  } catch {
    throw Error('Invalid immutable Go sample');
  }
  return Object.freeze({
    path: sample.path,
    revisionSha256: sample.revisionSha256,
    sourceSha256: digest(bytes),
    source: bytes
  });
}

export function goSyntaxRequest(sample) {
  const bound = canonicalGoSample(sample);
  return {
    schemaVersion: 1,
    path: bound.path,
    revisionSha256: bound.revisionSha256,
    sourceSha256: bound.sourceSha256,
    sourceBase64: Buffer.from(bound.source).toString('base64')
  };
}

export function goSampleDefinition(sample) {
  const bound = canonicalGoSample(sample);
  return digest(JSON.stringify({
    version: 1, profileId, language: 'go', mode: 'single-file-syntax', toolchain,
    path: bound.path, sourceSha256: bound.sourceSha256, revisionSha256: bound.revisionSha256
  }));
}

function integer(value) {
  return Number.isSafeInteger(value) && value >= 0 && value <= maxSource;
}

export function canonicalGoSyntaxReport(report, sample) {
  try {
    const bound = canonicalGoSample(sample);
    const status = report?.status;
    if (report?.schemaVersion !== 1 || !['PARSED', 'FAILED'].includes(status) || report.language !== 'go' ||
        report.toolchain !== toolchain || report.sourcePath !== bound.path || report.revisionSha256 !== bound.revisionSha256 ||
        report.sourceSha256 !== bound.sourceSha256 || report.sourceBytes !== bound.source.length || report.executed !== false ||
        !Array.isArray(report.declarations) || report.declarations.length > 10000 ||
        !Array.isArray(report.imports) || report.imports.length > 10000) return null;
    if (status === 'PARSED' && (report.reason !== undefined || !matches(report.packageName, identifier))) return null;
    if (status === 'FAILED' && (report.reason !== 'GO_SYNTAX_ERROR' || report.packageName !== undefined)) return null;
    const declarations = report.declarations.map(item => {
      if (!['FUNCTION', 'METHOD', 'import', 'const', 'type', 'var'].includes(item?.kind) ||
          !integer(item.startByte) || !integer(item.endByte) || item.endByte < item.startByte ||
          !integer(item.startLine) || !integer(item.endLine) || item.endLine < item.startLine) return null;
      if (item.name !== undefined && !matches(item.name, identifier)) return null;
      const declared = {kind: item.kind};
      if (item.name !== undefined) declared.name = item.name;
      declared.startByte = item.startByte;
      declared.endByte = item.endByte;
      declared.startLine = item.startLine;
      declared.endLine = item.endLine;
      return JSON.stringify(declared) === JSON.stringify(item) ? declared : null;
    });
    if (declarations.some(item => !item)) return null;
    if (report.imports.some(item => typeof item !== 'string' || !item || item.length > 512 || /[\s\u0000-\u001f]/.test(item))) return null;
    const canonical = {schemaVersion: 1, status};
    if (status === 'FAILED') canonical.reason = 'GO_SYNTAX_ERROR';
    canonical.language = 'go';
    canonical.toolchain = toolchain;
    canonical.sourcePath = bound.path;
    canonical.revisionSha256 = bound.revisionSha256;
    canonical.sourceSha256 = bound.sourceSha256;
    canonical.sourceBytes = bound.source.length;
    if (status === 'PARSED') canonical.packageName = report.packageName;
    canonical.declarations = declarations;
    canonical.imports = [...report.imports];
    canonical.executed = false;
    return JSON.stringify(canonical) === JSON.stringify(report) ? canonical : null;
  } catch {
    return null;
  }
}

function context(expected, sample) {
  const definitionSha256 = goSampleDefinition(sample);
  if (!runId.test(expected?.runId ?? '') || expected.profileId !== profileId ||
      expected.definitionSha256 !== definitionSha256 || expected.revisionSha256 !== canonicalGoSample(sample).revisionSha256) {
    throw Error('Go sample context mismatch');
  }
  return {
    runId: expected.runId, profileId, definitionSha256, revisionSha256: expected.revisionSha256,
    sourcePath: sample.path, sourceSha256: canonicalGoSample(sample).sourceSha256
  };
}

const signed = (body, key) => ({body, signature: sign(null, Buffer.from(JSON.stringify(body)), key).toString('base64')});

function signatureValid(envelope, key) {
  try {
    if (typeof envelope?.signature !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(envelope.signature)) return false;
    const bytes = Buffer.from(envelope.signature, 'base64');
    return bytes.length === 64 && bytes.toString('base64') === envelope.signature &&
      verify(null, Buffer.from(JSON.stringify(envelope.body)), key, bytes);
  } catch {
    return false;
  }
}

export function attestGoSample({sample, report, expected, workerPrivateKey}) {
  const canonical = canonicalGoSyntaxReport(report, sample);
  if (!canonical || workerPrivateKey?.type !== 'private' || workerPrivateKey.asymmetricKeyType !== 'ed25519') {
    throw Error('Go sample evidence not eligible');
  }
  return signed({
    version: 1, ...context(expected, canonicalGoSample(sample)), reportSha256: digest(JSON.stringify(canonical)),
    executed: false, semanticAnalysis: 'NOT_IMPLEMENTED', workerKeyId: goSampleKeyId(workerPrivateKey)
  }, workerPrivateKey);
}

export function verifyGoAttestation({attestation, report, expected, sample, workerPublicKey}) {
  try {
    const canonical = canonicalGoSyntaxReport(report, sample);
    const body = {
      version: 1, ...context(expected, canonicalGoSample(sample)), reportSha256: digest(JSON.stringify(canonical)),
      executed: false, semanticAnalysis: 'NOT_IMPLEMENTED', workerKeyId: goSampleKeyId(workerPublicKey)
    };
    return !!canonical && JSON.stringify(body) === JSON.stringify(attestation?.body) && signatureValid(attestation, workerPublicKey);
  } catch {
    return false;
  }
}

function decisionBody({expected, sample, attestation, independent, workerPublicKey, reviewerPublicKey, matched}) {
  const bound = context(expected, sample);
  return {
    version: 1, kind: 'INTERNAL_RELEASE_DECISION', ...bound,
    attestationSha256: digest(JSON.stringify(attestation)),
    workerReportSha256: attestation.body.reportSha256,
    independentReportSha256: digest(JSON.stringify(independent)),
    reviewerKeyId: goSampleKeyId(reviewerPublicKey),
    decision: matched ? 'ACCEPTED' : 'BLOCKED',
    observationStatus: matched ? independent.status : 'INCONSISTENT',
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    catalogRunStatus: 'NOT_EXECUTED',
    qemuGuest: false,
    certification: 'NOT_CERTIFICATION',
    productionReady: false,
    deploymentAuthorized: false,
    workerKeyId: goSampleKeyId(workerPublicKey)
  };
}

export async function reviewGoSample({sample, report, attestation, expected, workerPublicKey, reviewerPrivateKey, rerun, signal}) {
  const bound = canonicalGoSample(sample);
  if (typeof rerun !== 'function' || signal?.aborted || goSampleKeyId(workerPublicKey) === goSampleKeyId(reviewerPrivateKey) ||
      !verifyGoAttestation({attestation, report, expected, sample: bound, workerPublicKey})) {
    throw Error('Independent review refused');
  }
  const independent = canonicalGoSyntaxReport(await rerun(structuredClone(expected), signal), bound);
  if (signal?.aborted || !independent) throw Error('Independent execution unavailable');
  const worker = canonicalGoSyntaxReport(report, bound);
  const matched = JSON.stringify(worker) === JSON.stringify(independent);
  const decision = signed(decisionBody({
    expected, sample: bound, attestation, independent, workerPublicKey,
    reviewerPublicKey: createPublicKey(reviewerPrivateKey), matched
  }), reviewerPrivateKey);
  return {decision, independentReport: independent};
}

export function verifyGoSampleDecision({decision, independentReport, attestation, report, expected, sample, workerPublicKey, reviewerPublicKey}) {
  try {
    const bound = canonicalGoSample(sample);
    const independent = canonicalGoSyntaxReport(independentReport, bound);
    const worker = canonicalGoSyntaxReport(report, bound);
    if (!independent || !worker || !verifyGoAttestation({attestation, report: worker, expected, sample: bound, workerPublicKey})) return false;
    if (goSampleKeyId(workerPublicKey) === goSampleKeyId(reviewerPublicKey)) return false;
    const matched = JSON.stringify(worker) === JSON.stringify(independent);
    const body = decisionBody({expected, sample: bound, attestation, independent, workerPublicKey, reviewerPublicKey, matched});
    return JSON.stringify(body) === JSON.stringify(decision?.body) && signatureValid(decision, reviewerPublicKey);
  } catch {
    return false;
  }
}

async function writeBundle(root, id, value) {
  const data = JSON.stringify(value);
  if (Buffer.byteLength(data) > bundleLimit) throw Error('Go sample bundle limit');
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
  if (!runId.test(id ?? '')) throw Error('Invalid evidence identity');
  const fd = await open(join(root, id + '.json'), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await fd.stat();
    if (!stat.isFile() || stat.size < 1 || stat.size > bundleLimit) throw Error('Invalid evidence bundle');
    return JSON.parse(await fd.readFile('utf8'));
  } finally { await fd.close(); }
}

// The reviewer key stays with the injected review callback. This registry
// cannot authorize deployment or label the sample as certification.
export async function createGoSampleRuntime({sample, parse, workerPrivateKey, reviewerPublicKey, bundleRoot, review}) {
  const bound = canonicalGoSample(sample);
  if (typeof parse !== 'function' || typeof review !== 'function' || !isAbsolute(bundleRoot ?? '') ||
      workerPrivateKey?.type !== 'private' || workerPrivateKey.asymmetricKeyType !== 'ed25519' ||
      reviewerPublicKey?.type !== 'public' || reviewerPublicKey.asymmetricKeyType !== 'ed25519' ||
      goSampleKeyId(workerPrivateKey) === goSampleKeyId(reviewerPublicKey)) {
    throw Error('Independent Go sample runtime required');
  }
  await mkdir(bundleRoot, {recursive: true, mode: 0o700});
  const info = await lstat(bundleRoot);
  if (await realpath(bundleRoot) !== bundleRoot || !info.isDirectory() || (info.mode & 0o077) !== 0 || info.uid !== process.getuid?.()) {
    throw Error('Private sample bundle directory required');
  }
  const definitionSha256 = goSampleDefinition(bound);
  const workerPublicKey = createPublicKey(workerPrivateKey);
  async function verifyStored(observation, expected, bundle) {
    try {
      const stored = bundle ?? await readBundle(bundleRoot, expected.runId);
      return observation?.runId === expected.runId && observation.profileId === profileId &&
        observation.definitionSha256 === definitionSha256 && observation.revisionSha256 === bound.revisionSha256 &&
        observation.evidenceId === expected.runId && observation.reportSha256 === digest(JSON.stringify(stored.report)) &&
        observation.attestationSha256 === digest(JSON.stringify(stored.attestation)) &&
        observation.status === (stored.report.status === 'PARSED' ? 'PASSED' : 'FAILED') &&
        stored.decision?.body?.decision === 'ACCEPTED' && stored.decision.body.productionReady === false &&
        stored.decision.body.certification === 'NOT_CERTIFICATION' &&
        verifyGoSampleDecision({
          decision: stored.decision, independentReport: stored.independentReport, attestation: stored.attestation,
          report: stored.report, expected, sample: bound, workerPublicKey, reviewerPublicKey
        });
    } catch { return false; }
  }
  return {
    profiles: [{
      id: profileId,
      definitionSha256,
      async execute(expected, signal) {
        if (expected?.profileId !== profileId || expected.definitionSha256 !== definitionSha256 ||
            expected.revisionSha256 !== bound.revisionSha256 || !runId.test(expected.runId ?? '')) {
          throw Error('Unregistered Go sample');
        }
        signal?.throwIfAborted();
        const report = canonicalGoSyntaxReport(await parse(structuredClone(bound), structuredClone(expected), signal), bound);
        if (signal?.aborted || !report) throw Error('Go sample evidence not eligible');
        const attestation = attestGoSample({sample: bound, report, expected, workerPrivateKey});
        await writeBundle(bundleRoot, expected.runId, {report, attestation});
        return {
          ...expected, evidenceId: expected.runId, status: report.status === 'PARSED' ? 'PASSED' : 'FAILED',
          reportSha256: digest(JSON.stringify(report)), attestationSha256: digest(JSON.stringify(attestation))
        };
      },
      async verify(observation, expected, signal) {
        if (signal?.aborted) return false;
        try {
          const stored = await readBundle(bundleRoot, expected.runId);
          const reviewed = await review({
            sample: bound, expected, report: stored.report, attestation: stored.attestation
          }, signal);
          const accepted = verifyGoSampleDecision({
            decision: reviewed?.decision, independentReport: reviewed?.independentReport,
            attestation: stored.attestation, report: stored.report, expected, sample: bound, workerPublicKey, reviewerPublicKey
          }) && reviewed.decision.body.decision === 'ACCEPTED';
          if (reviewed?.decision) await writeBundle(bundleRoot, expected.runId, {...stored, ...reviewed});
          return accepted && !signal?.aborted && await verifyStored(observation, expected);
        } catch { return false; }
      }
    }],
    verifyStored,
    readBundle: id => readBundle(bundleRoot, id)
  };
}
