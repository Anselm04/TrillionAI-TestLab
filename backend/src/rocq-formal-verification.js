import {createHash} from 'node:crypto';
import {constants} from 'node:fs';
import {mkdtemp, open, realpath, rm, stat, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute, join} from 'node:path';
import {runGuestProcess} from './guest-sandbox.js';

const sha = /^[0-9a-f]{64}$/;
const versionPattern = /^\d{1,2}\.\d{1,4}\.\d{1,4}$/;
const maximumBytes = 96 * 1024 * 1024;
const fixtures = Object.freeze({
  'equality-holds': 'Lemma testlab_holds : 2 + 2 = 4.\nProof.\nreflexivity.\nQed.\n',
  'equality-fails': 'Lemma testlab_fails : 2 + 2 = 5.\nProof.\nreflexivity.\nQed.\n'
});
const assumptions = Object.freeze([
  'The pinned binary is coqc. Coq was later renamed Rocq. This execution is not a Rocq 9 session.',
  'The fixture is a TestLab-generated lemma. Caller vernacular, load paths and configuration files are rejected.',
  'A compiled equality is not a proof of TestLab, not implementation-linked, and does not authorize release.'
]);

function verdict(status, reason, extra = {}) {
  return {
    schemaVersion: 1, tool: 'coqc', status, reason, assumptions: [...assumptions],
    proof: 'NOT_A_PROOF_OF_TESTLAB', implementationLinked: false,
    releaseAuthorized: false, productionReady: false, ...extra
  };
}

async function pinnedBinary(binary, binarySha256) {
  if (await realpath(binary) !== binary) return null;
  const file = await open(binary, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    if (!info.isFile() || info.size < 1 || info.size > maximumBytes || (info.mode & 0o022) !== 0) return null;
    const bytes = Buffer.alloc(info.size);
    let offset = 0;
    while (offset < info.size) {
      const {bytesRead} = await file.read(bytes, offset, info.size - offset, offset);
      if (!bytesRead) return null;
      offset += bytesRead;
    }
    return createHash('sha256').update(bytes).digest('hex') === binarySha256 ? binary : null;
  } finally {
    await file.close();
  }
}

async function proofObjectBytes(path) {
  try {
    const info = await stat(path);
    return info.isFile() ? info.size : -1;
  } catch (error) {
    return error?.code === 'ENOENT' ? 0 : -1;
  }
}

export function createRocqVerifier({binary, binarySha256, version} = {}) {
  if (typeof binary !== 'string' || !isAbsolute(binary) || binary.includes('\0') ||
      typeof binarySha256 !== 'string' || !sha.test(binarySha256) ||
      typeof version !== 'string' || !versionPattern.test(version)) {
    throw Error('Pinned coqc configuration required');
  }
  return Object.freeze({
    async check(fixture) {
      if (!Object.hasOwn(fixtures, fixture)) throw Error('Unknown Rocq fixture');
      if (process.platform !== 'linux' || !process.getuid || process.getuid() === 0) {
        return verdict('INCONCLUSIVE', 'UNPRIVILEGED_WORKER_REQUIRED');
      }
      if (!await pinnedBinary(binary, binarySha256).catch(() => null)) {
        return verdict('INCONCLUSIVE', 'TOOL_ABSENT_OR_UNPINNED');
      }
      const versionProbe = await runGuestProcess(binary, ['--version'], {timeoutMs: 15000, outputLimit: 4096});
      const versionText = versionProbe.stdout + '\n' + versionProbe.stderr;
      if (!versionProbe.cleanupVerified || versionProbe.exitCode !== 0 || !versionText.includes(version)) {
        return verdict('INCONCLUSIVE', 'VERSION_MISMATCH');
      }
      const root = await mkdtemp(join(tmpdir(), 'testlab-rocq-'));
      try {
        const source = join(root, 'lemma.v');
        const compiled = join(root, 'lemma.vo');
        await writeFile(source, fixtures[fixture], {flag: 'wx', mode: 0o600});
        const result = await runGuestProcess(binary, ['-q', source], {timeoutMs: 60000, outputLimit: 16384});
        if (!result.cleanupVerified) return verdict('INCONCLUSIVE', 'CLEANUP_UNCONFIRMED', {version});
        if (result.timedOut) return verdict('TIMED_OUT', 'SOLVER_DEADLINE', {version});
        const output = result.stdout + '\n' + result.stderr;
        const voBytes = await proofObjectBytes(compiled);
        const compiledClean = result.exitCode === 0 && voBytes > 0 && !/Error:|Admitted|Axiom|Anomaly/.test(output);
        const rejected = result.exitCode === 1 && voBytes === 0 && /Error:/.test(output) &&
          /Unable to unify|expected to have type/.test(output) && !/Anomaly|Admitted/.test(output);
        if (fixture === 'equality-holds' && compiledClean) {
          return verdict('COMPILED_EQUALITY_PROVED', 'GENERATED_LEMMA_COMPILED', {version});
        }
        if (fixture === 'equality-fails' && rejected) {
          return verdict('EQUALITY_NOT_PROVED', 'GENERATED_LEMMA_REJECTED', {version});
        }
        return verdict('INCONCLUSIVE', 'UNRECOGNIZED_SOLVER_OUTCOME', {version, solverExcerpt: output.slice(0, 500)});
      } finally {
        await rm(root, {recursive: true, force: true});
      }
    }
  });
}
