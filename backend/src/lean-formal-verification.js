import {createHash} from 'node:crypto';
import {spawn} from 'node:child_process';
import {constants} from 'node:fs';
import {mkdtemp, open, realpath, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute, join, relative} from 'node:path';
import {runGuestProcess} from './guest-sandbox.js';

export const LEAN_VERSION = '4.36.0';
export const LEAN_TARBALL_SHA256 = '2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb';
const tarballBytes = 607649028;
const prefix = 'lean-4.36.0-linux/';
const fixtures = Object.freeze({
  'theorem-holds': 'theorem testlab_holds : 2 + 2 = 4 := by\n  rfl\n',
  'theorem-fails': 'theorem testlab_fails : 2 + 2 = 5 := by\n  rfl\n'
});
const assumptions = Object.freeze([
  'The input is one TestLab-generated Lean theorem, not submitted customer source and not TestLab.',
  'Lean 4.36.0 is trusted for this concrete equality. Its bundled solvers are not the TestLab Z3 or CBMC adapters.',
  'A compiled rfl step is not a proof of every proposition, not implementation-linked verification, and not release authorization.'
]);

function verdict(status, reason, extra = {}) {
  return {
    schemaVersion: 1, tool: 'Lean', version: LEAN_VERSION, status, reason,
    assumptions: [...assumptions], proof: 'NOT_A_PROOF_OF_TESTLAB', implementationLinked: false,
    releaseAuthorized: false, productionReady: false, ...extra
  };
}

function runReapedProcess(binary, args, {timeoutMs, outputLimit, cwd, env}) {
  if (typeof binary !== 'string' || !isAbsolute(binary) || !Array.isArray(args) || args.length > 4 ||
      args.some(arg => typeof arg !== 'string' || arg.includes('\0') || arg.length > 4096) ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 10 || timeoutMs > 120000 ||
      !Number.isSafeInteger(outputLimit) || outputLimit < 1 || outputLimit > 65536 ||
      typeof cwd !== 'string' || !isAbsolute(cwd)) {
    throw Error('Invalid Lean process configuration');
  }
  return new Promise(resolve => {
    let child;
    try {
      child = spawn(binary, args, {shell: false, detached: true, cwd, stdio: ['ignore', 'pipe', 'pipe'], env});
    } catch {
      return resolve({exitCode: null, error: 'SPAWN_FAILED', cleanupVerified: false, stdout: '', stderr: ''});
    }
    const streams = {stdout: [], stderr: []};
    const sizes = {stdout: 0, stderr: 0};
    let timedOut = false, error = null, done = false, timer;
    const killGroup = () => {
      if (!child.pid) return;
      try { process.kill(-child.pid, 'SIGKILL'); }
      catch (failure) { if (failure.code !== 'ESRCH') error = 'GROUP_TERMINATION_FAILED'; }
    };
    const finish = (exitCode, cleanupVerified) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve({
        exitCode, error, timedOut, cleanupVerified,
        stdout: Buffer.concat(streams.stdout).toString('utf8'),
        stderr: Buffer.concat(streams.stderr).toString('utf8')
      });
    };
    for (const name of ['stdout', 'stderr']) child[name].on('data', chunk => {
      const room = Math.max(0, outputLimit - sizes[name]);
      if (room) {
        const part = chunk.subarray(0, room);
        streams[name].push(part);
        sizes[name] += part.length;
      }
    });
    child.once('error', () => finish(null, false));
    child.once('close', async exitCode => {
      killGroup();
      const deadline = Date.now() + 1000;
      let cleanupVerified = false;
      while (Date.now() <= deadline) {
        try { process.kill(-child.pid, 0); }
        catch (failure) { cleanupVerified = failure.code === 'ESRCH'; break; }
        await new Promise(accept => setTimeout(accept, 50));
        killGroup();
      }
      finish(exitCode, cleanupVerified && !error);
    });
    timer = setTimeout(() => { timedOut = true; killGroup(); }, timeoutMs);
  });
}

async function pinnedArchive(archive) {
  if (await realpath(archive) !== archive) return false;
  const file = await open(archive, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    if (!info.isFile() || info.size !== tarballBytes || (info.mode & 0o022) !== 0) return false;
    const hash = createHash('sha256');
    const chunk = Buffer.alloc(1024 * 1024);
    let offset = 0;
    while (offset < info.size) {
      const {bytesRead} = await file.read(chunk, 0, Math.min(chunk.length, info.size - offset), offset);
      if (!bytesRead) return false;
      hash.update(chunk.subarray(0, bytesRead));
      offset += bytesRead;
    }
    return hash.digest('hex') === LEAN_TARBALL_SHA256;
  } finally {
    await file.close();
  }
}

export function createLeanVerifier({archive, archiveSha256, version} = {}) {
  if (typeof archive !== 'string' || !isAbsolute(archive) || archive.includes('\0') ||
      archiveSha256 !== LEAN_TARBALL_SHA256 || version !== LEAN_VERSION) {
    throw Error('Pinned Lean 4.36.0 archive required');
  }
  return Object.freeze({
    async check(fixture) {
      if (!Object.hasOwn(fixtures, fixture)) throw Error('Unknown Lean fixture');
      if (process.platform !== 'linux' || !process.getuid || process.getuid() === 0) {
        return verdict('INCONCLUSIVE', 'UNPRIVILEGED_WORKER_REQUIRED');
      }
      if (!await pinnedArchive(archive).catch(() => false)) return verdict('INCONCLUSIVE', 'TOOL_ABSENT_OR_UNPINNED');
      const root = await mkdtemp(join(tmpdir(), 'testlab-lean-'));
      try {
        const extracted = await runGuestProcess('/usr/bin/tar', ['--zstd', '--no-same-owner', '-xf', archive, '-C', root], {
          timeoutMs: 180000, outputLimit: 8192
        });
        if (!extracted.cleanupVerified || extracted.exitCode !== 0) return verdict('INCONCLUSIVE', 'ARCHIVE_EXTRACT_FAILED');
        const binary = await realpath(join(root, prefix, 'bin/lean'));
        if (relative(root, binary).startsWith('..')) return verdict('INCONCLUSIVE', 'UNTRUSTED_ARCHIVE_LAYOUT');
        const env = {PATH: '/usr/bin:/bin', LANG: 'C', HOME: root};
        const versionProbe = await runReapedProcess(binary, ['--version'], {timeoutMs: 15000, outputLimit: 2048, cwd: root, env});
        if (!versionProbe.cleanupVerified || versionProbe.exitCode !== 0 || !versionProbe.stdout.includes('Lean (version ' + LEAN_VERSION)) {
          return verdict('INCONCLUSIVE', 'VERSION_MISMATCH');
        }
        const source = join(root, 'Theorem.lean');
        await writeFile(source, fixtures[fixture], {flag: 'wx', mode: 0o600});
        const result = await runReapedProcess(binary, [source], {timeoutMs: 60000, outputLimit: 16384, cwd: root, env});
        if (!result.cleanupVerified) return verdict('INCONCLUSIVE', 'CLEANUP_UNCONFIRMED');
        if (result.timedOut) return verdict('TIMED_OUT', 'SOLVER_DEADLINE');
        const output = result.stdout + '\n' + result.stderr;
        const proved = result.exitCode === 0 && !output.includes('error:');
        const unproved = result.exitCode === 1 && output.includes('Tactic `rfl` failed') && output.includes('not definitionally equal');
        if (fixture === 'theorem-holds' && proved) return verdict('COMPILED_THEOREM_PROVED', 'GENERATED_THEOREM_COMPILED');
        if (fixture === 'theorem-fails' && unproved) return verdict('THEOREM_NOT_PROVED', 'GENERATED_THEOREM_REJECTED');
        return verdict('INCONCLUSIVE', 'UNRECOGNIZED_SOLVER_OUTCOME', {solverExcerpt: output.slice(0, 800)});
      } finally {
        await rm(root, {recursive: true, force: true});
      }
    }
  });
}
