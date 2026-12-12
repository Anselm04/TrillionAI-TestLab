import {createHash} from 'node:crypto';
import {spawn} from 'node:child_process';
import {constants} from 'node:fs';
import {mkdtemp, open, realpath, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute, join, relative} from 'node:path';
import {runGuestProcess} from './guest-sandbox.js';

export const DAFNY_VERSION = '4.11.0';
export const DAFNY_ZIP_SHA256 = 'a46a9ff7cdd720f7955854c78e95df13f4cfe6b80691b05f8654fe19e8267179';
const zipBytes = 65307946;
const fixtures = Object.freeze({
  'postcondition-holds': 'method Holds() returns (r: int)\n  ensures r == 4\n{\n  r := 2 + 2;\n}\n',
  'postcondition-fails': 'method Fails() returns (r: int)\n  ensures r == 5\n{\n  r := 2 + 2;\n}\n'
});
const assumptions = Object.freeze([
  'The input is one TestLab-generated Dafny method, not submitted customer source and not TestLab JavaScript.',
  'Dafny 4.11.0 and its bundled Boogie and Z3 are trusted for this method. That Z3 is not the TestLab Z3 adapter.',
  'A proved postcondition is not implementation-linked verification, not a proof of every program, and not release authorization.'
]);

function verdict(status, reason, extra = {}) {
  return {
    schemaVersion: 1, tool: 'Dafny', version: DAFNY_VERSION, status, reason,
    assumptions: [...assumptions], proof: 'NOT_A_PROOF_OF_TESTLAB', implementationLinked: false,
    releaseAuthorized: false, productionReady: false, ...extra
  };
}

function runReapedProcess(binary, args, {timeoutMs, outputLimit}) {
  if (typeof binary !== 'string' || !isAbsolute(binary) || !Array.isArray(args) || args.length > 16 ||
      args.some(arg => typeof arg !== 'string' || arg.includes('\0') || arg.length > 4096) ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 10 || timeoutMs > 120000 ||
      !Number.isSafeInteger(outputLimit) || outputLimit < 1 || outputLimit > 65536) {
    throw Error('Invalid Dafny process configuration');
  }
  return new Promise(resolve => {
    let child;
    try {
      child = spawn(binary, args, {
        shell: false, detached: true, stdio: ['ignore', 'pipe', 'pipe'],
        env: {PATH: '/usr/bin:/bin', LANG: 'C', HOME: '/nonexistent'}
      });
    } catch {
      return resolve({exitCode: null, error: 'SPAWN_FAILED', cleanupVerified: false, stdout: '', stderr: ''});
    }
    const streams = {stdout: [], stderr: []};
    const sizes = {stdout: 0, stderr: 0};
    let timedOut = false, truncated = false, error = null, done = false, timer;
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
        exitCode, error, timedOut, truncated, cleanupVerified,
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
      if (chunk.length > room) truncated = true;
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

async function readPinnedArchive(archive) {
  if (await realpath(archive) !== archive) return null;
  const file = await open(archive, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    if (!info.isFile() || info.size !== zipBytes || (info.mode & 0o022) !== 0) return null;
    const bytes = Buffer.alloc(zipBytes);
    let offset = 0;
    while (offset < zipBytes) {
      const {bytesRead} = await file.read(bytes, offset, zipBytes - offset, offset);
      if (!bytesRead) return null;
      offset += bytesRead;
    }
    return createHash('sha256').update(bytes).digest('hex') === DAFNY_ZIP_SHA256 ? bytes : null;
  } finally {
    await file.close();
  }
}

export function createDafnyVerifier({archive, archiveSha256, version} = {}) {
  if (typeof archive !== 'string' || !isAbsolute(archive) || archive.includes('\0') ||
      archiveSha256 !== DAFNY_ZIP_SHA256 || version !== DAFNY_VERSION) {
    throw Error('Pinned Dafny 4.11.0 archive required');
  }
  return Object.freeze({
    async check(fixture) {
      if (!Object.hasOwn(fixtures, fixture)) throw Error('Unknown Dafny fixture');
      if (process.platform !== 'linux' || !process.getuid || process.getuid() === 0) {
        return verdict('INCONCLUSIVE', 'UNPRIVILEGED_WORKER_REQUIRED');
      }
      if (!await readPinnedArchive(archive).catch(() => null)) return verdict('INCONCLUSIVE', 'TOOL_ABSENT_OR_UNPINNED');
      const listed = await runGuestProcess('/usr/bin/unzip', ['-Z1', archive], {timeoutMs: 10000, outputLimit: 65536});
      const names = listed.stdout.split(/\r?\n/).filter(Boolean);
      if (!listed.cleanupVerified || listed.exitCode !== 0 || names.length !== 290 ||
          names.some(name => name.startsWith('/') || name.split('/').includes('..') || !name.startsWith('dafny/'))) {
        return verdict('INCONCLUSIVE', 'UNTRUSTED_ARCHIVE_LAYOUT');
      }
      const root = await mkdtemp(join(tmpdir(), 'testlab-dafny-'));
      try {
        const extracted = await runGuestProcess('/usr/bin/unzip', ['-q', archive, '-d', root], {timeoutMs: 30000, outputLimit: 4096});
        if (!extracted.cleanupVerified || extracted.exitCode !== 0) return verdict('INCONCLUSIVE', 'ARCHIVE_EXTRACT_FAILED');
        const binary = await realpath(join(root, 'dafny', 'dafny'));
        if (relative(root, binary).startsWith('..')) return verdict('INCONCLUSIVE', 'UNTRUSTED_ARCHIVE_LAYOUT');
        const versionProbe = await runReapedProcess(binary, ['--version'], {timeoutMs: 15000, outputLimit: 1024});
        if (!versionProbe.cleanupVerified || versionProbe.exitCode !== 0 || !versionProbe.stdout.startsWith(DAFNY_VERSION)) {
          return verdict('INCONCLUSIVE', 'VERSION_MISMATCH');
        }
        const source = join(root, 'Fixture.dfy');
        await writeFile(source, fixtures[fixture], {flag: 'wx', mode: 0o600});
        const result = await runReapedProcess(binary, ['verify', source], {timeoutMs: 60000, outputLimit: 16384});
        if (!result.cleanupVerified) return verdict('INCONCLUSIVE', 'CLEANUP_UNCONFIRMED');
        if (result.timedOut) return verdict('TIMED_OUT', 'SOLVER_DEADLINE');
        const proved = result.exitCode === 0 && result.stdout.includes('Dafny program verifier finished with 1 verified, 0 errors') &&
          !result.stdout.includes('could not be proved');
        const unproved = result.exitCode === 4 && result.stdout.includes('could not be proved') &&
          result.stdout.includes('Dafny program verifier finished with 0 verified, 1 error');
        if (fixture === 'postcondition-holds' && proved) return verdict('VERIFIED_METHOD_POSTCONDITION', 'GENERATED_METHOD_VERIFIED');
        if (fixture === 'postcondition-fails' && unproved) return verdict('POSTCONDITION_NOT_PROVED', 'GENERATED_METHOD_FAILED');
        return verdict('INCONCLUSIVE', 'UNRECOGNIZED_SOLVER_OUTCOME');
      } finally {
        await rm(root, {recursive: true, force: true});
      }
    }
  });
}
