import {createHash} from 'node:crypto';
import {spawn} from 'node:child_process';
import {constants} from 'node:fs';
import {mkdtemp, open, readFile, realpath, rm, stat, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute, join, relative} from 'node:path';
import {runGuestProcess} from './guest-sandbox.js';

export const VERUS_VERSION = '0.2026.12.06.d8ac11a';
export const VERUS_ZIP_SHA256 = '48b15010f46aa5a8f9bf3452dd8729643db2b99bd536dc74367310e15a156d0e';
export const VERUS_RUSTC_VERSION = '1.100.1';
const zipBytes = 40271168;
const toolchain = '1.100.1-x86_64-unknown-linux-gnu';
const archiveEntries = Object.freeze([
  'verus-x86-linux/',
  'verus-x86-linux/cargo-verus',
  'verus-x86-linux/libverus_builtin.rlib',
  'verus-x86-linux/libverus_builtin_macros.so',
  'verus-x86-linux/libverus_state_machines_macros.so',
  'verus-x86-linux/libvstd.rlib',
  'verus-x86-linux/rust_verify',
  'verus-x86-linux/verus',
  'verus-x86-linux/version.json',
  'verus-x86-linux/vstd.vir',
  'verus-x86-linux/z3'
]);
const fixtures = Object.freeze({
  'postcondition-holds': 'use vstd::prelude::*;\nfn main() {}\nverus! {\nfn testlab_holds() -> (r: u32)\n    ensures r == 4,\n{\n    2 + 2\n}\n}\n',
  'postcondition-fails': 'use vstd::prelude::*;\nfn main() {}\nverus! {\nfn testlab_fails() -> (r: u32)\n    ensures r == 5,\n{\n    2 + 2\n}\n}\n'
});
const assumptions = Object.freeze([
  'The input is one TestLab-generated Verus function, not submitted customer source and not TestLab JavaScript.',
  'Verus 0.2026.12.06.d8ac11a and its bundled Z3 are trusted for this function. That Z3 is not the TestLab Z3 adapter.',
  'Rustc 1.100.1 is identified by its version string. The compiler installation is not digest-pinned file by file.',
  'A proved postcondition is not implementation-linked verification and does not authorize release.'
]);

function verdict(status, reason, extra = {}) {
  return {
    schemaVersion: 1, tool: 'Verus', version: VERUS_VERSION, status, reason,
    assumptions: [...assumptions], proof: 'NOT_A_PROOF_OF_TESTLAB', implementationLinked: false,
    releaseAuthorized: false, productionReady: false, ...extra
  };
}

function runReapedProcess(binary, args, {timeoutMs, outputLimit, cwd, env}) {
  if (typeof binary !== 'string' || !isAbsolute(binary) || !Array.isArray(args) || args.length > 8 ||
      args.some(arg => typeof arg !== 'string' || arg.includes('\0') || arg.length > 4096) ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 10 || timeoutMs > 180000 ||
      !Number.isSafeInteger(outputLimit) || outputLimit < 1 || outputLimit > 65536 ||
      typeof cwd !== 'string' || !isAbsolute(cwd)) {
    throw Error('Invalid Verus process configuration');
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
      const deadline = Date.now() + 2000;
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
    return createHash('sha256').update(bytes).digest('hex') === VERUS_ZIP_SHA256 ? bytes : null;
  } finally {
    await file.close();
  }
}

async function canonicalDirectory(path) {
  if (typeof path !== 'string' || !isAbsolute(path) || path.includes('\0') || await realpath(path) !== path) return null;
  const info = await stat(path);
  return info.isDirectory() && (info.mode & 0o022) === 0 ? path : null;
}

export function createVerusVerifier({archive, archiveSha256, version, rustupHome, cargoHome} = {}) {
  if (typeof archive !== 'string' || !isAbsolute(archive) || archive.includes('\0') ||
      archiveSha256 !== VERUS_ZIP_SHA256 || version !== VERUS_VERSION ||
      typeof rustupHome !== 'string' || typeof cargoHome !== 'string') {
    throw Error('Pinned Verus archive required');
  }
  return Object.freeze({
    async check(fixture) {
      if (!Object.hasOwn(fixtures, fixture)) throw Error('Unknown Verus fixture');
      if (process.platform !== 'linux' || !process.getuid || process.getuid() === 0) {
        return verdict('INCONCLUSIVE', 'UNPRIVILEGED_WORKER_REQUIRED');
      }
      if (!await readPinnedArchive(archive).catch(() => null)) return verdict('INCONCLUSIVE', 'TOOL_ABSENT_OR_UNPINNED');
      const listed = await runGuestProcess('/usr/bin/unzip', ['-Z1', archive], {timeoutMs: 10000, outputLimit: 4096});
      const names = listed.stdout.split(/\r?\n/).filter(Boolean).sort();
      if (!listed.cleanupVerified || listed.exitCode !== 0 || JSON.stringify(names) !== JSON.stringify([...archiveEntries].sort())) {
        return verdict('INCONCLUSIVE', 'UNTRUSTED_ARCHIVE_LAYOUT');
      }
      const home = await canonicalDirectory(rustupHome).catch(() => null);
      const cargo = await canonicalDirectory(cargoHome).catch(() => null);
      if (!home || !cargo) return verdict('INCONCLUSIVE', 'RUST_TOOLCHAIN_UNPINNED');
      const root = await mkdtemp(join(tmpdir(), 'testlab-verus-'));
      try {
        const extracted = await runGuestProcess('/usr/bin/unzip', ['-q', archive, '-d', root], {timeoutMs: 30000, outputLimit: 4096});
        if (!extracted.cleanupVerified || extracted.exitCode !== 0) return verdict('INCONCLUSIVE', 'ARCHIVE_EXTRACT_FAILED');
        const binary = await realpath(join(root, 'verus-x86-linux', 'verus'));
        const solver = await realpath(join(root, 'verus-x86-linux', 'z3'));
        const toolchainDir = await realpath(join(home, 'toolchains', toolchain));
        if (relative(root, binary).startsWith('..') || relative(root, solver).startsWith('..') ||
            !toolchainDir.startsWith(home + '/toolchains/')) {
          return verdict('INCONCLUSIVE', 'UNTRUSTED_ARCHIVE_LAYOUT');
        }
        let recorded;
        try {
          recorded = JSON.parse(await readFile(join(root, 'verus-x86-linux', 'version.json'), 'utf8'));
        } catch {
          return verdict('INCONCLUSIVE', 'VERSION_MISMATCH');
        }
        if (recorded?.verus?.version !== VERUS_VERSION || recorded?.verus?.toolchain?.startsWith(toolchain) !== true) {
          return verdict('INCONCLUSIVE', 'VERSION_MISMATCH');
        }
        const env = {
          PATH: join(cargo, 'bin') + ':/usr/bin:/bin',
          RUSTUP_HOME: home,
          CARGO_HOME: cargo,
          RUSTUP_TOOLCHAIN: toolchain,
          VERUS_Z3_PATH: solver,
          LANG: 'C',
          HOME: root
        };
        const rustc = await runReapedProcess(join(cargo, 'bin', 'rustc'), ['--version'], {
          timeoutMs: 20000, outputLimit: 1024, cwd: root, env
        });
        if (!rustc.cleanupVerified || rustc.exitCode !== 0 || !(rustc.stdout + rustc.stderr).includes(VERUS_RUSTC_VERSION)) {
          return verdict('INCONCLUSIVE', 'RUST_TOOLCHAIN_UNPINNED');
        }
        const source = join(root, 'fixture.rs');
        await writeFile(source, fixtures[fixture], {flag: 'wx', mode: 0o600});
        const result = await runReapedProcess(binary, [source], {timeoutMs: 120000, outputLimit: 32768, cwd: root, env});
        if (!result.cleanupVerified) return verdict('INCONCLUSIVE', 'CLEANUP_UNCONFIRMED');
        if (result.timedOut) return verdict('TIMED_OUT', 'SOLVER_DEADLINE');
        const output = result.stdout + '\n' + result.stderr;
        const proved = result.exitCode === 0 && output.includes('verification results:: 1 verified, 0 errors') &&
          !output.includes('0 verified') && !/postcondition not satisfied|internal error|panicked/.test(output);
        const unproved = result.exitCode === 1 && output.includes('verification results:: 0 verified, 1 errors') &&
          /postcondition not satisfied/.test(output) && !/internal error|panicked/.test(output);
        if (fixture === 'postcondition-holds' && proved) return verdict('VERIFIED_FUNCTION_POSTCONDITION', 'GENERATED_FUNCTION_VERIFIED');
        if (fixture === 'postcondition-fails' && unproved) return verdict('POSTCONDITION_NOT_PROVED', 'GENERATED_FUNCTION_FAILED');
        return verdict('INCONCLUSIVE', 'UNRECOGNIZED_SOLVER_OUTCOME', {solverExcerpt: output.slice(0, 800)});
      } finally {
        await rm(root, {recursive: true, force: true});
      }
    }
  });
}
