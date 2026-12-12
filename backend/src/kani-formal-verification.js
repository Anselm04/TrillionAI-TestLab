import {createHash} from 'node:crypto';
import {spawn} from 'node:child_process';
import {constants} from 'node:fs';
import {mkdtemp, open, readdir, readFile, realpath, rm, stat, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute, join, relative} from 'node:path';
import {runGuestProcess} from './guest-sandbox.js';

export const KANI_VERSION = '0.68.0';
export const KANI_TARBALL_SHA256 = '32e2b484d73ede0bbf64a2cf0879c4259422497d8aec4ee67d448de9ae7843d3';
export const KANI_RUSTC_VERSION = 'rustc 1.100.0-nightly (8925ea358 2026-08-20)';
const tarballBytes = 140315343;
const entryCount = 145;
const prefix = 'kani-0.68.0/';
const toolchain = 'nightly-2026-08-21-x86_64-unknown-linux-gnu';
const unwind = '2';
const fixtures = Object.freeze({
  'assertion-holds': '#[kani::proof]\nfn testlab_holds() {\n    let x: u32 = 1;\n    assert!(x + 1 == 2);\n}\n',
  'assertion-fails': '#[kani::proof]\nfn testlab_fails() {\n    let x: u32 = 1;\n    assert!(x + 1 == 0);\n}\n'
});
const assumptions = Object.freeze([
  'The input is one TestLab-generated Kani harness with a concrete value, not submitted customer source and not TestLab.',
  'Kani 0.68.0 is invoked at unwind 2. Its bundled CBMC is not the TestLab CBMC adapter.',
  'The Rust nightly is identified by the version string recorded in the bundle, not by a digest of every compiler file.',
  'A bounded harness result is not a proof for every input, not memory safety of TestLab, and not release authorization.'
]);

function verdict(status, reason, extra = {}) {
  return {
    schemaVersion: 1, tool: 'Kani', version: KANI_VERSION, status, reason, unwind: 2,
    assumptions: [...assumptions], proof: 'NOT_A_PROOF', implementationLinked: false,
    binaryCorrespondence: 'NOT_CLAIMED', releaseAuthorized: false, productionReady: false, ...extra
  };
}

function runReapedProcess(binary, args, {timeoutMs, outputLimit, cwd, env}) {
  if (typeof binary !== 'string' || !isAbsolute(binary) || !Array.isArray(args) || args.length > 8 ||
      args.some(arg => typeof arg !== 'string' || arg.includes('\0') || arg.length > 4096) ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 10 || timeoutMs > 180000 ||
      !Number.isSafeInteger(outputLimit) || outputLimit < 1 || outputLimit > 65536 ||
      typeof cwd !== 'string' || !isAbsolute(cwd)) {
    throw Error('Invalid Kani process configuration');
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
    const keepTail = (name, chunk) => {
      streams[name].push(chunk);
      sizes[name] += chunk.length;
      while (sizes[name] > outputLimit && streams[name].length) {
        truncated = true;
        const extra = sizes[name] - outputLimit;
        if (streams[name][0].length <= extra) {
          sizes[name] -= streams[name][0].length;
          streams[name].shift();
        } else {
          streams[name][0] = streams[name][0].subarray(extra);
          sizes[name] = outputLimit;
        }
      }
    };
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
    for (const name of ['stdout', 'stderr']) child[name].on('data', chunk => keepTail(name, chunk));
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

async function canonicalDirectory(path) {
  if (typeof path !== 'string' || !isAbsolute(path) || path.includes('\0') || await realpath(path) !== path) return false;
  const info = await stat(path);
  return info.isDirectory() && (info.mode & 0o022) === 0;
}

async function readPinnedArchive(archive) {
  if (await realpath(archive) !== archive) return false;
  const file = await open(archive, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    if (!info.isFile() || info.size !== tarballBytes || (info.mode & 0o022) !== 0) return false;
    const bytes = Buffer.alloc(tarballBytes);
    let offset = 0;
    while (offset < tarballBytes) {
      const {bytesRead} = await file.read(bytes, offset, tarballBytes - offset, offset);
      if (!bytesRead) return false;
      offset += bytesRead;
    }
    return createHash('sha256').update(bytes).digest('hex') === KANI_TARBALL_SHA256;
  } finally {
    await file.close();
  }
}

async function driverLibrary(toolchainDirectory) {
  const lib = await realpath(join(toolchainDirectory, 'lib'));
  if (relative(toolchainDirectory, lib).startsWith('..')) return null;
  const names = (await readdir(lib)).filter(name => /^librustc_driver-.+\.so$/.test(name));
  if (names.length !== 1) return null;
  const library = await realpath(join(lib, names[0]));
  return relative(lib, library).startsWith('..') ? null : lib;
}

export function createKaniVerifier({archive, archiveSha256, version, rustupHome, cargoHome} = {}) {
  if (typeof archive !== 'string' || !isAbsolute(archive) || archive.includes('\0') ||
      archiveSha256 !== KANI_TARBALL_SHA256 || version !== KANI_VERSION ||
      typeof rustupHome !== 'string' || typeof cargoHome !== 'string') {
    throw Error('Pinned Kani 0.68.0 archive required');
  }
  return Object.freeze({
    async check(fixture) {
      if (!Object.hasOwn(fixtures, fixture)) throw Error('Unknown Kani fixture');
      if (process.platform !== 'linux' || !process.getuid || process.getuid() === 0) {
        return verdict('INCONCLUSIVE', 'UNPRIVILEGED_WORKER_REQUIRED');
      }
      if (!await canonicalDirectory(rustupHome).catch(() => false) || !await canonicalDirectory(cargoHome).catch(() => false)) {
        return verdict('INCONCLUSIVE', 'RUST_TOOLCHAIN_UNPINNED');
      }
      if (!await readPinnedArchive(archive).catch(() => false)) return verdict('INCONCLUSIVE', 'TOOL_ABSENT_OR_UNPINNED');
      const listed = await runGuestProcess('/usr/bin/tar', ['-tzf', archive], {timeoutMs: 30000, outputLimit: 65536});
      const names = listed.stdout.split(/\r?\n/).filter(Boolean);
      const trusted = names.length === entryCount && names.every(name =>
        name.startsWith(prefix) && !name.startsWith('/') && !name.split('/').includes('..'));
      if (!listed.cleanupVerified || listed.exitCode !== 0 || listed.truncated || !trusted ||
          !names.includes(prefix + 'bin/kani-driver') || !names.includes(prefix + 'rustc-version')) {
        return verdict('INCONCLUSIVE', 'UNTRUSTED_ARCHIVE_LAYOUT');
      }
      const root = await mkdtemp(join(tmpdir(), 'testlab-kani-'));
      try {
        const extracted = await runGuestProcess('/usr/bin/tar', ['--no-same-owner', '-xzf', archive, '-C', root], {
          timeoutMs: 60000, outputLimit: 4096
        });
        if (!extracted.cleanupVerified || extracted.exitCode !== 0) return verdict('INCONCLUSIVE', 'ARCHIVE_EXTRACT_FAILED');
        const recorded = (await readFile(join(root, prefix, 'rustc-version'), 'utf8')).trim();
        if (recorded !== KANI_RUSTC_VERSION) return verdict('INCONCLUSIVE', 'VERSION_MISMATCH');
        const toolchainDirectory = await realpath(join(rustupHome, 'toolchains', toolchain));
        if (!toolchainDirectory.startsWith(rustupHome + '/toolchains/')) return verdict('INCONCLUSIVE', 'RUST_TOOLCHAIN_UNPINNED');
        const lib = await driverLibrary(toolchainDirectory);
        const binary = await realpath(join(root, prefix, 'bin/kani-driver'));
        const bin = await realpath(join(root, prefix, 'bin'));
        const rustc = await realpath(join(toolchainDirectory, 'bin', 'rustc'));
        if (!lib || relative(root, binary).startsWith('..') || relative(root, bin).startsWith('..') ||
            relative(toolchainDirectory, rustc).startsWith('..')) {
          return verdict('INCONCLUSIVE', 'RUST_TOOLCHAIN_UNPINNED');
        }
        const env = {
          PATH: [bin, join(cargoHome, 'bin'), join(toolchainDirectory, 'bin'), '/usr/bin', '/bin'].join(':'),
          RUSTUP_HOME: rustupHome, CARGO_HOME: cargoHome, RUSTUP_TOOLCHAIN: toolchain,
          LD_LIBRARY_PATH: lib, LANG: 'C', HOME: root
        };
        const versionProbe = await runReapedProcess(binary, ['--version'], {timeoutMs: 15000, outputLimit: 2048, cwd: root, env});
        const rustcProbe = await runReapedProcess(rustc, ['--version'], {timeoutMs: 15000, outputLimit: 2048, cwd: root, env});
        if (!versionProbe.cleanupVerified || versionProbe.exitCode !== 0 || !versionProbe.stdout.startsWith('Kani Rust Verifier ' + KANI_VERSION) ||
            !rustcProbe.cleanupVerified || rustcProbe.exitCode !== 0 || rustcProbe.stdout.trim() !== KANI_RUSTC_VERSION) {
          return verdict('INCONCLUSIVE', 'VERSION_MISMATCH');
        }
        const source = join(root, 'fixture.rs');
        await writeFile(source, fixtures[fixture], {flag: 'wx', mode: 0o600});
        const result = await runReapedProcess(binary, ['--default-unwind', unwind, source], {
          timeoutMs: 180000, outputLimit: 65536, cwd: root, env
        });
        if (!result.cleanupVerified) return verdict('INCONCLUSIVE', 'CLEANUP_UNCONFIRMED');
        if (result.timedOut) return verdict('TIMED_OUT', 'SOLVER_DEADLINE');
        const output = result.stdout + '\n' + result.stderr;
        const held = result.exitCode === 0 && output.includes('VERIFICATION:- SUCCESSFUL') && output.includes('Status: SUCCESS') &&
          !output.includes('VERIFICATION:- FAILED') && !output.includes('Status: FAILURE');
        const violated = result.exitCode === 1 && output.includes('VERIFICATION:- FAILED') && output.includes('Status: FAILURE') &&
          !output.includes('VERIFICATION:- SUCCESSFUL');
        if (fixture === 'assertion-holds' && held) return verdict('BOUNDED_VERIFICATION_PASSED', 'FIXED_UNWIND_ASSERTION_HELD');
        if (fixture === 'assertion-fails' && violated) return verdict('DISPROVEN_WITH_COUNTEREXAMPLE', 'FIXED_UNWIND_ASSERTION_FAILED');
        return verdict('INCONCLUSIVE', 'UNRECOGNIZED_SOLVER_OUTCOME', {solverExcerpt: output.slice(-800)});
      } finally {
        await rm(root, {recursive: true, force: true});
      }
    }
  });
}
