import {createHash} from 'node:crypto';
import {constants} from 'node:fs';
import {mkdtemp, open, realpath, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute, join} from 'node:path';
import {runGuestProcess} from './guest-sandbox.js';

const sha = /^[0-9a-f]{64}$/;
const versionPattern = /^\d{1,4}\.\d{1,4}(\.\d{1,4})?$/;
const maximumBytes = 64 * 1024 * 1024;
const fixtures = Object.freeze({
  'safe-increment': 'int main(void){unsigned int x=1u;__CPROVER_assert(x+1u==2u,"holds");return 0;}\n',
  'unsafe-increment': 'int main(void){unsigned int x=1u;__CPROVER_assert(x+1u==0u,"fails");return 0;}\n'
});
const assumptions = Object.freeze([
  'The fixture is a TestLab-generated one-function C program, not submitted customer source.',
  'CBMC is invoked with a fixed unwind bound of 2 and no caller-supplied flags or source.',
  'A bounded fixture result is not a proof for every input, not memory safety of TestLab, and not source-to-binary correspondence.'
]);

function verdict(status, reason, extra = {}) {
  return {
    schemaVersion: 1, tool: 'CBMC', status, reason, assumptions: [...assumptions],
    proof: 'NOT_A_PROOF', implementationLinked: false, binaryCorrespondence: 'NOT_CLAIMED',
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

export function createCbmcVerifier({binary, binarySha256, version} = {}) {
  if (typeof binary !== 'string' || !isAbsolute(binary) || binary.includes('\0') ||
      typeof binarySha256 !== 'string' || !sha.test(binarySha256) ||
      typeof version !== 'string' || !versionPattern.test(version)) {
    throw Error('Pinned CBMC binary configuration required');
  }
  return Object.freeze({
    async check(fixture) {
      if (!Object.hasOwn(fixtures, fixture)) throw Error('Unknown CBMC fixture');
      if (process.platform !== 'linux' || !process.getuid || process.getuid() === 0) {
        return verdict('INCONCLUSIVE', 'UNPRIVILEGED_WORKER_REQUIRED');
      }
      if (!await pinnedBinary(binary, binarySha256).catch(() => null)) {
        return verdict('INCONCLUSIVE', 'TOOL_ABSENT_OR_UNPINNED');
      }
      const versionProbe = await runGuestProcess(binary, ['--version'], {timeoutMs: 5000, outputLimit: 4096});
      const versionText = versionProbe.stdout + '\n' + versionProbe.stderr;
      if (!versionProbe.cleanupVerified || versionProbe.exitCode !== 0 || !versionText.includes(version)) {
        return verdict('INCONCLUSIVE', 'VERSION_MISMATCH');
      }
      const root = await mkdtemp(join(tmpdir(), 'testlab-cbmc-'));
      try {
        const source = join(root, 'fixture.c');
        await writeFile(source, fixtures[fixture], {flag: 'wx', mode: 0o600});
        const result = await runGuestProcess(binary, ['--unwind', '2', '--unwinding-assertions', source], {
          timeoutMs: 15000, outputLimit: 16384
        });
        if (!result.cleanupVerified) return verdict('INCONCLUSIVE', 'CLEANUP_UNCONFIRMED', {version});
        if (result.timedOut) return verdict('TIMED_OUT', 'SOLVER_DEADLINE', {version});
        const output = result.stdout + '\n' + result.stderr;
        const held = result.exitCode === 0 && output.includes('VERIFICATION SUCCESSFUL') && !output.includes('VERIFICATION FAILED');
        const violated = result.exitCode === 10 && output.includes('VERIFICATION FAILED') && !output.includes('VERIFICATION SUCCESSFUL');
        if (fixture === 'safe-increment' && held) {
          return verdict('BOUNDED_VERIFICATION_PASSED', 'FIXED_UNWIND_ASSERTION_HELD', {version, unwind: 2});
        }
        if (fixture === 'unsafe-increment' && violated) {
          return verdict('DISPROVEN_WITH_COUNTEREXAMPLE', 'FIXED_UNWIND_ASSERTION_FAILED', {version, unwind: 2});
        }
        return verdict('INCONCLUSIVE', 'UNRECOGNIZED_SOLVER_OUTCOME', {version});
      } finally {
        await rm(root, {recursive: true, force: true});
      }
    }
  });
}
