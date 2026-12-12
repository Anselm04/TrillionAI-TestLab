import {createHash} from 'node:crypto';
import {spawn} from 'node:child_process';
import {constants} from 'node:fs';
import {mkdtemp, mkdir, open, realpath, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute, join, relative} from 'node:path';
import {runGuestProcess} from './guest-sandbox.js';
import {testlabSafetyModel} from './testlab-safety-models.js';

export const ISABELLE_VERSION = 'Isabelle2025-2';
export const ISABELLE_TARBALL_SHA256 = 'a20a507bc7c1270d8be96a9f3fbec06345387789d2dc2c4d3df6260d47bfb33c';
const tarballBytes = 1228480874;
const prefix = 'Isabelle2025-2/';
const sessionName = 'testlab_authorization';
const assumptions = Object.freeze([
  'The input is one theory generated from the canonical TestLab authorization model, not submitted customer source and not TestLab JavaScript.',
  'Isabelle2025-2 is trusted for this finite Boolean lemma. Its bundled provers are not the registered TestLab Z3 adapter.',
  'A checked model lemma is not implementation-linked verification, not refinement to source, and not release authorization.'
]);

const canonicalModel = () => testlabSafetyModel('authorization', {revisionSha256: '0'.repeat(64), faulty: false});

export function isabelleAuthorizationTheory(faulty) {
  if (typeof faulty !== 'boolean') return null;
  const model = testlabSafetyModel('authorization', {revisionSha256: '0'.repeat(64), faulty});
  const grant = model.actions.find(action => action.id === 'grant');
  const accept = model.actions.find(action => action.id === 'accept');
  const expected = model.variables.length === 2 && model.variables[0] === 'granted' && model.variables[1] === 'accepted' &&
    JSON.stringify(model.initial) === JSON.stringify(['and', ['not', 'granted'], ['not', 'accepted']]) &&
    JSON.stringify(model.invariant) === JSON.stringify(['implies', 'accepted', 'granted']) &&
    grant && grant.when === true && JSON.stringify(grant.set) === JSON.stringify({granted: true}) &&
    accept && JSON.stringify(accept.set) === JSON.stringify({accepted: true}) &&
    (accept.when === 'granted' || accept.when === true);
  if (!expected) return null;
  const acceptDefinition = accept.when === true
    ? '  "step_accept s = (fst s, True)"'
    : '  "step_accept s = (if fst s then (fst s, True) else s)"';
  return [
    'theory Testlab_Authorization',
    '  imports Main',
    'begin',
    '',
    '(* Generated from testlab-authorization. This is not an implementation proof. *)',
    '',
    'definition initial_state :: "bool * bool" where',
    '  "initial_state = (False, False)"',
    '',
    'definition invar :: "bool * bool => bool" where',
    '  "invar s = (snd s --> fst s)"',
    '',
    'definition step_grant :: "bool * bool => bool * bool" where',
    '  "step_grant s = (True, snd s)"',
    '',
    'definition step_accept :: "bool * bool => bool * bool" where',
    acceptDefinition,
    '',
    'lemma initial_ok: "invar initial_state"',
    '  by (auto simp add: initial_state_def invar_def step_grant_def step_accept_def)',
    '',
    'lemma grant_ok: "invar s ==> invar (step_grant s)"',
    '  by (auto simp add: initial_state_def invar_def step_grant_def step_accept_def)',
    '',
    'lemma accept_ok: "invar s ==> invar (step_accept s)"',
    '  by (auto simp add: initial_state_def invar_def step_grant_def step_accept_def)',
    '',
    'end',
    ''
  ].join('\n');
}

function verdict(status, reason, extra = {}) {
  return {
    schemaVersion: 1, tool: 'Isabelle/HOL', version: ISABELLE_VERSION, status, reason,
    modelId: 'testlab-authorization',
    modelSha256: createHash('sha256').update(JSON.stringify(canonicalModel())).digest('hex'),
    assumptions: [...assumptions], proof: 'MODEL_LEMMA_NOT_IMPLEMENTATION', implementationLinked: false,
    releaseAuthorized: false, productionReady: false, ...extra
  };
}

function runReapedProcess(binary, args, {timeoutMs, cwd, env}) {
  if (typeof binary !== 'string' || !isAbsolute(binary) || !Array.isArray(args) || args.length > 12 ||
      args.some(arg => typeof arg !== 'string' || arg.includes('\0') || arg.length > 4096) ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 10 || timeoutMs > 600000 ||
      typeof cwd !== 'string' || !isAbsolute(cwd)) {
    throw Error('Invalid Isabelle process configuration');
  }
  return new Promise(resolve => {
    let child;
    try {
      child = spawn(binary, args, {shell: false, detached: true, cwd, stdio: ['ignore', 'pipe', 'pipe'], env});
    } catch {
      return resolve({exitCode: null, error: 'SPAWN_FAILED', cleanupVerified: false, excerpt: ''});
    }
    const markers = {finished: false, failed: false, unfinished: false};
    let carry = '';
    const tail = [];
    let tailBytes = 0;
    let timedOut = false, error = null, done = false, timer;
    const scan = text => {
      const window = carry + text;
      if (window.includes('Finished ' + sessionName + ' (')) markers.finished = true;
      if (window.includes('Failed to finish proof')) markers.failed = true;
      if (window.includes('Unfinished session(s): ' + sessionName)) markers.unfinished = true;
      carry = window.slice(-160);
      tail.push(text);
      tailBytes += text.length;
      while (tailBytes > 8000 && tail.length > 1) tailBytes -= tail.shift().length;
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
      resolve({exitCode, error, timedOut, cleanupVerified, markers, excerpt: tail.join('').slice(-800)});
    };
    for (const name of ['stdout', 'stderr']) child[name].on('data', chunk => scan(chunk.toString('utf8')));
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
    return hash.digest('hex') === ISABELLE_TARBALL_SHA256;
  } finally {
    await file.close();
  }
}

export function createIsabelleVerifier({archive, archiveSha256, version} = {}) {
  if (typeof archive !== 'string' || !isAbsolute(archive) || archive.includes('\0') ||
      archiveSha256 !== ISABELLE_TARBALL_SHA256 || version !== ISABELLE_VERSION) {
    throw Error('Pinned Isabelle2025-2 archive required');
  }
  return Object.freeze({
    async check(fixture) {
      if (fixture !== 'invariant-holds' && fixture !== 'invariant-fails') throw Error('Unknown Isabelle fixture');
      if (process.platform !== 'linux' || !process.getuid || process.getuid() === 0) {
        return verdict('INCONCLUSIVE', 'UNPRIVILEGED_WORKER_REQUIRED');
      }
      const theory = isabelleAuthorizationTheory(fixture === 'invariant-fails');
      if (!theory || theory.includes('sorry') || theory.includes('oops')) {
        return verdict('INCONCLUSIVE', 'TRANSLATION_UNSUPPORTED');
      }
      if (!await pinnedArchive(archive).catch(() => false)) return verdict('INCONCLUSIVE', 'TOOL_ABSENT_OR_UNPINNED');
      const root = await mkdtemp(join(tmpdir(), 'testlab-isabelle-'));
      try {
        const extracted = await runGuestProcess('/usr/bin/tar', ['--no-same-owner', '-xzf', archive, '-C', root], {
          timeoutMs: 300000, outputLimit: 8192
        });
        if (!extracted.cleanupVerified || extracted.exitCode !== 0) return verdict('INCONCLUSIVE', 'ARCHIVE_EXTRACT_FAILED');
        const binary = await realpath(join(root, prefix, 'bin/isabelle'));
        if (relative(root, binary).startsWith('..')) return verdict('INCONCLUSIVE', 'UNTRUSTED_ARCHIVE_LAYOUT');
        const home = join(root, 'isabelle-user');
        await mkdir(home, {mode: 0o700});
        const env = {
          PATH: '/usr/bin:/bin', LANG: 'C.UTF-8', LC_ALL: 'C.UTF-8',
          HOME: home, USER: 'testlab', ISABELLE_HOME_USER: home
        };
        const versionProbe = await runReapedProcess(binary, ['version'], {timeoutMs: 30000, cwd: root, env});
        if (!versionProbe.cleanupVerified || versionProbe.exitCode !== 0 || !versionProbe.excerpt.includes(ISABELLE_VERSION)) {
          return verdict('INCONCLUSIVE', 'VERSION_MISMATCH', {solverExcerpt: versionProbe.excerpt});
        }
        const session = join(root, 'session');
        await mkdir(session, {mode: 0o700});
        await writeFile(join(session, 'ROOT'), 'session "' + sessionName + '" = HOL +\n  theories\n    Testlab_Authorization\n', {flag: 'wx', mode: 0o600});
        await writeFile(join(session, 'Testlab_Authorization.thy'), theory, {flag: 'wx', mode: 0o600});
        const result = await runReapedProcess(binary, ['build', '-D', session, '-o', 'document=false', '-o', 'browser_info=false', '-o', 'threads=1'], {
          timeoutMs: 540000, cwd: root, env
        });
        if (!result.cleanupVerified) return verdict('INCONCLUSIVE', 'CLEANUP_UNCONFIRMED', {solverExcerpt: result.excerpt});
        if (result.timedOut) return verdict('TIMED_OUT', 'SOLVER_DEADLINE', {solverExcerpt: result.excerpt});
        const proved = result.exitCode === 0 && result.markers.finished && !result.markers.failed && !result.markers.unfinished;
        const unproved = result.exitCode !== 0 && result.exitCode !== null && result.markers.failed && result.markers.unfinished && !result.markers.finished;
        if (fixture === 'invariant-holds' && proved) return verdict('MODEL_LEMMA_PROVED', 'GENERATED_AUTHORIZATION_LEMMA_CHECKED');
        if (fixture === 'invariant-fails' && unproved) return verdict('LEMMA_NOT_PROVED', 'FAULTY_AUTHORIZATION_GUARD_REJECTED');
        return verdict('INCONCLUSIVE', 'UNRECOGNIZED_SOLVER_OUTCOME', {solverExcerpt: result.excerpt});
      } finally {
        await rm(root, {recursive: true, force: true});
      }
    }
  });
}
