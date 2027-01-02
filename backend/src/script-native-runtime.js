import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {mkdtemp, readFile, realpath, rm, stat, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
import {analyzeScriptSource} from './scripting-language-frontends.js';

const digest = value => createHash('sha256').update(value).digest('hex');
const sha = /^[a-f0-9]{64}$/;
const completed = report => report.status === 'COMMAND_SUCCEEDED' && report.exitCode === 0 &&
  report.terminationConfirmed === true && report.outputTruncated === false;
const registry = Object.freeze({
  php: Object.freeze({candidates: ['/usr/bin/php'], version: ['-n', '-v'], args: ['-n'], filename: 'fixture.php', family: 'PHP_CLI'}),
  ruby: Object.freeze({candidates: ['/usr/bin/ruby'], version: ['--disable=gems,rubyopt', '-v'], args: ['--disable=gems,rubyopt'], filename: 'fixture.rb', family: 'RUBY_CLI'}),
  lua: Object.freeze({candidates: ['/usr/bin/lua5.4', '/usr/bin/lua5.3', '/usr/bin/lua'], version: ['-v'], args: [], filename: 'fixture.lua', family: 'LUA_CLI'}),
  'lua-embedded-tex': Object.freeze({candidates: ['/usr/bin/luatex'], version: ['--version'], args: ['--luaonly'], filename: 'fixture.lua', family: 'LUATEX_EMBEDDED_LUA'}),
});
const fixture = (language, source, call, expected) => Object.freeze({language, source, call, expected});
// Only these immutable fixtures may run. A caller can choose an ID, never
// source text, arguments, executable, environment, harness or oracle.
const fixtures = Object.freeze({
  'php-add': fixture('php', '<?php\nfunction probe($a, $b) { return $a + $b; }\n', 'probe(7, 3)', 10),
  'php-zero-branch': fixture('php', '<?php\nfunction probe($n) { if ($n) { return 1; } else { return 0; } }\n', 'probe(0)', 0),
  'ruby-add': fixture('ruby', 'def probe(a, b)\n  return a + b\nend\n', 'probe(7, 3)', 10),
  'ruby-zero-branch': fixture('ruby', 'def probe(n)\n  if n\n    return 1\n  else\n    return 0\n  end\nend\n', 'probe(0)', 1),
  'lua-add': fixture('lua', 'function probe(a, b)\n  return a + b\nend\n', 'probe(7, 3)', 10),
  'lua-zero-branch': fixture('lua', 'function probe(n)\n  if n then\n    return 1\n  else\n    return 0\n  end\nend\n', 'probe(0)', 1),
  'php-comparison-false': fixture('php', '<?php\nfunction probe($n) { if ($n > 0) { return 1; } else { return 0; } }\n', 'probe(0)', 0),
  'ruby-comparison-false': fixture('ruby', 'def probe(n)\n  if n > 0\n    return 1\n  else\n    return 0\n  end\nend\n', 'probe(0)', 0),
  'lua-comparison-false': fixture('lua', 'function probe(n)\n  if n > 0 then\n    return 1\n  else\n    return 0\n  end\nend\n', 'probe(0)', 0),
  'php-zero-or': fixture('php', '<?php\nfunction probe($n) { if ($n || 9) { return 1; } else { return 0; } }\n', 'probe(0)', 1),
  'ruby-zero-or': fixture('ruby', 'def probe(n)\n  return n || 9\nend\n', 'probe(0)', 0),
  'lua-zero-or': fixture('lua', 'function probe(n)\n  return n or 9\nend\n', 'probe(0)', 0),
  'php-wrong-oracle': fixture('php', '<?php\nfunction probe($a, $b) { return $a + $b; }\n', 'probe(7, 3)', 11),
  'ruby-wrong-oracle': fixture('ruby', 'def probe(a, b)\n  return a + b\nend\n', 'probe(7, 3)', 11),
  // Negative control: actual interpreter returns ten. An incorrect oracle
  // cannot produce a match simply because the process exited successfully.
  'lua-wrong-oracle': fixture('lua', 'function probe(a, b)\n  return a + b\nend\n', 'probe(7, 3)', 11),
});

function sourceFor(entry) {
  const call = entry.call;
  if (entry.language === 'php') return entry.source + `$result = ${call};\nif (!is_int($result)) { exit(31); }\necho 'TESTLAB_INT=' . $result . "\\n";\n`;
  if (entry.language === 'ruby') return entry.source + `result = ${call}\nexit(31) unless result.is_a?(Integer)\nputs "TESTLAB_INT=#{result}"\n`;
  return entry.source + `local result = ${call}\nif math.type(result) ~= "integer" then os.exit(31) end\nio.write("TESTLAB_INT=" .. tostring(result) .. "\\n")\n`;
}

async function fileDigest(path) {
  const before = await stat(path);
  if (!before.isFile() || before.size < 1 || before.size > 128 * 1024 * 1024) throw Error('Unacceptable runtime binary');
  let size = 0;
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) {
    size += chunk.length;
    if (size > 128 * 1024 * 1024) throw Error('Runtime binary too large');
    hash.update(chunk);
  }
  const after = await stat(path);
  if (size !== before.size || before.ino !== after.ino || before.dev !== after.dev || before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs) throw Error('Runtime binary changed');
  return hash.digest('hex');
}

async function resolveRuntime(spec) {
  for (const candidate of spec.candidates) {
    try {
      const path = await realpath(candidate);
      if (path.startsWith('/usr/bin/')) return path;
    } catch { /* try only the registered candidates */ }
  }
  return null;
}

function blocked(reason, invoked = false, extra = {}) {
  return {status: 'BLOCKED', reason, invoked, nativeExecution: 'NOT_CONFIRMED', executed: false,
    executedCustomerSource: false, productionReady: false, deploymentAuthorized: false, ...extra};
}

export async function registerScriptNativeToolchain({runtime, signal} = {}) {
  if (typeof runtime !== 'string' || !Object.hasOwn(registry, runtime)) throw Error('Unregistered script runtime');
  if (signal?.aborted) throw Error('Cancelled');
  const spec = registry[runtime];
  const binary = await resolveRuntime(spec);
  if (!binary) throw Error('Runtime unavailable');
  const binarySha256 = await fileDigest(binary);
  const version = await runBoundedProcess({binary, args: spec.version, timeoutMs: 5000, outputLimit: 4000, signal});
  if (!completed(version) || !version.output.trim() || signal?.aborted) throw Error('Version observation unavailable');
  const identity = {schemaVersion: 1, runtime, family: spec.family, binary, binarySha256, version: version.output.split('\n')[0].slice(0, 160), versionSha256: digest(version.output)};
  return {...identity, toolchainSha256: digest(JSON.stringify(identity))};
}

export async function observeRegisteredScriptNative(input = {}) {
  const allowed = new Set(['fixtureId', 'runtime', 'revisionSha256', 'expectedToolchainSha256', 'signal']);
  if (!input || typeof input !== 'object' || Object.keys(input).some(k => !allowed.has(k)) ||
      typeof input.fixtureId !== 'string' || typeof input.runtime !== 'string' ||
      !Object.hasOwn(fixtures, input.fixtureId) || !Object.hasOwn(registry, input.runtime) ||
      typeof input.revisionSha256 !== 'string' || typeof input.expectedToolchainSha256 !== 'string' ||
      !sha.test(input.revisionSha256) || !sha.test(input.expectedToolchainSha256)) return blocked('UNREGISTERED_INPUT');
  const {fixtureId, runtime, revisionSha256, expectedToolchainSha256, signal} = input;
  if (signal?.aborted) return blocked('CANCELLED');
  const entry = fixtures[fixtureId], spec = registry[runtime];
  if (entry.language !== runtime && !(entry.language === 'lua' && runtime === 'lua-embedded-tex')) return blocked('RUNTIME_LANGUAGE_MISMATCH');
  const syntax = analyzeScriptSource(entry.language, entry.source, spec.filename);
  if (syntax.status !== 'PARSED') return blocked('FIXTURE_NOT_PARSED');
  let enrollment;
  try { enrollment = await registerScriptNativeToolchain({runtime, signal}); }
  catch { return blocked(signal?.aborted ? 'CANCELLED' : 'TOOLCHAIN_UNAVAILABLE'); }
  if (enrollment.toolchainSha256 !== expectedToolchainSha256) return blocked('TOOLCHAIN_MISMATCH');
  if (signal?.aborted) return blocked('CANCELLED');
  const script = sourceFor(entry);
  const scope = {revisionSha256, sourceSha256: digest(entry.source), invocationSha256: digest(entry.call), executableFixtureSha256: digest(script),
    configurationSha256: digest(JSON.stringify({runtime, args: spec.args, filename: spec.filename, expected: entry.expected})), toolchainSha256: expectedToolchainSha256};
  const directory = await mkdtemp(join(tmpdir(), 'testlab-script-native-'));
  const path = join(directory, spec.filename);
  let invoked = false;
  try {
    await writeFile(path, script, {mode: 0o600, flag: 'wx'});
    if (signal?.aborted) return blocked('CANCELLED');
    invoked = true;
    const observation = await runBoundedProcess({binary: enrollment.binary, args: [...spec.args, spec.filename], cwd: directory, timeoutMs: 5000, outputLimit: 1024, signal});
    if (!completed(observation)) return blocked(signal?.aborted ? 'CANCELLED' : 'NATIVE_OBSERVATION_UNCONFIRMED', true, {scope});
    if (signal?.aborted) return blocked('CANCELLED', true, {scope});
    const after = await registerScriptNativeToolchain({runtime, signal});
    if (after.toolchainSha256 !== expectedToolchainSha256 || digest(await readFile(path)) !== scope.executableFixtureSha256) return blocked('OBSERVATION_INPUT_CHANGED', true, {scope});
    const match = /^TESTLAB_INT=(-?(?:0|[1-9][0-9]*))\n$/.exec(observation.output);
    const observed = match ? Number(match[1]) : NaN;
    if (!Number.isSafeInteger(observed)) return blocked('INVALID_NATIVE_RESULT', true, {scope});
    return {status: observed === entry.expected ? 'FIXTURE_MATCHED' : 'FIXTURE_MISMATCHED', fixtureId, language: entry.language,
      runtime, runtimeFamily: spec.family, runtimeVersion: enrollment.version, scope, observed, expected: entry.expected, resultType: 'INTEGER',
      outputSha256: digest(observation.output), invoked: true, nativeExecution: 'REGISTERED_FIXTURE_EXECUTED', executed: true,
      executedCustomerSource: false, productionReady: false, deploymentAuthorized: false, proof: 'NOT_A_PROOF',
      limitations: ['Fixed trusted scalar fixture only', 'Runtime binary and version observation, not complete shared-library or independent host qualification', 'No arbitrary source, sandbox or deployment claim']};
  } catch { return blocked(signal?.aborted ? 'CANCELLED' : 'NATIVE_OBSERVATION_UNCONFIRMED', invoked, {scope}); }
  finally { await rm(directory, {recursive: true, force: true}); }
}
