import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {mkdir, mkdtemp, realpath, rm, writeFile} from 'node:fs/promises';
import {homedir, tmpdir} from 'node:os';
import {join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
import {analyzeSystemsSource} from './systems-language-frontends.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const trustedPrefix = path => path.startsWith('/usr/bin/') || path.startsWith('/usr/lib/gcc/') ||
  path.startsWith('/usr/lib/jvm/') || path.startsWith('/root/.cargo/') || path.startsWith('/root/.rustup/') ||
  (path.startsWith(join(homedir(), '.rustup', 'toolchains') + '/') && path.endsWith('/bin/rustc'));

async function binaryDigest(path) {
  const digest = createHash('sha256');
  for await (const bytes of createReadStream(path)) digest.update(bytes);
  return digest.digest('hex');
}

async function resolveCompiler(candidates, override) {
  const list = override ? [override] : candidates;
  for (const candidate of list) {
    if (typeof candidate !== 'string' || !candidate.startsWith('/') || candidate.includes('\0') || candidate.split('/').includes('..')) continue;
    try {
      const resolved = await realpath(candidate);
      if (trustedPrefix(resolved)) return resolved;
    } catch { /* try the next pinned candidate */ }
  }
  return null;
}

const compilers = {
  c: {
    candidates: ['/usr/bin/gcc'],
    filename: () => 'unit.c',
    args: filename => ['-fsyntax-only', '-fdiagnostics-format=json', '-std=c11', '-nostdinc', '-fno-builtin', '-fno-asm', '-Wall', '-Wpedantic', filename],
  },
  cpp: {
    candidates: ['/usr/bin/g++'],
    filename: () => 'unit.cpp',
    args: filename => ['-fsyntax-only', '-fdiagnostics-format=json', '-std=c++17', '-fno-exceptions', '-fno-rtti', '-nostdinc++', '-fno-builtin', '-Wall', '-Wpedantic', filename],
  },
  rust: {
    candidates: [
      '/root/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc',
      '/usr/bin/rustc',
    ],
    filename: () => 'unit.rs',
    args: filename => ['--edition', '2021', '--error-format=json', '--crate-type', 'lib', '--emit', 'metadata', '-o', 'unit.rmeta', '--cap-lints', 'allow', filename],
    versionTimeoutMs: 15000,
    timeoutMs: 30000,
  },
  java: {
    candidates: ['/usr/bin/javac'],
    filename: analysis => {
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(analysis.className ?? '')) return null;
      return analysis.className + '.java';
    },
    args: filename => ['--source', '17', '--target', '17', '-XDrawDiagnostics', '-proc:none', '-implicit:none', '-g:none', '-d', 'classes', filename],
  },
};

function diagnosticLocation(source, line, column) {
  if (!Number.isSafeInteger(line) || line < 1 || !Number.isSafeInteger(column) || column < 1) return null;
  const lines = source.split('\n');
  if (line > lines.length || column > lines[line - 1].length + 1) return null;
  const startByte = lines.slice(0, line - 1).reduce((size, text) => size + Buffer.byteLength(text) + 1, 0) + column - 1;
  return {line, column, startByte};
}

function structuredDiagnostics(language, output, source, filename) {
  const diagnostics = [];
  const add = (level, message, location, startByte, endByte) => {
    if (!['error', 'warning'].includes(level) || typeof message !== 'string') return;
    const start = startByte ?? location?.startByte ?? null;
    if (start !== null && (!Number.isSafeInteger(start) || start < 0 || start > source.length)) return;
    const end = Number.isSafeInteger(endByte) && endByte >= start && endByte <= source.length ? endByte : null;
    diagnostics.push({severity: level, message: message.slice(0, 512), startByte: start, endByte: end,
      line: location?.line ?? null, column: location?.column ?? null});
  };
  if (language === 'c' || language === 'cpp') {
    let items;
    try {
      items = JSON.parse(output);
    } catch {
      return [];
    }
    if (!Array.isArray(items)) return [];
    for (const item of items.slice(0, 32)) {
      const mark = item.locations?.[0];
      const caret = mark?.caret;
      if (caret?.file !== filename) continue;
      const location = diagnosticLocation(source, caret.line, caret['byte-column']);
      const finish = mark.finish;
      const end = finish?.file === filename
        ? diagnosticLocation(source, finish.line, finish['byte-column'] + 1) : null;
      add(item.kind, item.message, location, null, end?.startByte);
    }
  } else if (language === 'rust') {
    for (const line of output.split('\n').filter(Boolean).slice(0, 32)) {
      let item;
      try {
        item = JSON.parse(line);
      } catch {
        return [];
      }
      const primary = item.spans?.find(span => span.is_primary && span.file_name === filename);
      if (primary) add(item.level, item.message,
        diagnosticLocation(source, primary.line_start, primary.column_start), primary.byte_start, primary.byte_end);
    }
  } else {
    for (const line of output.split('\n').slice(0, 32)) {
      const match = /^([^:]+):(\d+):(\d+): (compiler\.(err|warn)\..+)$/.exec(line);
      if (match?.[1] !== filename) continue;
      add(match[5] === 'err' ? 'error' : 'warning', match[4],
        diagnosticLocation(source, Number(match[2]), Number(match[3])));
    }
  }
  return diagnostics;
}

export async function observeNativeSyntax(language, source, path, options = {}) {
  const analysis = analyzeSystemsSource(language, source, path);
  const base = {
    language,
    nativeExecution: 'NOT_PERFORMED',
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    proof: 'NOT_A_PROOF',
    sourcePath: path,
    sourceSha256: analysis.sourceSha256,
    parserStatus: analysis.status,
  };
  if (language === 'shell' || !compilers[language]) {
    return {...base, invoked: false, reason: 'COMPILER_NOT_USED', agreement: 'NOT_COMPARED'};
  }
  if (analysis.status !== 'PARSED') {
    return {...base, invoked: false, reason: 'SOURCE_NOT_ELIGIBLE', agreement: 'COMPILER_NOT_INVOKED'};
  }
  const spec = compilers[language];
  const filename = spec.filename(analysis);
  if (!filename) return {...base, invoked: false, reason: 'UNSAFE_OUTPUT_NAME', agreement: 'COMPILER_NOT_INVOKED'};
  const binary = await resolveCompiler(spec.candidates, options.binary);
  if (!binary) return {...base, invoked: false, reason: 'COMPILER_NOT_PRESENT', agreement: 'NOT_COMPARED'};
  const directory = await mkdtemp(join(tmpdir(), 'testlab-systems-'));
  try {
    await writeFile(join(directory, filename), source, {mode: 0o600});
    if (language === 'java') await mkdir(join(directory, 'classes'), {mode: 0o700});
    const compilerSha256 = await binaryDigest(binary);
    const version = await runBoundedProcess({
      binary, args: language === 'java' ? ['-version'] : ['--version'], cwd: directory, timeoutMs: spec.versionTimeoutMs ?? 5000, outputLimit: 4000, signal: options.signal,
    });
    const compiled = await runBoundedProcess({
      binary, args: spec.args(filename), cwd: directory, timeoutMs: spec.timeoutMs ?? 8000, outputLimit: 16000, signal: options.signal,
    });
    const completed = compiled.terminationConfirmed && !compiled.outputTruncated && Number.isInteger(compiled.exitCode) &&
      ['COMMAND_SUCCEEDED', 'COMMAND_FAILED'].includes(compiled.status);
    const accepted = completed && compiled.status === 'COMMAND_SUCCEEDED' && compiled.exitCode === 0;
    const nativeDiagnostics = completed ? structuredDiagnostics(language, compiled.output, source, filename) : [];
    const rejected = completed && !accepted && nativeDiagnostics.some(diagnostic => diagnostic.severity === 'error');
    return {
      ...base,
      invoked: true,
      reason: accepted ? 'COMPILER_ACCEPTED' : rejected ? 'COMPILER_REJECTED' : 'COMPILER_OBSERVATION_UNCONFIRMED',
      agreement: accepted ? 'PARSER_AND_COMPILER_ACCEPTED' : rejected ? 'COMPILER_DISAGREEMENT' : 'NOT_COMPARED',
      compilerStatus: compiled.status,
      nativeDiagnostics,
      binary,
      compilerSha256,
      toolchainVersion: version.status === 'COMMAND_SUCCEEDED' && !version.outputTruncated
        ? version.output.split('\n')[0]?.slice(0, 160) || 'NOT_REPORTED'
        : 'NOT_REPORTED',
      exitCode: compiled.exitCode,
      outputSha256: hash(compiled.output),
      outputBytes: Buffer.byteLength(compiled.output),
      diagnosticExcerpt: compiled.output.slice(0, 500),
      cleanup: 'REQUIRED',
    };
  } finally {
    await rm(directory, {recursive: true, force: true});
  }
}

export {registerNativeObjectToolchain, observeRegisteredNativeBuild} from './native-object-replay.js';
