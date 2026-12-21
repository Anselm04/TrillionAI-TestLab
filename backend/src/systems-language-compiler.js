import {createHash} from 'node:crypto';
import {mkdtemp, realpath, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
import {analyzeSystemsSource} from './systems-language-frontends.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const trustedPrefix = path => path.startsWith('/usr/bin/') || path.startsWith('/usr/lib/gcc/') ||
  path.startsWith('/usr/lib/jvm/') || path.startsWith('/root/.cargo/') || path.startsWith('/root/.rustup/');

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
    args: filename => ['-fsyntax-only', '-std=c11', '-nostdinc', '-fno-builtin', '-fno-asm', '-Wall', '-Wpedantic', filename],
  },
  cpp: {
    candidates: ['/usr/bin/g++'],
    filename: () => 'unit.cpp',
    args: filename => ['-fsyntax-only', '-std=c++17', '-fno-exceptions', '-fno-rtti', '-nostdinc++', '-fno-builtin', '-Wall', '-Wpedantic', filename],
  },
  rust: {
    candidates: [
      '/root/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc',
      '/usr/bin/rustc',
    ],
    filename: () => 'unit.rs',
    args: filename => ['--edition', '2021', '--crate-type', 'lib', '--emit', 'metadata', '-o', 'unit.rmeta', '--cap-lints', 'allow', filename],
  },
  java: {
    candidates: ['/usr/bin/javac'],
    filename: analysis => {
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(analysis.className ?? '')) return null;
      return analysis.className + '.java';
    },
    args: filename => ['--source', '17', '--target', '17', '-proc:none', '-implicit:none', '-g:none', '-d', 'classes', filename],
  },
};

export async function observeNativeSyntax(language, source, path, options = {}) {
  const analysis = analyzeSystemsSource(language, source, path);
  const base = {
    language,
    nativeExecution: 'NOT_PERFORMED',
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    proof: 'NOT_A_PROOF',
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
    if (language === 'java') await writeFile(join(directory, 'classes-marker'), '', {mode: 0o600});
    const {mkdir} = await import('node:fs/promises');
    if (language === 'java') await mkdir(join(directory, 'classes'), {mode: 0o700});
    const version = await runBoundedProcess({
      binary, args: language === 'java' ? ['-version'] : ['--version'], cwd: directory, timeoutMs: 5000, outputLimit: 4000,
    });
    const compiled = await runBoundedProcess({
      binary, args: spec.args(filename), cwd: directory, timeoutMs: 8000, outputLimit: 16000,
    });
    const accepted = compiled.status === 'COMMAND_SUCCEEDED' && compiled.exitCode === 0 && !compiled.outputTruncated;
    return {
      ...base,
      invoked: true,
      reason: accepted ? 'COMPILER_ACCEPTED' : 'COMPILER_REJECTED',
      agreement: accepted ? 'PARSER_AND_COMPILER_ACCEPTED' : 'COMPILER_DISAGREEMENT',
      binary,
      toolchainVersion: version.output.split('\n')[0]?.slice(0, 160) || 'NOT_REPORTED',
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
