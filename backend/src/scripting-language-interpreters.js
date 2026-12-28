import {createHash} from 'node:crypto';
import {mkdtemp, realpath, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
import {analyzeScriptSource} from './scripting-language-frontends.js';

export function scriptSyntaxAccepted(language, checked) {
  if (checked?.status !== 'COMMAND_SUCCEEDED' || checked.exitCode !== 0 || checked.outputTruncated === true || typeof checked.output !== 'string') return false;
  // Exit 0 is not acceptance. PHP and Ruby must report their syntax result.
  // Lua's syntax-only compiler is accepted only when it reports nothing.
  if (language === 'php') return checked.output.includes('No syntax errors detected');
  if (language === 'ruby') return checked.output.includes('Syntax OK');
  if (language === 'lua') return checked.output.trim() === '';
  return false;
}

const hash = value => createHash('sha256').update(value).digest('hex');

const interpreters = {
  php: {
    candidates: ['/usr/bin/php'],
    filename: 'unit.php',
    versionArgs: ['-n', '-v'],
    syntaxArgs: ['-n', '-l', 'unit.php'],
  },
  ruby: {
    candidates: ['/usr/bin/ruby'],
    filename: 'unit.rb',
    versionArgs: ['--disable=gems,rubyopt', '-v'],
    syntaxArgs: ['--disable=gems,rubyopt', '-c', 'unit.rb'],
  },
  lua: {
    candidates: ['/usr/bin/luac', '/usr/bin/luac5.4', '/usr/bin/luac5.3'],
    filename: 'unit.lua',
    versionArgs: ['-v'],
    syntaxArgs: ['-p', 'unit.lua'],
  },
};

async function resolveInterpreter(candidates, override) {
  const list = override ? [override] : candidates;
  for (const candidate of list) {
    if (typeof candidate !== 'string' || !candidate.startsWith('/usr/bin/') || candidate.includes('\0') || candidate.split('/').includes('..')) continue;
    try {
      const resolved = await realpath(candidate);
      if (resolved.startsWith('/usr/bin/')) return resolved;
    } catch { /* try the next pinned candidate */ }
  }
  return null;
}

export async function observeScriptSyntax(language, source, path, options = {}) {
  const analysis = analyzeScriptSource(language, source, path);
  const base = {
    language,
    nativeExecution: 'NOT_PERFORMED',
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    proof: 'NOT_A_PROOF',
    sourceSha256: analysis.sourceSha256,
    parserStatus: analysis.status,
  };
  const spec = interpreters[language];
  if (!spec) return {...base, invoked: false, reason: 'INTERPRETER_NOT_USED', agreement: 'NOT_COMPARED'};
  if (analysis.status !== 'PARSED') {
    return {...base, invoked: false, reason: 'SOURCE_NOT_ELIGIBLE', agreement: 'INTERPRETER_NOT_INVOKED'};
  }
  const binary = await resolveInterpreter(spec.candidates, options.binary);
  if (!binary) return {...base, invoked: false, reason: 'INTERPRETER_NOT_PRESENT', agreement: 'NOT_COMPARED'};
  const directory = await mkdtemp(join(tmpdir(), 'testlab-script-'));
  try {
    await writeFile(join(directory, spec.filename), source, {mode: 0o600});
    const version = await runBoundedProcess({
      binary, args: spec.versionArgs, cwd: directory, timeoutMs: 5000, outputLimit: 4000,
    });
    const checked = await runBoundedProcess({
      binary, args: spec.syntaxArgs, cwd: directory, timeoutMs: 8000, outputLimit: 16000,
    });
    const accepted = scriptSyntaxAccepted(language, checked);
    return {
      ...base,
      invoked: true,
      reason: accepted ? 'INTERPRETER_ACCEPTED' : 'INTERPRETER_REJECTED',
      agreement: accepted ? 'PARSER_AND_INTERPRETER_ACCEPTED' : 'INTERPRETER_DISAGREEMENT',
      binary,
      toolchainVersion: version.status === 'COMMAND_SUCCEEDED'
        ? (version.output.split('\n')[0]?.slice(0, 160) || 'NOT_REPORTED')
        : 'NOT_REPORTED',
      exitCode: checked.exitCode,
      outputSha256: hash(checked.output),
      outputBytes: Buffer.byteLength(checked.output),
      diagnosticExcerpt: checked.output.slice(0, 500),
      cleanup: 'REQUIRED',
    };
  } finally {
    await rm(directory, {recursive: true, force: true});
  }
}
