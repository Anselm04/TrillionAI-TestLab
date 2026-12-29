import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat, mkdtemp, realpath, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {extname, isAbsolute, join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';

const maxSource = 65536;
const maxNodes = 2048;
const maxDepth = 96;
const digest = /^[a-f0-9]{64}$/;
const word = /^[\x21-\x7e]{1,96}$/;
const fieldName = /^[A-Za-z0-9_]{0,96}$/;
const hash = value => createHash('sha256').update(value).digest('hex');
const decode = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});

const grammars = new Map([
  ['julia', ['julia', ['.jl']]],
  ['r', ['r', ['.r', '.R']]],
  ['matlab', ['matlab', ['.m']]],
  ['powershell', ['powershell', ['.ps1', '.psm1', '.psd1']]],
  ['swift', ['swift', ['.swift']]],
  ['objective-c', ['objc', ['.m']]],
  ['haskell', ['haskell', ['.hs']]],
  ['elixir', ['elixir', ['.ex', '.exs']]],
  ['erlang', ['erlang', ['.erl', '.hrl']]],
  ['ocaml', ['ocaml', ['.ml']]],
  ['fsharp', ['fsharp', ['.fs', '.fsx']]],
  ['clojure', ['clojure', ['.clj', '.cljs', '.cljc', '.edn']]],
  ['terraform', ['hcl', ['.tf', '.tfvars']]],
  ['solidity', ['solidity', ['.sol']]],
  ['vyper', [null, ['.vy']]],
  ['fortran', ['fortran', ['.f90', '.f95', '.f03', '.f08']]],
  ['cobol', ['cobol', ['.cob', '.cbl']]],
  ['verilog', ['verilog', ['.v', '.vh']]],
  ['vhdl', ['vhdl', ['.vhd', '.vhdl']]],
  ['systemverilog', ['verilog', ['.sv', '.svh']]],
]);

const provider = symbol => symbol === null ? 'Vyper 0.4.3 unannotated AST' : 'Tree-sitter 0.26.9 and language-pack 2.3.0';

export function grammarSyntaxCatalogProfiles() {
  return Object.fromEntries([...grammars].map(([language, [symbol, extensions]]) => {
    const limitations = [
      'Operator-provisioned native parser and bounded single-file input',
      'Registered extensions in this profile: ' + extensions.join(', '),
      'Language version, dialect completeness, import resolution, execution and semantic analysis are unverified',
    ];
    if (language === 'verilog' || language === 'systemverilog') {
      limitations.push('Shared Verilog/SystemVerilog grammar; dialect exclusivity is unverified');
    }
    if (language === 'terraform') limitations.push('HCL syntax only; Terraform provider and configuration semantics are unverified');
    return [language, {
      qualification: 'PARTIAL', runStatus: 'NOT_EXECUTED', scope: 'SINGLE_FILE',
      capabilities: [symbol ? 'CST_RANGES' : 'AST_RANGES'], limitations,
      profiles: [{
        id: 'grammar-syntax:' + language, qualification: 'PARTIAL', platform: 'linux-x64',
        toolchains: [provider(symbol)], limitations,
        evidence: {independentQualification: 'NOT_QUALIFIED', fixtures: ['backend/test/grammar-syntax-qualification.mjs']},
      }],
    }];
  }));
}

function bindSample(sample, extensions) {
  const {path, source, revisionSha256} = sample ?? {};
  if (typeof path !== 'string' || path.length > 4096 || /[\\\0]/.test(path) ||
      path.split('/').some(part => !part || part === '.' || part === '..') ||
      !extensions.includes(extname(path)) || !(source instanceof Uint8Array) ||
      source.length < 1 || source.length > maxSource || typeof revisionSha256 !== 'string' || !digest.test(revisionSha256)) {
    throw Error('Invalid immutable grammar sample');
  }
  const bytes = Buffer.from(source);
  if (decode.decode(bytes).includes('\0')) throw Error('Invalid grammar source');
  return Object.freeze({path, revisionSha256, source: bytes, sourceSha256: hash(bytes)});
}

function artifact(path, sha256) {
  if (typeof path !== 'string' || !isAbsolute(path) || path.includes('\0') ||
      typeof sha256 !== 'string' || !digest.test(sha256)) throw Error('Pinned grammar toolchain artifact required');
  return {path, sha256};
}

// The caller provisions these artifacts in an operator-controlled directory.
// Hash validation accompanies sample binding; OS containment is supplied by the
// worker deployment, rather than by the subprocess wrapper.
async function checkArtifact({path, sha256}) {
  const info = await lstat(path);
  if (!info.isFile() || info.size > 64 * 1024 * 1024 || await realpath(path) !== path) {
    throw Error('Unexpected grammar toolchain file');
  }
  const checked = createHash('sha256');
  for await (const chunk of createReadStream(path)) checked.update(chunk);
  if (checked.digest('hex') !== sha256) throw Error('Grammar toolchain digest mismatch');
}

function utf8Boundary(bytes, offset) {
  return offset === bytes.length || (bytes[offset] & 0xc0) !== 0x80;
}

function checkedNodes(nodes, bytes, requireContainment) {
  if (!Array.isArray(nodes) || nodes.length > maxNodes) return null;
  const stack = [];
  for (let index = 0; index < nodes.length; index++) {
    const row = nodes[index];
    if (!Array.isArray(row) || row.length !== 7) return null;
    const [parent, start, end, kind, field, error, missing] = row;
    if (![parent, start, end].every(Number.isSafeInteger) || start < 0 || end < start || end > bytes.length ||
        !utf8Boundary(bytes, start) || !utf8Boundary(bytes, end) || typeof kind !== 'string' || !word.test(kind) ||
        typeof field !== 'string' || !fieldName.test(field) || typeof error !== 'boolean' || typeof missing !== 'boolean') return null;
    if (index === 0) {
      if (parent !== -1) return null;
    } else {
      while (stack.length && stack.at(-1) !== parent) stack.pop();
      if (!stack.length || stack.length >= maxDepth) return null;
      if (requireContainment && (start < nodes[parent][1] || end > nodes[parent][2])) return null;
    }
    stack.push(index);
  }
  return nodes;
}

function normalizeVyper(root, bound) {
  if (root?.source_sha256sum !== bound.sourceSha256 || root.ast_type !== 'Module') return null;
  const nodes = [];
  // The compiler can attach decorators before the start of a function's range.
  function visit(value, parent, field, depth) {
    if (depth >= maxDepth || nodes.length >= maxNodes) return false;
    const match = typeof value.src === 'string' && /^([0-9]+):([0-9]+):0$/.exec(value.src);
    if (!match) return false;
    const start = Number(match[1]);
    const index = nodes.length;
    nodes.push([parent, start, start + Number(match[2]), value.ast_type, field, false, false]);
    for (const key of Object.keys(value).sort()) {
      const child = value[key];
      for (const item of Array.isArray(child) ? child : [child]) {
        if (typeof item?.ast_type === 'string' && !visit(item, index, key, depth + 1)) return false;
      }
    }
    return true;
  }
  return visit(root, -1, '', 0) && checkedNodes(nodes, bound.source, false);
}

export function grammarSyntaxSampleAdapter(language, options = {}) {
  if (!grammars.has(language)) throw Error('Unregistered grammar syntax language');
  const [symbol, extensions] = grammars.get(language);
  const binary = artifact(options.binary, options.binarySha256);
  const grammar = symbol && artifact(options.grammar, options.grammarSha256);
  const toolchainSha256 = hash(JSON.stringify([binary.sha256, grammar?.sha256 ?? null]));
  const toolchain = (symbol ? 'Pinned native grammar ' : 'Pinned Vyper AST ') + toolchainSha256;
  const bind = sample => bindSample(sample, extensions);
  function record(bound, status, nodes) {
    return {
      schemaVersion: 1, language, status, sourcePath: bound.path, sourceSha256: bound.sourceSha256,
      sourceBytes: bound.source.length, toolchainSha256, nodes, executed: false,
      semanticAnalysis: 'NOT_IMPLEMENTED', dependencyResolution: 'NOT_PERFORMED', productionReady: false,
    };
  }
  return {
    id: 'grammar-syntax:' + language,
    language, mode: 'native-single-file-syntax', toolchain,
    passingStatuses: Object.freeze(['PARSED']),
    bind,
    canonicalize(report, sample) {
      const bound = bind(sample);
      if (!report || !['PARSED', 'SYNTAX_ERROR'].includes(report.status) ||
          report.schemaVersion !== 1 || report.language !== language || report.executed !== false ||
          report.semanticAnalysis !== 'NOT_IMPLEMENTED' || report.dependencyResolution !== 'NOT_PERFORMED' ||
          report.productionReady !== false || report.toolchainSha256 !== toolchainSha256 ||
          report.sourceSha256 !== bound.sourceSha256 || report.sourceBytes !== bound.source.length ||
          report.sourcePath !== bound.path) return null;
      const nodes = checkedNodes(report.nodes, bound.source, Boolean(symbol));
      if (!nodes || (report.status === 'PARSED' && (!nodes.length || nodes.some(row => row[5] || row[6]))) ||
          (report.status === 'SYNTAX_ERROR' && (symbol ? !nodes.some(row => row[5] || row[6]) : nodes.length !== 0))) return null;
      return record(bound, report.status, nodes);
    },
    async observe(sample) {
      const bound = bind(sample);
      await Promise.all([checkArtifact(binary), ...(grammar ? [checkArtifact(grammar)] : [])]);
      const cwd = await mkdtemp(join(tmpdir(), 'testlab-grammar-'));
      try {
        const filename = 'sample' + extname(bound.path);
        await writeFile(join(cwd, filename), bound.source, {flag: 'wx', mode: 0o600});
        const args = symbol ? [grammar.path, 'tree_sitter_' + symbol, filename]
          : ['--disable-sys-path', '--traceback-limit', '0', '-f', 'ast', filename];
        const result = await runBoundedProcess({binary: binary.path, args, cwd, timeoutMs: 5000, outputLimit: 384 * 1024});
        if (!result.terminationConfirmed || result.outputTruncated) return record(bound, 'INCONCLUSIVE', []);
        if (!symbol && result.status === 'COMMAND_FAILED' && /^vyper\.exceptions\.SyntaxException:/m.test(result.output)) {
          return record(bound, 'SYNTAX_ERROR', []);
        }
        if (result.status !== 'COMMAND_SUCCEEDED') return record(bound, 'INCONCLUSIVE', []);
        let output;
        try {
          output = JSON.parse(result.output);
        } catch {
          return record(bound, 'INCONCLUSIVE', []);
        }
        if (!symbol) {
          const nodes = normalizeVyper(output?.ast, bound);
          return nodes ? record(bound, 'PARSED', nodes) : record(bound, 'INCONCLUSIVE', []);
        }
        const nodes = checkedNodes(output?.nodes, bound.source, true);
        if (output?.complete !== true || typeof output?.hasErrors !== 'boolean' || !nodes?.length ||
            output.hasErrors !== nodes.some(row => row[5] || row[6])) return record(bound, 'INCONCLUSIVE', []);
        return record(bound, output.hasErrors ? 'SYNTAX_ERROR' : 'PARSED', nodes);
      } finally {
        await rm(cwd, {recursive: true, force: true});
      }
    },
  };
}
