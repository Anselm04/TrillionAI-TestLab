import {createHash} from 'node:crypto';

const MAX_SOURCE = 64 * 1024;
const hash = value => createHash('sha256').update(value).digest('hex');
const instructions = new Set(['nop', 'ret']);

function relativePath(path) {
  return typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
    !path.startsWith('/') && !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) &&
    path.split('/').every(part => part && part !== '.' && part !== '..');
}

class ParseError extends Error {
  constructor(message, at, kind) {
    super(message);
    this.at = at;
    this.kind = kind;
  }
}

function honesty(extra) {
  return {
    schemaVersion: 1,
    language: 'assembly',
    dialect: 'bounded-assembly-subset-1',
    languageVersion: 'NOT_DETERMINED',
    architecture: 'NOT_DETERMINED',
    semanticAnalysis: 'NOT_IMPLEMENTED',
    executed: false,
    nativeExecution: 'NOT_PERFORMED',
    proof: 'NOT_A_PROOF',
    implementationLinked: false,
    reachingDefinitions: 'NOT_DECIDED',
    model: 'BOUNDED_ASSEMBLY_SUBSET_NOT_NATIVE',
    ...extra,
  };
}

function blocked(path, source, status, message, at = 0, dependency = false) {
  return honesty({
    status, sourcePath: path, sourceSha256: hash(source), sourceBytes: Buffer.byteLength(source),
    diagnostics: [{severity: 'error', message, startByte: at, endByte: at}],
    symbols: [], functions: [], nodes: [],
    controlFlow: {status: 'NOT_RECORDED', successors: []},
    dataFlow: {status: 'NOT_RECORDED', reads: []},
    dependencies: dependency
      ? {status: 'REJECTED_NOT_FOLLOWED', edges: [{status: 'NOT_FOLLOWED', startByte: at}]}
      : {status: 'NOT_FOLLOWED', edges: []},
    completedCapabilities: [],
  });
}

function tokenize(source) {
  const tokens = [];
  let index = 0;
  let byte = 0;
  const push = (kind, value, startByte, endByte) => tokens.push({kind, value, startByte, endByte});
  while (index < source.length) {
    const startByte = byte;
    const code = source.charCodeAt(index);
    if (code > 127) throw new ParseError('Character is outside the bounded assembly subset', startByte, 'unsupported');
    const char = source[index];
    if (char === ' ' || char === '\t' || char === '\r' || char === '\n') {
      index += 1;
      byte += 1;
      continue;
    }
    if (char === '#' || char === ';') {
      const include = char === '#' && source.startsWith('#include', index);
      if (include) throw new ParseError('Include is not followed', startByte, 'dependency');
      index += 1;
      byte += 1;
      while (index < source.length && source[index] !== '\n') {
        if (source.charCodeAt(index) > 127) throw new ParseError('Character is outside the bounded assembly subset', byte, 'unsupported');
        index += 1;
        byte += 1;
      }
      continue;
    }
    if (source.startsWith('//', index)) {
      index += 2;
      byte += 2;
      while (index < source.length && source[index] !== '\n') {
        index += 1;
        byte += 1;
      }
      continue;
    }
    if (char === '.' || /[A-Za-z_]/.test(char)) {
      let value = char;
      index += 1;
      byte += 1;
      while (index < source.length && /[A-Za-z0-9_$.]/.test(source[index])) {
        value += source[index];
        index += 1;
        byte += 1;
      }
      if (value === '.include') throw new ParseError('Include is not followed', startByte, 'dependency');
      push(value.startsWith('.') ? 'directive' : 'word', value, startByte, byte);
      continue;
    }
    if (char === ':') {
      push('punct', ':', startByte, byte + 1);
      index += 1;
      byte += 1;
      continue;
    }
    if (char === '"' || char === "'" || char === '%' || char === ',' || char === '(' || char === ')') {
      throw new ParseError('Operand is outside the bounded assembly subset', startByte, 'unsupported');
    }
    throw new ParseError('Character is outside the bounded assembly subset', startByte, 'syntax');
  }
  tokens.push({kind: 'eof', value: '', startByte: byte, endByte: byte});
  return tokens;
}

function parse(tokens) {
  let cursor = 0;
  const peek = () => tokens[cursor];
  const at = () => peek().startByte;
  const symbols = [];
  const functions = [];
  const nodes = [];
  const successors = [];
  if (peek().kind === 'eof') throw new ParseError('A label or instruction is required', 0, 'syntax');
  while (peek().kind !== 'eof') {
    const token = peek();
    if (token.kind === 'directive' && token.value === '.include') {
      throw new ParseError('Include is not followed', token.startByte, 'dependency');
    }
    if (token.kind === 'directive' && token.value === '.text') {
      cursor += 1;
      continue;
    }
    if (token.kind === 'directive' && token.value === '.globl') {
      cursor += 1;
      const name = peek();
      if (name.kind !== 'word') throw new ParseError('Global name is outside the bounded assembly subset', at(), 'syntax');
      cursor += 1;
      symbols.push({kind: 'GLOBAL', name: name.value, startByte: name.startByte, endByte: name.endByte});
      continue;
    }
    if (token.kind === 'directive') {
      throw new ParseError('Directive is outside the bounded assembly subset', token.startByte, 'unsupported');
    }
    if (token.kind === 'word' && tokens[cursor + 1]?.value === ':') {
      cursor += 2;
      symbols.push({kind: 'LABEL', name: token.value, startByte: token.startByte, endByte: token.endByte});
      functions.push({name: token.value, startByte: token.startByte, endByte: token.endByte, parameters: []});
      continue;
    }
    if (token.kind === 'word' && instructions.has(token.value)) {
      cursor += 1;
      const id = 's' + nodes.length;
      const node = {id, kind: token.value.toUpperCase(), startByte: token.startByte, endByte: token.endByte};
      if (nodes.length) successors.push({from: nodes.at(-1).id, to: id, edge: 'NEXT'});
      nodes.push(node);
      continue;
    }
    if (token.kind === 'word') throw new ParseError('Instruction is outside the bounded assembly subset', token.startByte, 'unsupported');
    throw new ParseError('Syntax is outside the bounded assembly subset', at(), 'syntax');
  }
  if (!functions.length && !nodes.length) throw new ParseError('A label or instruction is required', 0, 'syntax');
  return {symbols, functions, nodes, successors};
}

export function analyzeAssemblySource(source, path) {
  if (typeof source !== 'string' || Buffer.byteLength(source) > MAX_SOURCE) throw new TypeError('Assembly source must be bounded UTF-8');
  if (!relativePath(path)) throw new TypeError('Relative assembly path required');
  const dot = path.lastIndexOf('.');
  const extension = dot > 0 ? path.slice(dot) : '';
  if (!['.s', '.S', '.asm'].includes(extension)) return blocked(path, source, 'UNSUPPORTED', 'Extension is outside the assembly adapter');
  try {
    const parsed = parse(tokenize(source));
    return honesty({
      status: 'PARSED',
      sourcePath: path,
      sourceSha256: hash(source),
      sourceBytes: Buffer.byteLength(source),
      diagnostics: [],
      symbols: parsed.symbols,
      functions: parsed.functions,
      nodes: parsed.nodes,
      controlFlow: {status: 'SYNTACTIC_SUCCESSORS', successors: parsed.successors},
      dataFlow: {status: 'SYNTACTIC_MAY_REACHING', reads: []},
      dependencies: {status: 'NO_EXTERNAL_DEPENDENCY', edges: []},
      completedCapabilities: ['DECLARATIONS', 'DECLARATION_RANGES'],
    });
  } catch (error) {
    if (!(error instanceof ParseError)) throw error;
    if (error.kind === 'dependency') return blocked(path, source, 'REJECTED', error.message, error.at, true);
    if (error.kind === 'unsupported') return blocked(path, source, 'UNSUPPORTED', error.message, error.at);
    return blocked(path, source, 'SYNTAX_ERROR', error.message, error.at);
  }
}

export function canonicalAssemblyReport(report) {
  if (!report || report.model) return null;
  return report;
}

export function assemblySampleObservation(source, path) {
  const {model, ...visible} = analyzeAssemblySource(source, path);
  return visible;
}

const profileBase = {
  qualification: 'PARTIAL',
  runStatus: 'NOT_EXECUTED',
  scope: 'SINGLE_FILE',
  limitations: [
    'Independent bounded assembly subset for labels, nop and ret',
    'Architecture and language version stay NOT_DETERMINED',
    'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
    'Includes, operands, macros and other instructions are rejected or unsupported',
    'Not fixture-qualified and not an assembler or a QEMU guest',
    'Reaching definitions stay NOT_DECIDED',
    'Declaration ranges are UTF-8 byte offsets for the modeled subset only',
  ],
};

function profile(id) {
  return {
    ...profileBase,
    profiles: [{
      id,
      qualification: 'PARTIAL',
      platform: 'engineering',
      toolchains: ['TestLab bounded frontend'],
      limitations: ['Not fixture-qualified', 'Not an assembler', 'Catalog semanticAnalysis stays NOT_IMPLEMENTED'],
      evidence: {independentQualification: 'NOT_QUALIFIED', fixtures: ['backend/test/assembly-bounded-syntax.test.js']},
    }],
  };
}

export function assemblyLanguageCatalogProfiles() {
  return {
    assembly: {
      parsing: {...profile('assembly-bounded-subset-syntax'), capabilities: ['DECLARATIONS', 'DECLARATION_RANGES']},
      controlFlow: profile('assembly-bounded-subset-control-flow'),
      dataFlow: profile('assembly-bounded-subset-syntactic-data-flow'),
      dependencies: profile('assembly-bounded-subset-dependencies'),
    },
  };
}
