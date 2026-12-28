import {createHash} from 'node:crypto';

const MAX_SOURCE = 64 * 1024;
const hash = value => createHash('sha256').update(value).digest('hex');
const types = new Set(['void', 'i32', 'bool', 'u8']);
const rejectedBuiltins = new Set(['import']);
const unsupportedWords = new Set(['struct', 'while', 'try', 'catch', 'comptime', 'defer', 'orelse', 'error', 'and', 'or', 'test', 'export']);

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
    language: 'zig',
    dialect: 'bounded-zig-subset-1',
    languageVersion: 'NOT_DETERMINED',
    semanticAnalysis: 'NOT_IMPLEMENTED',
    executed: false,
    nativeExecution: 'NOT_PERFORMED',
    proof: 'NOT_A_PROOF',
    implementationLinked: false,
    reachingDefinitions: 'NOT_DECIDED',
    model: 'BOUNDED_ZIG_SUBSET_NOT_NATIVE',
    ...extra,
  };
}

function emptyStructures() {
  return {
    symbols: [],
    functions: [],
    nodes: [],
    controlFlow: {status: 'NOT_RECORDED', successors: []},
    dataFlow: {status: 'NOT_RECORDED', reads: []},
    dependencies: {status: 'NOT_FOLLOWED', edges: []},
    completedCapabilities: [],
  };
}

function blocked(path, source, status, message, at = 0, dependency = false) {
  return honesty({
    status, sourcePath: path, sourceSha256: hash(source), sourceBytes: Buffer.byteLength(source),
    diagnostics: [{severity: 'error', message, startByte: at, endByte: at}],
    ...emptyStructures(),
    dependencies: dependency
      ? {status: 'REJECTED_NOT_FOLLOWED', edges: [{status: 'NOT_FOLLOWED', startByte: at}]}
      : {status: 'NOT_FOLLOWED', edges: []},
  });
}

function relativePath(path) {
  return typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
    !path.startsWith('/') && !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) &&
    path.split('/').every(part => part && part !== '.' && part !== '..');
}

function tokenize(source) {
  const tokens = [];
  let index = 0;
  let byte = 0;
  const push = (kind, value, startByte, endByte) => tokens.push({kind, value, startByte, endByte});
  while (index < source.length) {
    const code = source.charCodeAt(index);
    if (code > 127) throw new ParseError('Character is outside the bounded Zig subset', byte, 'unsupported');
    const char = source[index];
    if (char === ' ' || char === '\t' || char === '\r' || char === '\n') {
      index += 1;
      byte += 1;
      continue;
    }
    if (char === '/' && source[index + 1] === '/') {
      while (index < source.length && source[index] !== '\n') {
        index += 1;
        byte += 1;
      }
      continue;
    }
    const startByte = byte;
    if (/[A-Za-z_]/.test(char)) {
      let value = char;
      index += 1;
      byte += 1;
      while (index < source.length && /[A-Za-z0-9_]/.test(source[index])) {
        value += source[index];
        index += 1;
        byte += 1;
      }
      push('word', value, startByte, byte);
      continue;
    }
    if (/[0-9]/.test(char)) {
      let value = char;
      index += 1;
      byte += 1;
      while (index < source.length && /[0-9]/.test(source[index])) {
        value += source[index];
        index += 1;
        byte += 1;
      }
      push('number', value, startByte, byte);
      continue;
    }
    const two = source.slice(index, index + 2);
    if (two === '==' || two === '!=') {
      push('punct', two, startByte, byte + 2);
      index += 2;
      byte += 2;
      continue;
    }
    if (char === '"') {
      index += 1;
      byte += 1;
      while (index < source.length && source[index] !== '"' && source[index] !== '\n') {
        index += 1;
        byte += 1;
      }
      if (source[index] !== '"') throw new ParseError('String is outside the bounded Zig subset', startByte, 'unsupported');
      index += 1;
      byte += 1;
      push('string', '', startByte, byte);
      continue;
    }
    if ('(){},:;=+-!<>@'.includes(char)) {
      push('punct', char, startByte, byte + 1);
      index += 1;
      byte += 1;
      continue;
    }
    throw new ParseError('Character is outside the bounded Zig subset', startByte, 'syntax');
  }
  tokens.push({kind: 'eof', value: '', startByte: byte, endByte: byte});
  return tokens;
}

function parse(tokens) {
  for (let index = 0; index < tokens.length - 1; index += 1) {
    if (tokens[index].value === '@' && tokens[index + 1].value === 'import') {
      throw new ParseError('Builtin import is not followed', tokens[index + 1].startByte, 'dependency');
    }
  }
  let cursor = 0;
  const peek = () => tokens[cursor];
  const at = () => peek().startByte;
  const eat = value => {
    const token = peek();
    if (token.kind === 'punct' && token.value === value) {
      cursor += 1;
      return token;
    }
    return null;
  };
  const expect = value => {
    const token = eat(value);
    if (!token) throw new ParseError('Syntax is outside the bounded Zig subset', at(), 'syntax');
    return token;
  };
  const failWord = token => {
    if (rejectedBuiltins.has(token.value)) throw new ParseError('Builtin import is outside the bounded Zig subset', token.startByte, 'dependency');
    if (unsupportedWords.has(token.value)) throw new ParseError('Declaration is outside the bounded Zig subset', token.startByte, 'unsupported');
  };
  function typeName() {
    const token = peek();
    if (token.kind !== 'word' || !types.has(token.value)) throw new ParseError('Type is outside the bounded Zig subset', at(), 'unsupported');
    cursor += 1;
    return token;
  }
  function expression(reads, functionName) {
    return comparison(reads, functionName);
  }
  function comparison(reads, functionName) {
    let left = additive(reads, functionName);
    while (peek().kind === 'punct' && ['==', '!=', '<', '>'].includes(peek().value)) {
      cursor += 1;
      additive(reads, functionName);
      left = true;
    }
    return left;
  }
  function additive(reads, functionName) {
    unary(reads, functionName);
    while (peek().kind === 'punct' && (peek().value === '+' || peek().value === '-')) {
      cursor += 1;
      unary(reads, functionName);
    }
  }
  function unary(reads, functionName) {
    if (peek().kind === 'punct' && (peek().value === '!' || peek().value === '-')) cursor += 1;
    primary(reads, functionName);
  }
  function rejectBuiltin(token) {
    cursor += 1;
    const name = peek();
    if (name.kind === 'word' && rejectedBuiltins.has(name.value)) {
      cursor += 1;
      if (eat('(')) {
        if (peek().kind === 'string') cursor += 1;
        eat(')');
      }
      eat(';');
      throw new ParseError('Builtin import is not followed', name.startByte, 'dependency');
    }
    throw new ParseError('Builtin is outside the bounded Zig subset', token.startByte, 'unsupported');
  }
  function primary(reads, functionName) {
    const token = peek();
    if (token.kind === 'punct' && token.value === '@') return rejectBuiltin(token);
    if (token.kind === 'punct' && token.value === '(') {
      cursor += 1;
      expression(reads, functionName);
      expect(')');
      return;
    }
    if (token.kind === 'number' || (token.kind === 'word' && (token.value === 'true' || token.value === 'false'))) {
      cursor += 1;
      return;
    }
    if (token.kind === 'word') {
      failWord(token);
      cursor += 1;
      if (peek().kind === 'punct' && peek().value === '(') throw new ParseError('Calls are outside the bounded Zig subset', peek().startByte, 'syntax');
      reads.push({name: token.value, function: functionName, startByte: token.startByte, endByte: token.endByte});
      return;
    }
    throw new ParseError('Expression is outside the bounded Zig subset', at(), 'syntax');
  }
  function block(functionName, symbols, nodes, successors, reads) {
    expect('{');
    const statements = [];
    while (!(peek().kind === 'punct' && peek().value === '}')) {
      if (peek().kind === 'eof') throw new ParseError('Unclosed function is outside the bounded Zig subset', at(), 'syntax');
      statements.push(statement(functionName, symbols, nodes, successors, reads));
    }
    expect('}');
    for (let index = 0; index < statements.length - 1; index += 1) {
      successors.push({from: statements[index].id, to: statements[index + 1].id, edge: 'NEXT'});
    }
    return statements;
  }
  function statement(functionName, symbols, nodes, successors, reads) {
    const token = peek();
    if (token.kind === 'punct' && token.value === '@') rejectBuiltin(token);
    if (token.kind === 'word' && (token.value === 'const' || token.value === 'var')) {
      cursor += 1;
      const name = peek();
      if (name.kind !== 'word') throw new ParseError('Local name is outside the bounded Zig subset', at(), 'syntax');
      failWord(name);
      cursor += 1;
      expect('=');
      expression(reads, functionName);
      expect(';');
      const id = 's' + nodes.length;
      symbols.push({kind: 'LOCAL', name: name.value, startByte: name.startByte, endByte: name.endByte, function: functionName});
      const node = {id, kind: token.value === 'const' ? 'CONST' : 'VAR', startByte: token.startByte, endByte: peek().startByte};
      nodes.push(node);
      return node;
    }
    if (token.kind === 'word' && token.value === 'return') {
      cursor += 1;
      if (!(peek().kind === 'punct' && peek().value === ';')) expression(reads, functionName);
      expect(';');
      const id = 's' + nodes.length;
      const node = {id, kind: 'RETURN', startByte: token.startByte, endByte: peek().startByte};
      nodes.push(node);
      return node;
    }
    if (token.kind === 'word' && token.value === 'if') {
      cursor += 1;
      expect('(');
      expression(reads, functionName);
      expect(')');
      const id = 's' + nodes.length;
      const node = {id, kind: 'IF', startByte: token.startByte};
      nodes.push(node);
      const thenStatements = block(functionName, symbols, nodes, successors, reads);
      let elseStatements = [];
      if (peek().kind === 'word' && peek().value === 'else') {
        cursor += 1;
        elseStatements = block(functionName, symbols, nodes, successors, reads);
      }
      node.endByte = peek().startByte;
      if (thenStatements[0]) successors.push({from: id, to: thenStatements[0].id, edge: 'THEN'});
      if (elseStatements[0]) successors.push({from: id, to: elseStatements[0].id, edge: 'ELSE'});
      return node;
    }
    failWord(token);
    throw new ParseError('Statement is outside the bounded Zig subset', at(), 'syntax');
  }
  const functions = [];
  const symbols = [];
  const nodes = [];
  const successors = [];
  const reads = [];
  if (peek().kind === 'eof') throw new ParseError('A function is required', 0, 'syntax');
  while (peek().kind !== 'eof') {
    if (peek().kind === 'punct' && peek().value === '@') rejectBuiltin(peek());
    const start = peek();
    if (start.kind === 'word') failWord(start);
    let visibility = 'private';
    if (peek().kind === 'word' && peek().value === 'pub') {
      visibility = 'public';
      cursor += 1;
    }
    const fn = peek();
    if (!(fn.kind === 'word' && fn.value === 'fn')) throw new ParseError('Only functions are in the bounded Zig subset', at(), 'unsupported');
    cursor += 1;
    const name = peek();
    if (name.kind !== 'word') throw new ParseError('Function name is outside the bounded Zig subset', at(), 'syntax');
    failWord(name);
    cursor += 1;
    expect('(');
    const parameters = [];
    if (!(peek().kind === 'punct' && peek().value === ')')) {
      for (;;) {
        const parameter = peek();
        if (parameter.kind !== 'word') throw new ParseError('Parameter is outside the bounded Zig subset', at(), 'syntax');
        failWord(parameter);
        cursor += 1;
        expect(':');
        typeName();
        parameters.push({name: parameter.value, startByte: parameter.startByte, endByte: parameter.endByte});
        symbols.push({kind: 'PARAM', name: parameter.value, startByte: parameter.startByte, endByte: parameter.endByte, function: name.value});
        if (!eat(',')) break;
      }
    }
    expect(')');
    typeName();
    block(name.value, symbols, nodes, successors, reads);
    const endByte = tokens[cursor - 1].endByte;
    symbols.push({kind: 'FUNCTION', name: name.value, startByte: name.startByte, endByte: name.endByte, visibility});
    functions.push({
      name: name.value, visibility, startByte: start.kind === 'word' && start.value === 'pub' ? start.startByte : fn.startByte,
      endByte, parameters,
    });
  }
  return {functions, symbols, nodes, successors, reads};
}

export function analyzeZigSource(source, path) {
  if (typeof source !== 'string' || Buffer.byteLength(source) > MAX_SOURCE) throw new TypeError('Zig source must be bounded UTF-8');
  if (!relativePath(path)) throw new TypeError('Relative Zig path required');
  const dot = path.lastIndexOf('.');
  if (dot <= 0 || path.slice(dot) !== '.zig') return blocked(path, source, 'UNSUPPORTED', 'Extension is outside the Zig adapter');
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
      dataFlow: {status: 'SYNTACTIC_MAY_REACHING', reads: parsed.reads},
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

export function canonicalZigReport(report) {
  if (!report || report.model) return null;
  return report;
}

export function zigSampleObservation(source, path) {
  const {model, ...visible} = analyzeZigSource(source, path);
  return visible;
}

const profileBase = {
  qualification: 'PARTIAL',
  runStatus: 'NOT_EXECUTED',
  scope: 'SINGLE_FILE',
  limitations: [
    'Independent bounded Zig subset for functions, locals, if and return',
    'Language version stays NOT_DETERMINED',
    'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
    'Imports, structs, calls, loops and strings are rejected or unsupported',
    'Not fixture-qualified and not a QEMU guest',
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
      limitations: ['Not fixture-qualified', 'Not a QEMU guest', 'Catalog semanticAnalysis stays NOT_IMPLEMENTED'],
      evidence: {independentQualification: 'NOT_QUALIFIED', fixtures: ['backend/test/zig-bounded-syntax.test.js']},
    }],
  };
}

export function zigLanguageCatalogProfiles() {
  return {
    zig: {
      parsing: {...profile('zig-bounded-subset-syntax'), capabilities: ['DECLARATIONS', 'DECLARATION_RANGES']},
      controlFlow: profile('zig-bounded-subset-control-flow'),
      dataFlow: profile('zig-bounded-subset-syntactic-data-flow'),
      dependencies: profile('zig-bounded-subset-dependencies'),
    },
  };
}
