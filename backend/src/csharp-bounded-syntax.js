import {createHash} from 'node:crypto';

const MAX_SOURCE = 64 * 1024;
const hash = value => createHash('sha256').update(value).digest('hex');
const types = new Set(['int', 'bool']);
const dependencyWords = new Set(['using', 'namespace']);
const unsupportedWords = new Set(['class', 'struct', 'interface', 'enum', 'record', 'while', 'for', 'foreach', 'do', 'switch', 'try', 'catch', 'new', 'public', 'private', 'static', 'void', 'var', 'string', 'async', 'await']);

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
    language: 'csharp',
    dialect: 'bounded-csharp-subset-1',
    languageVersion: 'NOT_DETERMINED',
    semanticAnalysis: 'NOT_IMPLEMENTED',
    executed: false,
    nativeExecution: 'NOT_PERFORMED',
    proof: 'NOT_A_PROOF',
    implementationLinked: false,
    reachingDefinitions: 'NOT_DECIDED',
    model: 'BOUNDED_CSHARP_SUBSET_NOT_NATIVE',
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
    if (code > 127) throw new ParseError('Character is outside the bounded C# subset', startByte, 'unsupported');
    const char = source[index];
    if (char === ' ' || char === '\t' || char === '\r' || char === '\n') {
      index += 1;
      byte += 1;
      continue;
    }
    if (source.startsWith('//', index)) {
      index += 2;
      byte += 2;
      while (index < source.length && source[index] !== '\n') {
        if (source.charCodeAt(index) > 127) throw new ParseError('Character is outside the bounded C# subset', byte, 'unsupported');
        index += 1;
        byte += 1;
      }
      continue;
    }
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
    if (['==', '!=', '<=', '>='].includes(two)) {
      push('punct', two, startByte, byte + 2);
      index += 2;
      byte += 2;
      continue;
    }
    if ('(){},:;=+-!<>.'.includes(char)) {
      push('punct', char, startByte, byte + 1);
      index += 1;
      byte += 1;
      continue;
    }
    if (char === '"' || char === '\'' || char === '?' || char === '*' || char === '/' || char === '@') {
      throw new ParseError('Token is outside the bounded C# subset', startByte, 'unsupported');
    }
    throw new ParseError('Character is outside the bounded C# subset', startByte, 'syntax');
  }
  tokens.push({kind: 'eof', value: '', startByte: byte, endByte: byte});
  return tokens;
}

function parse(tokens) {
  for (const token of tokens) {
    if (token.kind === 'word' && dependencyWords.has(token.value)) {
      throw new ParseError('Using or namespace is not followed', token.startByte, 'dependency');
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
    if (!eat(value)) throw new ParseError('Syntax is outside the bounded C# subset', at(), 'syntax');
  };
  const failWord = token => {
    if (token.kind === 'word' && dependencyWords.has(token.value)) {
      throw new ParseError('Using or namespace is not followed', token.startByte, 'dependency');
    }
    if (token.kind === 'word' && unsupportedWords.has(token.value)) {
      throw new ParseError('Declaration is outside the bounded C# subset', token.startByte, 'unsupported');
    }
  };
  function typeName() {
    const token = peek();
    if (token.kind !== 'word' || !types.has(token.value)) throw new ParseError('Type is outside the bounded C# subset', at(), 'unsupported');
    cursor += 1;
    return token;
  }
  function expression(reads, functionName) {
    additive(reads, functionName);
    if (peek().kind === 'punct' && ['==', '!=', '<', '>', '<=', '>='].includes(peek().value)) {
      cursor += 1;
      additive(reads, functionName);
    }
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
  function primary(reads, functionName) {
    const token = peek();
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
      if (['if', 'else', 'return'].includes(token.value) || types.has(token.value)) {
        throw new ParseError('Statement is outside this expression', token.startByte, 'syntax');
      }
      failWord(token);
      cursor += 1;
      if (peek().kind === 'punct' && peek().value === '(') throw new ParseError('Calls are outside the bounded C# subset', peek().startByte, 'syntax');
      if (peek().kind === 'punct' && peek().value === '.') throw new ParseError('Member access is outside the bounded C# subset', peek().startByte, 'unsupported');
      reads.push({name: token.value, function: functionName, startByte: token.startByte, endByte: token.endByte});
      return;
    }
    throw new ParseError('Expression is outside the bounded C# subset', at(), 'syntax');
  }
  function block(functionName, symbols, nodes, successors, reads) {
    expect('{');
    const statements = [];
    while (!(peek().kind === 'punct' && peek().value === '}')) {
      if (peek().kind === 'eof') throw new ParseError('Unclosed method is outside the bounded C# subset', at(), 'syntax');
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
    if (token.kind === 'word' && types.has(token.value)) {
      cursor += 1;
      const name = peek();
      if (name.kind !== 'word') throw new ParseError('Local name is outside the bounded C# subset', at(), 'syntax');
      failWord(name);
      cursor += 1;
      if (eat('(')) throw new ParseError('Nested methods are outside the bounded C# subset', name.startByte, 'unsupported');
      expect('=');
      expression(reads, functionName);
      expect(';');
      const id = 's' + nodes.length;
      symbols.push({kind: 'LOCAL', name: name.value, startByte: name.startByte, endByte: name.endByte, function: functionName});
      const node = {id, kind: 'LOCAL', startByte: token.startByte, endByte: peek().startByte};
      nodes.push(node);
      return node;
    }
    if (token.kind === 'word' && token.value === 'return') {
      cursor += 1;
      const next = peek();
      if (!(next.kind === 'punct' && next.value === ';')) expression(reads, functionName);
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
    throw new ParseError('Statement is outside the bounded C# subset', at(), 'syntax');
  }
  const functions = [];
  const symbols = [];
  const nodes = [];
  const successors = [];
  const reads = [];
  if (peek().kind === 'eof') throw new ParseError('A method is required', 0, 'syntax');
  while (peek().kind !== 'eof') {
    const start = peek();
    failWord(start);
    if (!(start.kind === 'word' && types.has(start.value))) {
      throw new ParseError('Only methods are in the bounded C# subset', at(), 'unsupported');
    }
    const returnType = typeName();
    const name = peek();
    if (name.kind !== 'word') throw new ParseError('Method name is outside the bounded C# subset', at(), 'syntax');
    failWord(name);
    cursor += 1;
    expect('(');
    const parameters = [];
    if (!(peek().kind === 'punct' && peek().value === ')')) {
      for (;;) {
        const parameterType = peek();
        if (!(parameterType.kind === 'word' && types.has(parameterType.value))) {
          throw new ParseError('Parameter is outside the bounded C# subset', at(), 'syntax');
        }
        cursor += 1;
        const parameter = peek();
        if (parameter.kind !== 'word') throw new ParseError('Parameter is outside the bounded C# subset', at(), 'syntax');
        failWord(parameter);
        cursor += 1;
        parameters.push({name: parameter.value, startByte: parameter.startByte, endByte: parameter.endByte});
        symbols.push({kind: 'PARAM', name: parameter.value, startByte: parameter.startByte, endByte: parameter.endByte, function: name.value});
        if (!eat(',')) break;
      }
    }
    expect(')');
    block(name.value, symbols, nodes, successors, reads);
    const endByte = tokens[cursor - 1].endByte;
    symbols.push({kind: 'FUNCTION', name: name.value, startByte: name.startByte, endByte: name.endByte, returnType: returnType.value});
    functions.push({name: name.value, startByte: start.startByte, endByte, parameters});
  }
  return {functions, symbols, nodes, successors, reads};
}

export function analyzeCsharpSource(source, path) {
  if (typeof source !== 'string' || Buffer.byteLength(source) > MAX_SOURCE) throw new TypeError('C# source must be bounded UTF-8');
  if (!relativePath(path)) throw new TypeError('Relative C# path required');
  const dot = path.lastIndexOf('.');
  if (dot <= 0 || path.slice(dot) !== '.cs') return blocked(path, source, 'UNSUPPORTED', 'Extension is outside the C# adapter');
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

export function canonicalCsharpReport(report) {
  if (!report || report.model) return null;
  return report;
}

export function csharpSampleObservation(source, path) {
  const {model, ...visible} = analyzeCsharpSource(source, path);
  return visible;
}

const profileBase = {
  qualification: 'PARTIAL',
  runStatus: 'NOT_EXECUTED',
  scope: 'SINGLE_FILE',
  limitations: [
    'Independent bounded C# subset for methods, locals, if and return',
    'Language version stays NOT_DETERMINED',
    'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
    'using, namespace, classes, calls, loops and strings are rejected or unsupported',
    'Not fixture-qualified and not a compiler or a QEMU guest',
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
      limitations: ['Not fixture-qualified', 'Not a compiler', 'Catalog semanticAnalysis stays NOT_IMPLEMENTED'],
      evidence: {independentQualification: 'NOT_QUALIFIED', fixtures: ['backend/test/csharp-bounded-syntax.test.js']},
    }],
  };
}

export function csharpLanguageCatalogProfiles() {
  return {
    csharp: {
      parsing: {...profile('csharp-bounded-subset-syntax'), capabilities: ['DECLARATIONS', 'DECLARATION_RANGES']},
      controlFlow: profile('csharp-bounded-subset-control-flow'),
      dataFlow: profile('csharp-bounded-subset-syntactic-data-flow'),
      dependencies: profile('csharp-bounded-subset-dependencies'),
    },
  };
}
