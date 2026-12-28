import {createHash} from 'node:crypto';

const MAX_SOURCE = 64 * 1024;
const hash = value => createHash('sha256').update(value).digest('hex');
const types = new Set(['integer', 'boolean']);
const unsupportedWords = new Set(['procedure', 'package', 'use', 'loop', 'while', 'for', 'type', 'record', 'access', 'task', 'generic', 'and', 'or', 'not', 'elsif', 'declare', 'null']);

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
    language: 'ada',
    dialect: 'bounded-ada-subset-1',
    languageVersion: 'NOT_DETERMINED',
    semanticAnalysis: 'NOT_IMPLEMENTED',
    executed: false,
    nativeExecution: 'NOT_PERFORMED',
    proof: 'NOT_A_PROOF',
    implementationLinked: false,
    reachingDefinitions: 'NOT_DECIDED',
    model: 'BOUNDED_ADA_SUBSET_NOT_NATIVE',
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
    if (code > 127) throw new ParseError('Character is outside the bounded Ada subset', startByte, 'unsupported');
    const char = source[index];
    if (char === ' ' || char === '\t' || char === '\r' || char === '\n') {
      index += 1;
      byte += 1;
      continue;
    }
    if (source.startsWith('--', index)) {
      index += 2;
      byte += 2;
      while (index < source.length && source[index] !== '\n') {
        if (source.charCodeAt(index) > 127) throw new ParseError('Character is outside the bounded Ada subset', byte, 'unsupported');
        index += 1;
        byte += 1;
      }
      continue;
    }
    if (/[A-Za-z]/.test(char)) {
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
    if (two === ':=' || two === '/=' || two === '=>') {
      push('punct', two, startByte, byte + 2);
      index += 2;
      byte += 2;
      continue;
    }
    if ('() ;:+-*=<>.'.includes(char)) {
      push('punct', char, startByte, byte + 1);
      index += 1;
      byte += 1;
      continue;
    }
    throw new ParseError('Character is outside the bounded Ada subset', startByte, char === '"' || char === "'" ? 'unsupported' : 'syntax');
  }
  tokens.push({kind: 'eof', value: '', startByte: byte, endByte: byte});
  return tokens;
}

function parse(tokens) {
  let cursor = 0;
  const peek = () => tokens[cursor];
  const at = () => peek().startByte;
  const lower = token => token.kind === 'word' ? token.value.toLowerCase() : '';
  const eatPunct = value => {
    if (peek().kind === 'punct' && peek().value === value) {
      cursor += 1;
      return true;
    }
    return false;
  };
  const expectPunct = value => {
    if (!eatPunct(value)) throw new ParseError('Syntax is outside the bounded Ada subset', at(), 'syntax');
  };
  const expectWord = value => {
    if (lower(peek()) !== value) throw new ParseError('Syntax is outside the bounded Ada subset', at(), 'syntax');
    cursor += 1;
  };
  function failWord(token) {
    const word = lower(token);
    if (word === 'with' || word === 'use') throw new ParseError('Context clause is not followed', token.startByte, 'dependency');
    if (unsupportedWords.has(word)) throw new ParseError('Declaration is outside the bounded Ada subset', token.startByte, 'unsupported');
  }
  for (const token of tokens) {
    if (lower(token) === 'with' || lower(token) === 'use') {
      throw new ParseError('Context clause is not followed', token.startByte, 'dependency');
    }
  }
  function typeName() {
    const token = peek();
    if (!types.has(lower(token))) throw new ParseError('Type is outside the bounded Ada subset', at(), 'unsupported');
    cursor += 1;
    return token;
  }
  function expression(reads, functionName) {
    const parseAdd = () => {
      parseUnary();
      while (peek().kind === 'punct' && (peek().value === '+' || peek().value === '-')) {
        cursor += 1;
        parseUnary();
      }
    };
    const parseUnary = () => {
      if (peek().kind === 'punct' && (peek().value === '+' || peek().value === '-')) cursor += 1;
      primary();
      if (peek().kind === 'punct' && peek().value === '(') {
        throw new ParseError('Calls are outside the bounded Ada subset', at(), 'syntax');
      }
    };
    const primary = () => {
      const token = peek();
      if (token.kind === 'number' || (token.kind === 'word' && (lower(token) === 'true' || lower(token) === 'false'))) {
        cursor += 1;
        return;
      }
      if (token.kind === 'word') {
        failWord(token);
        reads.push({name: token.value, function: functionName, startByte: token.startByte, endByte: token.endByte});
        cursor += 1;
        return;
      }
      if (eatPunct('(')) {
        expression(reads, functionName);
        expectPunct(')');
        return;
      }
      throw new ParseError('Expression is outside the bounded Ada subset', at(), 'syntax');
    };
    parseAdd();
    if (peek().kind === 'punct' && ['=', '/=', '<', '>'].includes(peek().value)) {
      cursor += 1;
      parseAdd();
    }
  }
  function declarations(functionName, symbols, reads) {
    while (lower(peek()) !== 'begin') {
      if (peek().kind === 'eof') throw new ParseError('Function begin is required', at(), 'syntax');
      const name = peek();
      if (name.kind !== 'word') throw new ParseError('Local name is outside the bounded Ada subset', at(), 'syntax');
      failWord(name);
      cursor += 1;
      expectPunct(':');
      typeName();
      if (eatPunct(':=')) expression(reads, functionName);
      expectPunct(';');
      symbols.push({kind: 'LOCAL', name: name.value, startByte: name.startByte, endByte: name.endByte, function: functionName});
    }
    expectWord('begin');
  }
  function statements(functionName, symbols, nodes, successors, reads) {
    const list = [];
    while (!['end', 'else'].includes(lower(peek())) && peek().kind !== 'eof') {
      list.push(statement(functionName, symbols, nodes, successors, reads));
    }
    for (let index = 0; index < list.length - 1; index += 1) {
      successors.push({from: list[index].id, to: list[index + 1].id, edge: 'NEXT'});
    }
    return list;
  }
  function statement(functionName, symbols, nodes, successors, reads) {
    const token = peek();
    failWord(token);
    if (lower(token) === 'return') {
      cursor += 1;
      if (!(peek().kind === 'punct' && peek().value === ';')) expression(reads, functionName);
      expectPunct(';');
      const id = 's' + nodes.length;
      const node = {id, kind: 'RETURN', startByte: token.startByte, endByte: peek().startByte};
      nodes.push(node);
      return node;
    }
    if (lower(token) === 'if') {
      cursor += 1;
      expression(reads, functionName);
      expectWord('then');
      const id = 's' + nodes.length;
      const node = {id, kind: 'IF', startByte: token.startByte};
      nodes.push(node);
      const thenStatements = statements(functionName, symbols, nodes, successors, reads);
      let elseStatements = [];
      if (lower(peek()) === 'else') {
        cursor += 1;
        elseStatements = statements(functionName, symbols, nodes, successors, reads);
      }
      expectWord('end');
      expectWord('if');
      expectPunct(';');
      node.endByte = tokens[cursor - 1].endByte;
      if (thenStatements[0]) successors.push({from: id, to: thenStatements[0].id, edge: 'THEN'});
      if (elseStatements[0]) successors.push({from: id, to: elseStatements[0].id, edge: 'ELSE'});
      return node;
    }
    throw new ParseError('Statement is outside the bounded Ada subset', at(), 'syntax');
  }
  if (peek().kind === 'eof') throw new ParseError('A function is required', 0, 'syntax');
  const functions = [];
  const symbols = [];
  const nodes = [];
  const successors = [];
  const reads = [];
  while (peek().kind !== 'eof') {
    const start = peek();
    failWord(start);
    expectWord('function');
    const name = peek();
    if (name.kind !== 'word') throw new ParseError('Function name is outside the bounded Ada subset', at(), 'syntax');
    failWord(name);
    cursor += 1;
    const parameters = [];
    if (eatPunct('(')) {
      if (!eatPunct(')')) {
        for (;;) {
          const parameter = peek();
          if (parameter.kind !== 'word') throw new ParseError('Parameter is outside the bounded Ada subset', at(), 'syntax');
          failWord(parameter);
          cursor += 1;
          expectPunct(':');
          typeName();
          parameters.push({name: parameter.value, startByte: parameter.startByte, endByte: parameter.endByte});
          symbols.push({kind: 'PARAM', name: parameter.value, startByte: parameter.startByte, endByte: parameter.endByte, function: name.value});
          if (!eatPunct(';')) break;
        }
        expectPunct(')');
      }
    }
    expectWord('return');
    typeName();
    expectWord('is');
    declarations(name.value, symbols, reads);
    statements(name.value, symbols, nodes, successors, reads);
    expectWord('end');
    const closing = peek();
    if (lower(closing) !== name.value.toLowerCase()) throw new ParseError('Function end does not name the function', at(), 'syntax');
    cursor += 1;
    expectPunct(';');
    symbols.push({kind: 'FUNCTION', name: name.value, startByte: name.startByte, endByte: name.endByte});
    functions.push({
      name: name.value,
      startByte: start.startByte,
      endByte: tokens[cursor - 1].endByte,
      parameters,
    });
  }
  return {functions, symbols, nodes, successors, reads};
}

export function analyzeAdaSource(source, path) {
  if (typeof source !== 'string' || Buffer.byteLength(source) > MAX_SOURCE) throw new TypeError('Ada source must be bounded UTF-8');
  if (!relativePath(path)) throw new TypeError('Relative Ada path required');
  const dot = path.lastIndexOf('.');
  const extension = dot > 0 ? path.slice(dot).toLowerCase() : '';
  if (extension !== '.adb' && extension !== '.ads') return blocked(path, source, 'UNSUPPORTED', 'Extension is outside the Ada adapter');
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

export function canonicalAdaReport(report) {
  if (!report || report.model) return null;
  return report;
}

export function adaSampleObservation(source, path) {
  const {model, ...visible} = analyzeAdaSource(source, path);
  return visible;
}

const profileBase = {
  qualification: 'PARTIAL',
  runStatus: 'NOT_EXECUTED',
  scope: 'SINGLE_FILE',
  limitations: [
    'Independent bounded Ada subset for functions, locals, if and return',
    'Language version stays NOT_DETERMINED',
    'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
    'Context clauses, packages, calls, loops and strings are rejected or unsupported',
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
      evidence: {independentQualification: 'NOT_QUALIFIED', fixtures: ['backend/test/ada-bounded-syntax.test.js']},
    }],
  };
}

export function adaLanguageCatalogProfiles() {
  return {
    ada: {
      parsing: {...profile('ada-bounded-subset-syntax'), capabilities: ['DECLARATIONS', 'DECLARATION_RANGES']},
      controlFlow: profile('ada-bounded-subset-control-flow'),
      dataFlow: profile('ada-bounded-subset-syntactic-data-flow'),
      dependencies: profile('ada-bounded-subset-dependencies'),
    },
  };
}
