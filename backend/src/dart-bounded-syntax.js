import {createHash} from 'node:crypto';

const MAX_SOURCE = 64 * 1024;
const hash = value => createHash('sha256').update(value).digest('hex');
const types = new Set(['void', 'int', 'double', 'bool', 'String']);
const rejectedDependencies = new Set(['import', 'export', 'part', 'library']);
const unsupportedDeclarations = new Set(['class', 'enum', 'mixin', 'extension', 'typedef', 'extensiontype']);

function relativePath(path) {
  return typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
    !path.startsWith('/') && !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) &&
    path.split('/').every(part => part && part !== '.' && part !== '..');
}

class SyntaxErrorAt extends Error {
  constructor(message, at) {
    super(message);
    this.at = at;
  }
}

function honesty(extra) {
  return {
    schemaVersion: 1,
    language: 'dart',
    dialect: 'bounded-dart-subset-1',
    languageVersion: 'NOT_DETERMINED',
    semanticAnalysis: 'NOT_IMPLEMENTED',
    executed: false,
    nativeExecution: 'NOT_PERFORMED',
    proof: 'NOT_A_PROOF',
    implementationLinked: false,
    reachingDefinitions: 'NOT_DECIDED',
    model: 'BOUNDED_DART_SUBSET_NOT_NATIVE',
    ...extra,
  };
}

function emptyStructures(status = 'NOT_RECORDED') {
  return {
    symbols: [],
    functions: [],
    nodes: [],
    controlFlow: {status, successors: []},
    dataFlow: {status, reads: []},
    dependencies: {status: 'NOT_FOLLOWED', edges: []},
    completedCapabilities: [],
  };
}

function blocked(path, source, status, message, at = 0, dependency = false) {
  return honesty({
    status, sourcePath: path, sourceSha256: hash(source), sourceBytes: Buffer.byteLength(source),
    diagnostics: [{severity: 'error', message, startByte: at, endByte: at}],
    ...emptyStructures(dependency ? 'NOT_RECORDED' : 'NOT_RECORDED'),
    dependencies: dependency
      ? {status: 'REJECTED_NOT_FOLLOWED', edges: [{status: 'NOT_FOLLOWED', startByte: at}]}
      : {status: 'NOT_FOLLOWED', edges: []},
  });
}

function scan(source) {
  const tokens = [];
  let index = 0;
  let byte = 0;
  const push = (kind, value, start, startByte) => tokens.push({kind, value, start, startByte, endByte: byte});
  while (index < source.length) {
    const start = index;
    const startByte = byte;
    const code = source.charCodeAt(index);
    let char = source[index];
    let width = Buffer.byteLength(char);
    if (code >= 0xd800 && code <= 0xdbff && index + 1 < source.length) {
      const next = source.charCodeAt(index + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        char = source.slice(index, index + 2);
        width = Buffer.byteLength(char);
      }
    }
    if (char === ' ' || char === '\t' || char === '\r' || char === '\n') {
      index += char.length; byte += width; continue;
    }
    if (source.startsWith('//', index)) {
      index += 2; byte += 2;
      while (index < source.length && source[index] !== '\n') {
        const step = source.charCodeAt(index) >= 0xd800 ? 2 : 1;
        const piece = source.slice(index, index + (source.charCodeAt(index) >= 0xd800 && source.charCodeAt(index) <= 0xdbff ? 2 : 1));
        index += piece.length; byte += Buffer.byteLength(piece);
        if (step === 0) break;
      }
      continue;
    }
    if (source.startsWith('/*', index)) {
      index += 2; byte += 2;
      while (index < source.length && !source.startsWith('*/', index)) {
        const piece = source.charCodeAt(index) >= 0xd800 && source.charCodeAt(index) <= 0xdbff && index + 1 < source.length
          ? source.slice(index, index + 2) : source[index];
        index += piece.length; byte += Buffer.byteLength(piece);
      }
      if (!source.startsWith('*/', index)) throw new SyntaxErrorAt('Unclosed block comment', startByte);
      index += 2; byte += 2; continue;
    }
    if (char === "'" || char === '"') {
      index += 1; byte += 1;
      while (index < source.length && source[index] !== char) {
        const current = source[index];
        if (current === '\n' || current === '$' || current === '\\') {
          throw new SyntaxErrorAt('String interpolation, escapes and raw strings are not modeled', byte);
        }
        const piece = source.charCodeAt(index) >= 0xd800 && source.charCodeAt(index) <= 0xdbff && index + 1 < source.length
          ? source.slice(index, index + 2) : current;
        index += piece.length; byte += Buffer.byteLength(piece);
      }
      if (source[index] !== char) throw new SyntaxErrorAt('Unclosed string', startByte);
      index += 1; byte += 1;
      push('string', source.slice(start, index), start, startByte);
      continue;
    }
    const two = source.slice(index, index + 2);
    if (['==', '!=', '<=', '>='].includes(two)) {
      index += 2; byte += 2; push('operator', two, start, startByte); continue;
    }
    if ('(){}[],;=+-*/<>'.includes(char)) {
      index += 1; byte += 1;
      const punct = '(){}[],;='.includes(char);
      push(punct ? 'punct' : 'operator', char, start, startByte); continue;
    }
    if (char >= '0' && char <= '9') {
      while (index < source.length && source[index] >= '0' && source[index] <= '9') { index += 1; byte += 1; }
      if (source[index] === '.' || source[index] === 'x') throw new SyntaxErrorAt('Only decimal integer literals are modeled', startByte);
      push('number', source.slice(start, index), start, startByte); continue;
    }
    if ((char >= 'A' && char <= 'Z') || (char >= 'a' && char <= 'z') || char === '_') {
      while (index < source.length) {
        const current = source[index];
        if (!((current >= 'A' && current <= 'Z') || (current >= 'a' && current <= 'z') || (current >= '0' && current <= '9') || current === '_')) break;
        index += 1; byte += 1;
      }
      push('ident', source.slice(start, index), start, startByte); continue;
    }
    throw new SyntaxErrorAt('Character is outside the bounded Dart subset', startByte);
  }
  tokens.push({kind: 'eof', value: '', start: index, startByte: byte, endByte: byte});
  return tokens;
}

class Parser {
  constructor(tokens) {
    this.tokens = tokens;
    this.index = 0;
  }

  peek() { return this.tokens[this.index]; }
  take() { return this.tokens[this.index++]; }
  expect(value, message) {
    const token = this.take();
    if (token.value !== value) throw new SyntaxErrorAt(message, token.startByte);
    return token;
  }

  parseFile() {
    const functions = [];
    const names = new Set();
    while (this.peek().kind !== 'eof') {
      const token = this.peek();
      if (rejectedDependencies.has(token.value)) {
        return {status: 'REJECTED', at: token.startByte, message: 'Dependency directives are rejected and not followed'};
      }
      if (unsupportedDeclarations.has(token.value) || token.value === 'async' || token.value === 'await') {
        return {status: 'UNSUPPORTED', at: token.startByte, message: 'Declaration is outside the bounded Dart subset'};
      }
      const parsed = this.parseFunction();
      if (names.has(parsed.name)) throw new SyntaxErrorAt('Duplicate function name', parsed.nameStart);
      names.add(parsed.name);
      functions.push(parsed);
    }
    return {status: 'PARSED', functions};
  }

  parseFunction() {
    const type = this.parseType();
    const name = this.take();
    if (name.kind !== 'ident' || types.has(name.value)) throw new SyntaxErrorAt('Function name required', name.startByte);
    this.expect('(', 'Function parameters must be parenthesized');
    const parameters = [];
    if (this.peek().value !== ')') {
      if (this.peek().value === '{' || this.peek().value === '[') {
        throw new SyntaxErrorAt('Named and optional parameters are not modeled', this.peek().startByte);
      }
      do {
        const parameterType = this.parseType();
        const parameter = this.take();
        if (parameter.kind !== 'ident') throw new SyntaxErrorAt('Parameter name required', parameter.startByte);
        parameters.push({name: parameter.value, type: parameterType.value, startByte: parameter.startByte, endByte: parameter.endByte});
      } while (this.peek().value === ',' && this.take());
    }
    this.expect(')', 'Unclosed parameter list');
    if (this.peek().value === '=>') throw new SyntaxErrorAt('Expression function bodies are not modeled', this.peek().startByte);
    const body = this.parseBlock();
    return {
      name: name.value, returnType: type.value, startByte: type.startByte, endByte: body.endByte,
      nameStart: name.startByte, nameEnd: name.endByte,
      parameters, body: body.statements, reads: body.reads,
    };
  }

  parseType() {
    const token = this.take();
    if (!types.has(token.value)) throw new SyntaxErrorAt('Bounded type required', token.startByte);
    if (this.peek().value === '<' || this.peek().value === '?') {
      throw new SyntaxErrorAt('Generics and nullable types are not modeled', this.peek().startByte);
    }
    return token;
  }

  parseBlock() {
    const open = this.expect('{', 'Block required');
    const statements = [];
    const reads = [];
    while (this.peek().value !== '}' && this.peek().kind !== 'eof') {
      const statement = this.parseStatement();
      statements.push(statement);
      reads.push(...statement.reads);
    }
    const close = this.expect('}', 'Unclosed block');
    return {statements, reads, startByte: open.startByte, endByte: close.endByte};
  }

  parseStatement() {
    const token = this.peek();
    if (token.value === 'return') return this.parseReturn();
    if (token.value === 'if') return this.parseIf();
    if (types.has(token.value)) return this.parseLocal();
    if (rejectedDependencies.has(token.value)) {
      throw Object.assign(new SyntaxErrorAt('Dependency directives are rejected and not followed', token.startByte), {dependency: true});
    }
    throw new SyntaxErrorAt('Statement is outside the bounded Dart subset', token.startByte);
  }

  parseReturn() {
    const token = this.take();
    const expression = this.peek().value === ';' ? null : this.parseExpression();
    this.expect(';', 'Return must end with a semicolon');
    return {kind: 'RETURN', startByte: token.startByte, endByte: token.endByte, reads: expression?.reads ?? []};
  }

  parseIf() {
    const token = this.take();
    this.expect('(', 'If condition required');
    const test = this.parseExpression();
    this.expect(')', 'Unclosed if condition');
    const thenBlock = this.parseBlock();
    let elseBlock = null;
    if (this.peek().value === 'else') {
      this.take();
      elseBlock = this.parseBlock();
    }
    return {
      kind: 'IF', startByte: token.startByte, thenStart: thenBlock.startByte,
      elseStart: elseBlock?.startByte ?? null, endByte: (elseBlock ?? thenBlock).endByte,
      reads: [...test.reads, ...thenBlock.reads, ...(elseBlock?.reads ?? [])],
      thenStatements: thenBlock.statements, elseStatements: elseBlock?.statements ?? [],
    };
  }

  parseLocal() {
    const type = this.parseType();
    const name = this.take();
    if (name.kind !== 'ident') throw new SyntaxErrorAt('Local name required', name.startByte);
    this.expect('=', 'Local declaration requires an initializer');
    const expression = this.parseExpression();
    this.expect(';', 'Local declaration must end with a semicolon');
    return {
      kind: 'LOCAL', name: name.value, type: type.value, startByte: name.startByte, endByte: name.endByte,
      reads: expression.reads,
    };
  }

  parseExpression() { return this.parseComparison(); }

  parseComparison() {
    let left = this.parseSum();
    const operator = this.peek();
    if (['==', '!=', '<', '>', '<=', '>='].includes(operator.value)) {
      this.take();
      const right = this.parseSum();
      return {reads: [...left.reads, ...right.reads]};
    }
    return left;
  }

  parseSum() {
    let left = this.parseProduct();
    while (this.peek().value === '+' || this.peek().value === '-') {
      this.take();
      const right = this.parseProduct();
      left = {reads: [...left.reads, ...right.reads]};
    }
    return left;
  }

  parseProduct() {
    let left = this.parseUnary();
    while (this.peek().value === '*' || this.peek().value === '/') {
      this.take();
      const right = this.parseUnary();
      left = {reads: [...left.reads, ...right.reads]};
    }
    return left;
  }

  parseUnary() {
    if (this.peek().value === '-') { this.take(); return this.parseUnary(); }
    return this.parsePrimary();
  }

  parsePrimary() {
    const token = this.take();
    if (token.kind === 'number' || token.kind === 'string' || token.value === 'true' || token.value === 'false') return {reads: []};
    if (token.value === '(') {
      const expression = this.parseExpression();
      this.expect(')', 'Unclosed expression');
      return expression;
    }
    if (token.kind === 'ident') {
      if (this.peek().value === '(' || this.peek().value === '.' || this.peek().value === '[') {
        throw new SyntaxErrorAt('Calls, member access and indexes are not modeled', token.startByte);
      }
      return {reads: [{name: token.value, startByte: token.startByte, endByte: token.endByte}]};
    }
    throw new SyntaxErrorAt('Expression is outside the bounded Dart subset', token.startByte);
  }
}

function successorsOf(statements, edges, nested) {
  let previous = null;
  for (const statement of statements) {
    if (!nested && !previous) edges.push({edge: 'ENTER', startByte: statement.startByte});
    else if (previous && previous.kind !== 'RETURN') edges.push({edge: 'NEXT', startByte: statement.startByte});
    if (statement.kind === 'RETURN') edges.push({edge: 'RETURN', startByte: statement.startByte});
    if (statement.kind === 'IF') {
      edges.push({edge: 'THEN', startByte: statement.thenStart});
      edges.push({edge: 'ELSE', startByte: statement.elseStart ?? statement.endByte});
      successorsOf(statement.thenStatements, edges, true);
      successorsOf(statement.elseStatements, edges, true);
    }
    previous = statement;
  }
}

function finish(path, source, parsed) {
  if (parsed.status === 'REJECTED') return blocked(path, source, 'REJECTED', parsed.message, parsed.at, true);
  if (parsed.status === 'UNSUPPORTED') return blocked(path, source, 'UNSUPPORTED', parsed.message, parsed.at);
  const symbols = [];
  const functions = [];
  const nodes = [];
  const successors = [];
  const reads = [];
  for (const fn of parsed.functions) {
    const declared = new Set(fn.parameters.map(parameter => parameter.name));
    symbols.push({kind: 'FUNCTION', name: fn.name, startByte: fn.nameStart, endByte: fn.nameEnd});
    for (const parameter of fn.parameters) {
      symbols.push({kind: 'PARAMETER', name: parameter.name, startByte: parameter.startByte, endByte: parameter.endByte});
    }
    const locals = [];
    const visit = statements => {
      for (const statement of statements) {
        nodes.push({kind: statement.kind, startByte: statement.startByte, endByte: statement.endByte});
        if (statement.kind === 'LOCAL') {
          declared.add(statement.name);
          locals.push(statement.name);
          symbols.push({kind: 'LOCAL', name: statement.name, startByte: statement.startByte, endByte: statement.endByte});
        }
        if (statement.kind === 'IF') {
          visit(statement.thenStatements);
          visit(statement.elseStatements);
        }
      }
    };
    visit(fn.body);
    successorsOf(fn.body, successors, false);
    for (const read of fn.reads) reads.push({...read, unique: declared.has(read.name)});
    functions.push({
      name: fn.name, returnType: fn.returnType, startByte: fn.startByte, endByte: fn.endByte,
      parameters: fn.parameters.map(({name, type, startByte, endByte}) => ({name, type, startByte, endByte})),
    });
  }
  const undecided = reads.some(read => !read.unique);
  return honesty({
    status: 'PARSED', sourcePath: path, sourceSha256: hash(source), sourceBytes: Buffer.byteLength(source),
    diagnostics: [], symbols, functions, nodes,
    controlFlow: {status: 'SYNTACTIC_SUCCESSORS', successors},
    dataFlow: {status: undecided ? 'NOT_DECIDED' : 'SYNTACTIC_MAY_REACHING', reads},
    dependencies: {status: 'NO_EXTERNAL_DEPENDENCY', edges: []},
    completedCapabilities: ['DECLARATIONS', 'DECLARATION_RANGES'],
  });
}

export function analyzeDartSource(source, path) {
  if (!relativePath(path)) throw new TypeError('A canonical relative source path is required');
  if (typeof source !== 'string' || Buffer.byteLength(source) > MAX_SOURCE) throw new TypeError('Dart source must be bounded UTF-8');
  const extension = path.slice(path.lastIndexOf('/') + 1);
  const dot = extension.lastIndexOf('.');
  if (dot <= 0 || extension.slice(dot) !== '.dart') return blocked(path, source, 'UNSUPPORTED', 'Extension is outside the Dart adapter');
  try {
    const parsed = new Parser(scan(source)).parseFile();
    if (parsed.status !== 'PARSED') return finish(path, source, parsed);
    return finish(path, source, parsed);
  } catch (error) {
    if (error.dependency) return blocked(path, source, 'REJECTED', error.message, error.at ?? 0, true);
    return blocked(path, source, 'SYNTAX_ERROR', error.message || 'Syntax error', error.at ?? 0);
  }
}

export function canonicalDartReport(report) {
  if (!report || report.model) return null;
  return report;
}

export function dartSampleObservation(source, path) {
  const {model, ...visible} = analyzeDartSource(source, path);
  return visible;
}

const profileBase = {
  qualification: 'PARTIAL',
  runStatus: 'NOT_EXECUTED',
  scope: 'SINGLE_FILE',
  limitations: [
    'Independent bounded Dart subset for functions, locals, if and return',
    'Language version stays NOT_DETERMINED',
    'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
    'Imports, classes, calls, async and string interpolation are rejected or unsupported',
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
      evidence: {independentQualification: 'NOT_QUALIFIED', fixtures: ['backend/test/dart-bounded-syntax.test.js']},
    }],
  };
}

export function dartLanguageCatalogProfiles() {
  return {
    dart: {
      parsing: {...profile('dart-bounded-subset-syntax'), capabilities: ['DECLARATIONS', 'DECLARATION_RANGES']},
      controlFlow: profile('dart-bounded-subset-control-flow'),
      dataFlow: profile('dart-bounded-subset-syntactic-data-flow'),
      dependencies: profile('dart-bounded-subset-dependencies'),
    },
  };
}
