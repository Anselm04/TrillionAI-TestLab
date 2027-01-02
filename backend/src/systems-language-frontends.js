import {createHash} from 'node:crypto';

const MAX_SOURCE = 64 * 1024;
const INT_MIN = -2147483648;
const INT_MAX = 2147483647;
const hash = value => createHash('sha256').update(value).digest('hex');

const relativePath = path => typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
  !path.startsWith('/') && !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) &&
  path.split('/').every(part => part && part !== '.' && part !== '..');

function extensionOf(path) {
  const name = path.slice(path.lastIndexOf('/') + 1);
  const dot = name.lastIndexOf('.');
  return dot <= 0 ? '' : name.slice(dot);
}

function sourceText(source) {
  if (typeof source !== 'string' || Buffer.byteLength(source) !== source.length || source.length > MAX_SOURCE) {
    throw new TypeError('Systems source must be bounded ASCII');
  }
  if ([...source].some(char => char.charCodeAt(0) > 126)) throw new TypeError('Systems source must be bounded ASCII');
  return source;
}

function honesty(extra) {
  return {
    schemaVersion: 1,
    languageVersion: 'NOT_DETERMINED',
    semanticAnalysis: 'NOT_IMPLEMENTED',
    executed: false,
    nativeExecution: 'NOT_PERFORMED',
    proof: 'NOT_A_PROOF',
    implementationLinked: false,
    reachingDefinitions: 'NOT_DECIDED',
    ...extra,
  };
}

function blocked(language, path, source, status, message, at = 0) {
  return honesty({
    status,
    language,
    dialect: dialectOf(language),
    sourcePath: path,
    sourceSha256: hash(source),
    sourceBytes: Buffer.byteLength(source),
    diagnostics: [{severity: 'error', message, startByte: at, endByte: at}],
    className: null,
    symbols: [],
    functions: [],
    nodes: [],
    controlFlow: {status: 'NOT_RECORDED', successors: []},
    dataFlow: {status: 'NOT_RECORDED', reads: []},
    dependencies: {status: 'NOT_FOLLOWED', edges: []},
    completedCapabilities: [],
  });
}

function dialectOf(language) {
  return {
    c: 'bounded-c-subset-1',
    cpp: 'bounded-cpp-subset-1',
    rust: 'bounded-rust-subset-1',
    java: 'bounded-java-subset-1',
    shell: 'bounded-shell-subset-1',
  }[language];
}

const extensions = {
  c: new Set(['.c', '.h']),
  cpp: new Set(['.cc', '.cpp', '.cxx', '.hh', '.hpp', '.hxx', '.h']),
  rust: new Set(['.rs']),
  java: new Set(['.java']),
  shell: new Set(['.sh', '.bash']),
};

function lex(source, {keywords, lineComment, blockComment, preprocessor}) {
  const tokens = [];
  let i = 0;
  let line = 1;
  let lineStart = 0;
  const push = (kind, value, start) => tokens.push({
    kind, value, start, end: i, line, column: start - lineStart + 1,
  });
  while (i < source.length) {
    const char = source[i];
    if (char === ' ' || char === '\t' || char === '\r') { i += 1; continue; }
    if (char === '\n') { line += 1; lineStart = i + 1; i += 1; continue; }
    if (lineComment && source.startsWith(lineComment, i)) {
      while (i < source.length && source[i] !== '\n') i += 1;
      continue;
    }
    if (blockComment && source.startsWith(blockComment[0], i)) {
      const start = i;
      i += blockComment[0].length;
      while (i < source.length && !source.startsWith(blockComment[1], i)) {
        if (source[i] === '\n') { line += 1; lineStart = i + 1; }
        i += 1;
      }
      if (i >= source.length) return {error: {message: 'Unterminated comment', at: start}};
      i += blockComment[1].length;
      continue;
    }
    if (preprocessor && char === '#') return {error: {message: 'Preprocessor directive is not followed', at: i, rejected: true}};
    const start = i;
    if (/[A-Za-z_]/.test(char)) {
      i += 1;
      while (i < source.length && /[A-Za-z0-9_]/.test(source[i])) i += 1;
      const value = source.slice(start, i);
      push(keywords.has(value) ? 'keyword' : 'ident', value, start);
      continue;
    }
    if (/[0-9]/.test(char)) {
      i += 1;
      while (i < source.length && /[0-9]/.test(source[i])) i += 1;
      if (i < source.length && /[A-Za-z_]/.test(source[i])) return {error: {message: 'Invalid number', at: start}};
      push('number', source.slice(start, i), start);
      continue;
    }
    const two = source.slice(i, i + 2);
    if (['==', '!=', '<=', '>=', '&&', '||', '->', '::'].includes(two)) {
      i += 2;
      push('op', two, start);
      continue;
    }
    if ('(){}[];,=<>+-!*$`"\':.'.includes(char)) {
      i += 1;
      push(char, char, start);
      continue;
    }
    return {error: {message: 'Character is outside the bounded subset', at: start}};
  }
  tokens.push({kind: 'eof', value: '', start: source.length, end: source.length, line, column: 1});
  return {tokens};
}

class Parser {
  constructor(tokens) {
    this.tokens = tokens;
    this.i = 0;
  }

  peek() { return this.tokens[this.i]; }
  at(kind, value) {
    const token = this.peek();
    return token.kind === kind && (value === undefined || token.value === value);
  }
  eat(kind, value) {
    if (!this.at(kind, value)) {
      const token = this.peek();
      throw Object.assign(new Error('Expected ' + (value ?? kind)), {at: token.start});
    }
    return this.tokens[this.i++];
  }
  skip(kind, value) {
    if (!this.at(kind, value)) return null;
    return this.tokens[this.i++];
  }
}

function integerLiteral(token) {
  const value = Number(token.value);
  if (!Number.isSafeInteger(value) || value > INT_MAX || String(value) !== token.value) {
    throw Object.assign(new Error('Integer literal is outside the bounded range'), {at: token.start});
  }
  return {kind: 'number', value, start: token.start, end: token.end};
}

function parseExpression(parser, {idents, calls}) {
  function primary() {
    if (parser.at('number')) return integerLiteral(parser.eat('number'));
    if (parser.at('keyword', 'true')) {
      const token = parser.eat('keyword', 'true');
      return {kind: 'number', value: 1, start: token.start, end: token.end};
    }
    if (parser.at('keyword', 'false')) {
      const token = parser.eat('keyword', 'false');
      return {kind: 'number', value: 0, start: token.start, end: token.end};
    }
    if (parser.at('ident')) {
      const name = parser.eat('ident');
      if (parser.at('(')) {
        if (!calls) throw Object.assign(new Error('Calls are outside this expression'), {at: name.start});
        parser.eat('(');
        const args = [];
        if (!parser.at(')')) {
          args.push(expression());
          while (parser.skip(',')) args.push(expression());
        }
        const end = parser.eat(')').end;
        return {kind: 'call', name: name.value, arguments: args, start: name.start, end};
      }
      return {kind: 'name', name: name.value, start: name.start, end: name.end};
    }
    if (parser.skip('(')) {
      const value = expression();
      parser.eat(')');
      return value;
    }
    throw Object.assign(new Error('Expected expression'), {at: parser.peek().start});
  }
  function unary() {
    if (parser.at('op', '!') || parser.at('-')) {
      const token = parser.at('op') ? parser.eat('op') : parser.eat('-');
      const argument = unary();
      return {kind: 'unary', op: token.value, argument, start: token.start, end: argument.end};
    }
    return primary();
  }
  function binary(next, operators) {
    let left = next();
    while (operators.includes(parser.peek().value) && (parser.at('op') || parser.at('+') || parser.at('-') || parser.at('*') || parser.at('<') || parser.at('>'))) {
      const token = parser.peek().kind === 'op' ? parser.eat('op') : parser.eat(parser.peek().kind);
      const right = next();
      left = {kind: 'binary', op: token.value, left, right, start: left.start, end: right.end};
    }
    return left;
  }
  function multiply() { return binary(unary, ['*']); }
  function add() { return binary(multiply, ['+', '-']); }
  function relation() { return binary(add, ['<', '>', '<=', '>=']); }
  function equality() { return binary(relation, ['==', '!=']); }
  function and() { return binary(equality, ['&&']); }
  function expression() { return binary(and, ['||']); }
  return expression();
}

function parseBlock(parser, statement) {
  const start = parser.eat('{').start;
  const statements = [];
  while (!parser.at('}') && !parser.at('eof')) statements.push(statement());
  const end = parser.eat('}').end;
  return {kind: 'block', statements, start, end};
}

function cTypes(cpp) {
  return new Set(cpp ? ['int', 'void', 'char', 'bool'] : ['int', 'void', 'char']);
}

function parseCFamily(source, cpp) {
  const keywords = new Set([
    'int', 'void', 'char', 'if', 'else', 'while', 'return', 'break', 'continue',
    ...(cpp ? ['bool', 'true', 'false'] : []),
  ]);
  const rejected = new Set(cpp
    ? ['class', 'template', 'namespace', 'using', 'public', 'private', 'protected', 'new', 'try', 'throw', 'catch', 'virtual', 'operator']
    : ['class', 'template', 'namespace', 'bool', 'true', 'false', 'new', 'try']);
  const lexed = lex(source, {keywords, lineComment: '//', blockComment: ['/*', '*/'], preprocessor: true});
  if (lexed.error?.rejected) {
    return {status: 'REJECTED', message: lexed.error.message, at: lexed.error.at, dependency: true};
  }
  if (lexed.error) return {status: 'SYNTAX_ERROR', message: lexed.error.message, at: lexed.error.at};
  const parser = new Parser(lexed.tokens);
  const functions = [];
  const seen = new Set();
  function typeName() {
    const token = parser.eat('keyword');
    if (!cTypes(cpp).has(token.value) || token.value === 'true' || token.value === 'false') {
      throw Object.assign(new Error('Type is outside the bounded subset'), {at: token.start});
    }
    return {type: token.value, start: token.start, end: token.end};
  }
  function statement() {
    if (parser.at('{')) return parseBlock(parser, statement);
    if (parser.at('keyword', 'if')) {
      const start = parser.eat('keyword', 'if').start;
      parser.eat('(');
      const test = parseExpression(parser, {calls: false});
      parser.eat(')');
      const then = statement();
      let elseBranch = null;
      if (parser.skip('keyword', 'else')) elseBranch = statement();
      return {kind: 'if', test, then, else: elseBranch, start, end: (elseBranch ?? then).end};
    }
    if (parser.at('keyword', 'while')) {
      const start = parser.eat('keyword', 'while').start;
      parser.eat('(');
      const test = parseExpression(parser, {calls: false});
      parser.eat(')');
      const body = statement();
      return {kind: 'while', test, body, start, end: body.end};
    }
    if (parser.at('keyword', 'return')) {
      const start = parser.eat('keyword', 'return').start;
      const value = parser.at(';') ? null : parseExpression(parser, {calls: false});
      const end = parser.eat(';').end;
      return {kind: 'return', value, start, end};
    }
    if (parser.at('keyword', 'break') || parser.at('keyword', 'continue')) {
      const token = parser.eat('keyword');
      const end = parser.eat(';').end;
      return {kind: token.value, start: token.start, end};
    }
    if (parser.at('keyword') && cTypes(cpp).has(parser.peek().value)) {
      const typed = typeName();
      const name = parser.eat('ident');
      let value = null;
      if (parser.skip('=')) value = parseExpression(parser, {calls: false});
      const end = parser.eat(';').end;
      return {kind: 'declaration', type: typed.type, name: name.value, value, start: typed.start, end};
    }
    if (parser.at('ident') && parser.tokens[parser.i + 1]?.kind === '=') {
      const name = parser.eat('ident');
      parser.eat('=');
      const value = parseExpression(parser, {calls: false});
      const end = parser.eat(';').end;
      return {kind: 'assignment', name: name.value, value, start: name.start, end};
    }
    throw Object.assign(new Error('Statement is outside the bounded subset'), {at: parser.peek().start});
  }
  try {
    while (!parser.at('eof')) {
      if (parser.at('keyword') && rejected.has(parser.peek().value)) {
        return {status: 'UNSUPPORTED', message: 'Declaration is outside the bounded subset', at: parser.peek().start};
      }
      const typed = typeName();
      const name = parser.eat('ident');
      parser.eat('(');
      const params = [];
      if (parser.at('keyword', 'void') && parser.tokens[parser.i + 1]?.kind === ')') parser.eat('keyword', 'void');
      else if (!parser.at(')')) {
        while (true) {
          const paramType = typeName();
          const param = parser.eat('ident');
          params.push({type: paramType.type, name: param.value, start: paramType.start, end: param.end});
          if (!parser.skip(',')) break;
        }
      }
      parser.eat(')');
      const body = parseBlock(parser, statement);
      if (seen.has(name.value)) return {status: 'SYNTAX_ERROR', message: 'Duplicate function', at: name.start};
      seen.add(name.value);
      functions.push({
        name: name.value, returnType: typed.type, params, body, start: typed.start, end: body.end,
      });
    }
  } catch (error) {
    return {status: 'SYNTAX_ERROR', message: error.message, at: error.at ?? 0};
  }
  return {status: 'PARSED', functions};
}

function parseRust(source) {
  const keywords = new Set(['fn', 'let', 'mut', 'if', 'else', 'while', 'return', 'break', 'continue', 'true', 'false', 'i32', 'bool']);
  const lexed = lex(source, {keywords, lineComment: '//', blockComment: ['/*', '*/'], preprocessor: true});
  if (lexed.error?.rejected) return {status: 'REJECTED', message: lexed.error.message, at: lexed.error.at, dependency: true};
  if (lexed.error) return {status: 'SYNTAX_ERROR', message: lexed.error.message, at: lexed.error.at};
  const parser = new Parser(lexed.tokens);
  const functions = [];
  const seen = new Set();
  const rustType = () => {
    const token = parser.eat('keyword');
    if (token.value !== 'i32' && token.value !== 'bool') {
      throw Object.assign(new Error('Type is outside the bounded subset'), {at: token.start});
    }
    return token.value === 'i32' ? 'int' : 'bool';
  };
  function statement() {
    if (parser.at('{')) return parseBlock(parser, statement);
    if (parser.at('keyword', 'let')) {
      const start = parser.eat('keyword', 'let').start;
      parser.skip('keyword', 'mut');
      const name = parser.eat('ident');
      let type = 'int';
      if (parser.skip(':')) type = rustType();
      parser.eat('=');
      const value = parseExpression(parser, {calls: false});
      const end = parser.eat(';').end;
      return {kind: 'declaration', type, name: name.value, value, start, end};
    }
    if (parser.at('keyword', 'if')) {
      const start = parser.eat('keyword', 'if').start;
      const test = parseExpression(parser, {calls: false});
      const then = parseBlock(parser, statement);
      let elseBranch = null;
      if (parser.skip('keyword', 'else')) elseBranch = parser.at('keyword', 'if') ? statement() : parseBlock(parser, statement);
      return {kind: 'if', test, then, else: elseBranch, start, end: (elseBranch ?? then).end};
    }
    if (parser.at('keyword', 'while')) {
      const start = parser.eat('keyword', 'while').start;
      const test = parseExpression(parser, {calls: false});
      const body = parseBlock(parser, statement);
      return {kind: 'while', test, body, start, end: body.end};
    }
    if (parser.at('keyword', 'return')) {
      const start = parser.eat('keyword', 'return').start;
      const value = parser.at(';') ? null : parseExpression(parser, {calls: false});
      const end = parser.eat(';').end;
      return {kind: 'return', value, start, end};
    }
    if (parser.at('keyword', 'break') || parser.at('keyword', 'continue')) {
      const token = parser.eat('keyword');
      const end = parser.eat(';').end;
      return {kind: token.value, start: token.start, end};
    }
    if (parser.at('ident') && parser.tokens[parser.i + 1]?.kind === '=') {
      const name = parser.eat('ident');
      parser.eat('=');
      const value = parseExpression(parser, {calls: false});
      const end = parser.eat(';').end;
      return {kind: 'assignment', name: name.value, value, start: name.start, end};
    }
    const value = parseExpression(parser, {calls: false});
    if (parser.skip(';')) return {kind: 'expression', value, start: value.start, end: parser.tokens[parser.i - 1].end};
    return {kind: 'return', value, tail: true, start: value.start, end: value.end};
  }
  try {
    while (!parser.at('eof')) {
      if (parser.at('ident') && ['use', 'mod', 'extern', 'unsafe', 'async', 'struct', 'enum', 'impl', 'trait', 'match'].includes(parser.peek().value)) {
        return {status: parser.peek().value === 'use' || parser.peek().value === 'mod' || parser.peek().value === 'extern'
          ? 'REJECTED' : 'UNSUPPORTED', message: 'Item is outside the bounded subset and was not followed', at: parser.peek().start, dependency: true};
      }
      const signatureStart = parser.eat('keyword', 'fn').start;
      const name = parser.eat('ident');
      const start = name.start;
      parser.eat('(');
      const params = [];
      if (!parser.at(')')) {
        while (true) {
          const param = parser.eat('ident');
          parser.eat(':');
          const type = rustType();
          params.push({type, name: param.value, start: param.start, end: parser.tokens[parser.i - 1].end});
          if (!parser.skip(',')) break;
        }
      }
      parser.eat(')');
      let returnType = 'void';
      if (parser.at('op', '->') || parser.at('-')) {
        if (parser.at('op', '->')) parser.eat('op', '->');
        else {
          parser.eat('-');
          parser.eat('>');
        }
        returnType = rustType();
      }
      const signatureEnd = parser.tokens[parser.i - 1].end;
      const body = parseBlock(parser, statement);
      if (seen.has(name.value)) return {status: 'SYNTAX_ERROR', message: 'Duplicate function', at: name.start};
      seen.add(name.value);
      functions.push({name: name.value, returnType, params, body, start, end: body.end, signatureStart, signatureEnd});
    }
  } catch (error) {
    return {status: 'SYNTAX_ERROR', message: error.message, at: error.at ?? 0};
  }
  return {status: 'PARSED', functions};
}

function parseJava(source) {
  const keywords = new Set(['public', 'class', 'static', 'int', 'boolean', 'void', 'if', 'else', 'while', 'return', 'break', 'continue', 'true', 'false']);
  const lexed = lex(source, {keywords, lineComment: '//', blockComment: ['/*', '*/'], preprocessor: false});
  if (lexed.error) return {status: 'SYNTAX_ERROR', message: lexed.error.message, at: lexed.error.at};
  const parser = new Parser(lexed.tokens);
  if (parser.at('keyword', 'package') || parser.at('keyword', 'import') || parser.at('ident', 'package') || parser.at('ident', 'import')) {
    return {status: 'REJECTED', message: 'Package and import declarations are not followed', at: parser.peek().start, dependency: true};
  }
  function statement() {
    if (parser.at('{')) return parseBlock(parser, statement);
    if (parser.at('keyword', 'if')) {
      const start = parser.eat('keyword', 'if').start;
      parser.eat('(');
      const test = parseExpression(parser, {calls: false});
      parser.eat(')');
      const then = statement();
      let elseBranch = null;
      if (parser.skip('keyword', 'else')) elseBranch = statement();
      return {kind: 'if', test, then, else: elseBranch, start, end: (elseBranch ?? then).end};
    }
    if (parser.at('keyword', 'while')) {
      const start = parser.eat('keyword', 'while').start;
      parser.eat('(');
      const test = parseExpression(parser, {calls: false});
      parser.eat(')');
      const body = statement();
      return {kind: 'while', test, body, start, end: body.end};
    }
    if (parser.at('keyword', 'return')) {
      const start = parser.eat('keyword', 'return').start;
      const value = parser.at(';') ? null : parseExpression(parser, {calls: false});
      const end = parser.eat(';').end;
      return {kind: 'return', value, start, end};
    }
    if (parser.at('keyword', 'break') || parser.at('keyword', 'continue')) {
      const token = parser.eat('keyword');
      const end = parser.eat(';').end;
      return {kind: token.value, start: token.start, end};
    }
    if (parser.at('keyword', 'int') || parser.at('keyword', 'boolean')) {
      const typed = parser.eat('keyword');
      const name = parser.eat('ident');
      let value = null;
      if (parser.skip('=')) value = parseExpression(parser, {calls: false});
      const end = parser.eat(';').end;
      return {kind: 'declaration', type: typed.value === 'int' ? 'int' : 'bool', name: name.value, value, start: typed.start, end};
    }
    if (parser.at('ident') && parser.tokens[parser.i + 1]?.kind === '=') {
      const name = parser.eat('ident');
      parser.eat('=');
      const value = parseExpression(parser, {calls: false});
      const end = parser.eat(';').end;
      return {kind: 'assignment', name: name.value, value, start: name.start, end};
    }
    throw Object.assign(new Error('Statement is outside the bounded Java subset'), {at: parser.peek().start});
  }
  try {
    parser.skip('keyword', 'public');
    parser.eat('keyword', 'class');
    const className = parser.eat('ident');
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(className.value)) {
      return {status: 'SYNTAX_ERROR', message: 'Invalid class name', at: className.start};
    }
    parser.eat('{');
    const functions = [];
    const seen = new Set();
    while (!parser.at('}') && !parser.at('eof')) {
      if (parser.at('ident', 'import') || parser.at('keyword', 'import')) {
        return {status: 'REJECTED', message: 'Import is not followed', at: parser.peek().start, dependency: true};
      }
      parser.skip('keyword', 'public');
      parser.eat('keyword', 'static');
      const typed = parser.eat('keyword');
      if (!['int', 'boolean', 'void'].includes(typed.value)) {
        return {status: 'UNSUPPORTED', message: 'Method type is outside the bounded subset', at: typed.start};
      }
      const name = parser.eat('ident');
      parser.eat('(');
      const params = [];
      if (!parser.at(')')) {
        while (true) {
          const paramType = parser.eat('keyword');
          if (paramType.value !== 'int' && paramType.value !== 'boolean') {
            throw Object.assign(new Error('Parameter type is outside the bounded subset'), {at: paramType.start});
          }
          const param = parser.eat('ident');
          params.push({
            type: paramType.value === 'int' ? 'int' : 'bool', name: param.value, start: paramType.start, end: param.end,
          });
          if (!parser.skip(',')) break;
        }
      }
      parser.eat(')');
      const body = parseBlock(parser, statement);
      if (seen.has(name.value)) return {status: 'SYNTAX_ERROR', message: 'Duplicate method', at: name.start};
      seen.add(name.value);
      functions.push({
        name: name.value,
        returnType: typed.value === 'boolean' ? 'bool' : typed.value,
        params,
        body,
        start: typed.start,
        end: body.end,
      });
    }
    parser.eat('}');
    parser.eat('eof');
    return {status: 'PARSED', className: className.value, functions};
  } catch (error) {
    return {status: 'SYNTAX_ERROR', message: error.message, at: error.at ?? 0};
  }
}

function parseShell(source) {
  if (source.includes('$(') || source.includes('`') || /[|<>&]/.test(source)) {
    return {status: 'REJECTED', message: 'Command substitution, pipes or redirection are not followed', at: Math.max(0, source.search(/\$\(|`|\||<|>|&/)), dependency: true};
  }
  const keywords = new Set(['if', 'then', 'else', 'fi', 'while', 'do', 'done']);
  const lexed = lex(source, {keywords, lineComment: '#', blockComment: null, preprocessor: false});
  if (lexed.error) return {status: 'SYNTAX_ERROR', message: lexed.error.message, at: lexed.error.at};
  const parser = new Parser(lexed.tokens);
  function word() {
    if (parser.at('"')) {
      const start = parser.eat('"').start;
      if (parser.at('$')) return null;
      const body = parser.at('ident') ? parser.eat('ident') : parser.at('number') ? parser.eat('number') : null;
      if (!body) throw Object.assign(new Error('Quoted word is outside the bounded subset'), {at: start});
      parser.eat('"');
      return {text: body.value, start, end: parser.tokens[parser.i - 1].end};
    }
    if (parser.at('number')) {
      const token = parser.eat('number');
      return {text: token.value, start: token.start, end: token.end};
    }
    if (parser.at('ident')) {
      const token = parser.eat('ident');
      return {text: token.value, start: token.start, end: token.end};
    }
    throw Object.assign(new Error('Expected word'), {at: parser.peek().start});
  }
  function condition() {
    parser.eat('[');
    const quote = parser.eat('"');
    parser.eat('$');
    const name = parser.eat('ident');
    parser.eat('"');
    parser.eat('=');
    const expected = word();
    parser.eat(']');
    return {name: name.value, value: expected.text, start: quote.start, end: expected.end};
  }
  function command() {
    if (parser.at('keyword', 'if') || parser.at('keyword', 'while')) {
      const token = parser.eat('keyword');
      const test = condition();
      parser.skip(';');
      parser.eat('keyword', token.value === 'if' ? 'then' : 'do');
      const body = [];
      const closer = token.value === 'if' ? 'fi' : 'done';
      const alternate = token.value === 'if' ? 'else' : null;
      while (!parser.at('keyword', closer) && !(alternate && parser.at('keyword', alternate)) && !parser.at('eof')) body.push(command());
      let elseBody = null;
      if (alternate && parser.skip('keyword', 'else')) {
        elseBody = [];
        while (!parser.at('keyword', closer) && !parser.at('eof')) elseBody.push(command());
      }
      const end = parser.eat('keyword', closer).end;
      return {
        kind: token.value,
        test,
        then: {kind: 'block', statements: body, start: token.start, end},
        else: elseBody ? {kind: 'block', statements: elseBody, start: token.start, end} : null,
        body: {kind: 'block', statements: body, start: token.start, end},
        start: token.start,
        end,
      };
    }
    if (parser.at('ident') && parser.tokens[parser.i + 1]?.kind === '=') {
      const name = parser.eat('ident');
      parser.eat('=');
      const value = word();
      parser.skip(';');
      return {kind: 'declaration', type: 'string', name: name.value, value: {kind: 'number', value: Number(value.text), text: value.text, start: value.start, end: value.end}, start: name.start, end: value.end};
    }
    if (parser.at('ident') || parser.at('keyword')) {
      return {status: 'UNSUPPORTED', message: 'External commands are not executed', at: parser.peek().start};
    }
    throw Object.assign(new Error('Command is outside the bounded subset'), {at: parser.peek().start});
  }
  try {
    const statements = [];
    while (!parser.at('eof')) {
      const item = command();
      if (item.status) return item;
      statements.push(item);
    }
    return {
      status: 'PARSED',
      functions: [{name: 'script', returnType: 'void', params: [], body: {kind: 'block', statements, start: 0, end: source.length}, start: 0, end: source.length}],
    };
  } catch (error) {
    return {status: 'SYNTAX_ERROR', message: error.message, at: error.at ?? 0};
  }
}

function controlFlowOf(functions) {
  const successors = [];
  const nodes = [];
  let serial = 0;
  let cleared = false;
  function lower(statement, loops) {
    const id = 's' + (serial++);
    nodes.push({id, kind: statement.kind, startByte: statement.start, endByte: statement.end});
    if (statement.kind === 'block') {
      let incoming = [id];
      statement.statements.forEach(child => {
        const flow = lower(child, loops);
        incoming.forEach(from => successors.push({from, to: flow.entry, edge: from === id ? 'ENTER' : 'NEXT'}));
        incoming = flow.exits;
      });
      return {entry: id, exits: statement.statements.length ? incoming : [id]};
    }
    if (statement.kind === 'if') {
      const thenFlow = lower(statement.then, loops);
      successors.push({from: id, to: thenFlow.entry, edge: 'THEN'});
      const exits = [...thenFlow.exits];
      if (statement.else) {
        const elseFlow = lower(statement.else, loops);
        successors.push({from: id, to: elseFlow.entry, edge: 'ELSE'});
        exits.push(...elseFlow.exits);
      } else exits.push(id);
      return {entry: id, exits};
    }
    if (statement.kind === 'while') {
      const body = lower(statement.body, [...loops, id]);
      successors.push({from: id, to: body.entry, edge: 'WHILE_BODY'});
      body.exits.forEach(from => successors.push({from, to: id, edge: 'NEXT'}));
      return {entry: id, exits: [id]};
    }
    if (statement.kind === 'break' || statement.kind === 'continue') {
      const target = loops.at(-1);
      if (!target) { cleared = true; return {entry: id, exits: []}; }
      successors.push({from: id, to: target, edge: statement.kind === 'break' ? 'BREAK' : 'CONTINUE'});
      return {entry: id, exits: []};
    }
    if (statement.kind === 'return') return {entry: id, exits: []};
    return {entry: id, exits: [id]};
  }
  functions.forEach(fn => lower(fn.body, []));
  if (cleared) return {status: 'CLEARED', successors: [], nodes: []};
  successors.sort((left, right) => left.from.localeCompare(right.from) || left.edge.localeCompare(right.edge) || left.to.localeCompare(right.to));
  return {status: 'RECORDED', successors, nodes};
}

function dataFlowOf(functions) {
  const reads = [];
  let undecided = false;
  function names(expression, scope, at) {
    if (!expression) return;
    if (expression.kind === 'name') {
      const definitions = scope.get(expression.name) ?? [];
      if (!definitions.length) undecided = true;
      reads.push({
        name: expression.name,
        startByte: expression.start,
        endByte: expression.end,
        definitions: definitions.map(item => ({...item})),
        unique: definitions.length === 1,
      });
      return;
    }
    if (expression.kind === 'unary') return names(expression.argument, scope, at);
    if (expression.kind === 'binary') {
      names(expression.left, scope, at);
      names(expression.right, scope, at);
      return;
    }
    if (expression.kind === 'call') undecided = true;
  }
  function clone(scope) { return new Map([...scope].map(([key, value]) => [key, [...value]])); }
  function merge(scopes) {
    const merged = new Map();
    scopes.forEach(scope => {
      for (const [key, value] of scope) merged.set(key, [...(merged.get(key) ?? []), ...value]);
    });
    for (const [key, value] of merged) {
      const seen = new Set();
      merged.set(key, value.filter(item => seen.has(item.id) ? false : seen.add(item.id)));
    }
    return merged;
  }
  function define(scope, name, id) {
    scope.set(name, [{id, kind: 'SYNTACTIC'}]);
  }
  function walk(statement, scope, loops) {
    if (statement.kind === 'block') {
      statement.statements.forEach(child => { scope = walk(child, scope, loops); });
      return scope;
    }
    if (statement.kind === 'declaration') {
      if (statement.value && statement.value.text === undefined) names(statement.value, scope);
      define(scope, statement.name, 'd:' + statement.start);
      return scope;
    }
    if (statement.kind === 'assignment') {
      names(statement.value, scope);
      define(scope, statement.name, 'a:' + statement.start);
      return scope;
    }
    if (statement.kind === 'expression' || statement.kind === 'return') {
      names(statement.value, scope);
      return scope;
    }
    if (statement.kind === 'if') {
      names(statement.test, scope);
      const left = walk(statement.then, clone(scope), loops);
      const right = statement.else ? walk(statement.else, clone(scope), loops) : clone(scope);
      return merge([left, right]);
    }
    if (statement.kind === 'while') {
      let current = scope;
      for (let round = 0; round < 4; round += 1) {
        names(statement.test, current);
        const body = walk(statement.body, clone(current), [...loops, statement]);
        const merged = merge([current, body]);
        if (JSON.stringify([...merged]) === JSON.stringify([...current])) return merged;
        current = merged;
      }
      undecided = true;
      return current;
    }
    return scope;
  }
  functions.forEach(fn => {
    const scope = new Map(fn.params.map(param => [param.name, [{id: 'p:' + param.name, kind: 'PARAMETER'}]]));
    walk(fn.body, scope, []);
  });
  return {
    status: undecided ? 'NOT_DECIDED' : 'SYNTACTIC_MAY_REACHING',
    reads,
  };
}

function symbolsOf(parsed, language) {
  const symbols = [];
  if (parsed.className) symbols.push({kind: 'CLASS', name: parsed.className, language});
  parsed.functions.forEach(fn => {
    symbols.push({
      kind: language === 'shell' ? 'SCRIPT' : 'FUNCTION',
      name: fn.name,
      returnType: fn.returnType,
      startByte: fn.start,
      endByte: fn.end,
      parameters: fn.params.map(param => ({name: param.name, type: param.type})),
    });
    fn.params.forEach(param => symbols.push({kind: 'PARAMETER', name: param.name, type: param.type, function: fn.name, startByte: param.start, endByte: param.end}));
  });
  return symbols;
}

function finish(language, path, source, parsed) {
  if (parsed.status !== 'PARSED') {
    const report = blocked(language, path, source, parsed.status, parsed.message, parsed.at ?? 0);
    if (parsed.dependency) report.dependencies = {status: 'REJECTED_NOT_FOLLOWED', edges: [{status: 'NOT_FOLLOWED', startByte: parsed.at ?? 0}]};
    return report;
  }
  const flow = controlFlowOf(parsed.functions);
  const data = dataFlowOf(parsed.functions);
  return honesty({
    status: 'PARSED',
    language,
    dialect: dialectOf(language),
    sourcePath: path,
    sourceSha256: hash(source),
    sourceBytes: Buffer.byteLength(source),
    diagnostics: [],
    className: parsed.className ?? null,
    symbols: symbolsOf(parsed, language),
    functions: parsed.functions.map(fn => ({
      name: fn.name, returnType: fn.returnType, startByte: fn.start, endByte: fn.end,
      ...(fn.signatureStart === undefined ? {} : {signatureStartByte: fn.signatureStart, signatureEndByte: fn.signatureEnd}),
      parameters: fn.params.map(param => ({name: param.name, type: param.type, startByte: param.start, endByte: param.end})),
    })),
    nodes: flow.nodes,
    controlFlow: {status: flow.status, successors: flow.successors},
    dataFlow: data,
    dependencies: {status: 'NO_EXTERNAL_DEPENDENCY', edges: []},
    completedCapabilities: ['DECLARATIONS', 'SYMBOLS', 'DECLARATION_RANGES', 'CONTROL_FLOW', 'SYNTACTIC_DATA_FLOW'],
    normalized: parsed,
  });
}

export function analyzeSystemsSource(language, source, path) {
  if (!extensions[language]) throw new TypeError('Unregistered systems language');
  if (!relativePath(path)) throw new TypeError('A canonical relative source path is required');
  const text = sourceText(source);
  if (!extensions[language].has(extensionOf(path))) return blocked(language, path, text, 'UNSUPPORTED', 'Extension is outside this language adapter');
  const parsed = language === 'c' ? parseCFamily(text, false)
    : language === 'cpp' ? parseCFamily(text, true)
      : language === 'rust' ? parseRust(text)
        : language === 'java' ? parseJava(text)
          : parseShell(text);
  const report = finish(language, path, text, parsed);
  delete report.normalized;
  report.model = parsed;
  return report;
}

function publicReport(report) {
  const {model, ...visible} = report;
  return visible;
}

export function canonicalSystemsReport(report) {
  if (!report || report.model) return null;
  return report;
}

const fixtures = Object.freeze({
  'c-pick': {
    language: 'c', path: 'pick.c',
    source: 'int pick(int n) {\n  if (n > 0) {\n    return 1;\n  } else {\n    return 0;\n  }\n}\n',
    entry: 'pick', arguments: [2], expected: 1,
  },
  'c-countdown': {
    language: 'c', path: 'countdown.c',
    source: 'int countdown(int n) {\n  int left = n;\n  while (left > 0) {\n    left = left - 1;\n  }\n  return left;\n}\n',
    entry: 'countdown', arguments: [3], expected: 0,
  },
  'c-overflow': {
    language: 'c', path: 'overflow.c',
    source: 'int grow(int n) {\n  return n + n;\n}\n',
    entry: 'grow', arguments: [2000000000], expected: null,
  },
  'c-spin': {
    language: 'c', path: 'spin.c',
    source: 'int spin(int n) {\n  while (1) {\n    n = n;\n  }\n  return n;\n}\n',
    entry: 'spin', arguments: [1], expected: null,
  },
  'cpp-bool': {
    language: 'cpp', path: 'flag.cpp',
    source: 'bool flag(int n) {\n  if (n > 0) {\n    return true;\n  } else {\n    return false;\n  }\n}\n',
    entry: 'flag', arguments: [0], expected: 0,
  },
  'rust-let': {
    language: 'rust', path: 'add.rs',
    source: 'fn add(left: i32, right: i32) -> i32 {\n  let sum = left + right;\n  sum\n}\n',
    entry: 'add', arguments: [2, 2], expected: 4,
  },
  'java-add': {
    language: 'java', path: 'Sample.java',
    source: 'public class Sample {\n  public static int add(int left, int right) {\n    return left + right;\n  }\n}\n',
    entry: 'add', arguments: [2, 2], expected: 4,
  },
  'shell-count': {
    language: 'shell', path: 'count.sh',
    source: 'count=0\nif [ "$count" = 0 ]; then\n  count=1\nelse\n  count=2\nfi\n',
    entry: 'script', arguments: [], expected: 1, resultName: 'count',
  },
});

function evalExpression(expression, env) {
  if (!expression) return {ok: true, value: 0};
  if (expression.kind === 'number' && expression.text !== undefined) {
    if (!/^(?:0|[1-9][0-9]*)$/.test(expression.text)) return {ok: false, reason: 'NON_INTEGER_TEXT'};
    return evalExpression({kind: 'number', value: Number(expression.text)}, env);
  }
  if (expression.kind === 'number') {
    if (expression.value > INT_MAX || expression.value < INT_MIN) return {ok: false, reason: 'OVERFLOW_NOT_MODELED'};
    return {ok: true, value: expression.value};
  }
  if (expression.kind === 'name') {
    if (!Object.hasOwn(env, expression.name)) return {ok: false, reason: 'UNBOUND'};
    return {ok: true, value: env[expression.name]};
  }
  if (expression.kind === 'unary') {
    const argument = evalExpression(expression.argument, env);
    if (!argument.ok) return argument;
    if (expression.op === '!') return {ok: true, value: argument.value === 0 ? 1 : 0};
    if (expression.op === '-' && argument.value === INT_MIN) return {ok: false, reason: 'OVERFLOW_NOT_MODELED'};
    if (expression.op === '-') return {ok: true, value: -argument.value};
    return {ok: false, reason: 'OPERATOR'};
  }
  if (expression.kind === 'binary') {
    const left = evalExpression(expression.left, env);
    if (!left.ok) return left;
    if ((expression.op === '&&' && left.value === 0) || (expression.op === '||' && left.value !== 0)) {
      return {ok: true, value: left.value === 0 ? 0 : 1};
    }
    const right = evalExpression(expression.right, env);
    if (!right.ok) return right;
    const op = expression.op;
    if (op === '+') {
      const value = left.value + right.value;
      if (value > INT_MAX || value < INT_MIN) return {ok: false, reason: 'OVERFLOW_NOT_MODELED'};
      return {ok: true, value};
    }
    if (op === '-') {
      const value = left.value - right.value;
      if (value > INT_MAX || value < INT_MIN) return {ok: false, reason: 'OVERFLOW_NOT_MODELED'};
      return {ok: true, value};
    }
    if (op === '*') {
      const value = left.value * right.value;
      if (value > INT_MAX || value < INT_MIN) return {ok: false, reason: 'OVERFLOW_NOT_MODELED'};
      return {ok: true, value};
    }
    if (op === '==' || op === '=') return {ok: true, value: left.value === right.value ? 1 : 0};
    if (op === '!=') return {ok: true, value: left.value !== right.value ? 1 : 0};
    if (op === '<') return {ok: true, value: left.value < right.value ? 1 : 0};
    if (op === '>') return {ok: true, value: left.value > right.value ? 1 : 0};
    if (op === '<=') return {ok: true, value: left.value <= right.value ? 1 : 0};
    if (op === '>=') return {ok: true, value: left.value >= right.value ? 1 : 0};
    if (op === '&&') return {ok: true, value: right.value === 0 ? 0 : 1};
    if (op === '||') return {ok: true, value: 1};
    return {ok: false, reason: 'OPERATOR'};
  }
  return {ok: false, reason: 'EXPRESSION'};
}

function runModel(parsed, entry, args) {
  const fn = parsed.functions.find(item => item.name === entry);
  if (!fn || fn.params.length !== args.length || args.some(value => !Number.isSafeInteger(value) || value > INT_MAX || value < INT_MIN)) {
    return {status: 'BLOCKED', reason: 'ENTRY'};
  }
  const env = Object.fromEntries(fn.params.map((param, index) => [param.name, args[index]]));
  let steps = 0;
  function block(statement) {
    for (const child of statement.statements) {
      const result = one(child);
      if (result) return result;
    }
    return null;
  }
  function one(statement) {
    steps += 1;
    if (steps > 1000) return {status: 'BLOCKED', reason: 'STEP_BUDGET'};
    if (statement.kind === 'block') return block(statement);
    if (statement.kind === 'declaration' || statement.kind === 'assignment') {
      const value = evalExpression(statement.value, env);
      if (!value.ok) return {status: 'BLOCKED', reason: value.reason};
      env[statement.name] = value.value;
      return null;
    }
    if (statement.kind === 'expression') return null;
    if (statement.kind === 'return') {
      if (!statement.value && statement.value !== 0) return {status: 'OBSERVED', value: 0, steps};
      const value = evalExpression(statement.value, env);
      if (!value.ok) return {status: 'BLOCKED', reason: value.reason};
      return {status: 'OBSERVED', value: value.value, steps};
    }
    if (statement.kind === 'if') {
      const test = evalExpression(statement.test?.name ? {kind: 'binary', op: '==', left: {kind: 'name', name: statement.test.name}, right: {kind: 'number', value: Number(statement.test.value)}} : statement.test, env);
      if (!test.ok) return {status: 'BLOCKED', reason: test.reason};
      const branch = test.value !== 0 ? statement.then : statement.else;
      return branch ? one(branch) : null;
    }
    if (statement.kind === 'while') {
      while (true) {
        steps += 1;
        if (steps > 1000) return {status: 'BLOCKED', reason: 'STEP_BUDGET'};
        const test = evalExpression(statement.test?.name ? {kind: 'binary', op: '==', left: {kind: 'name', name: statement.test.name}, right: {kind: 'number', value: Number(statement.test.value)}} : statement.test, env);
        if (!test.ok) return {status: 'BLOCKED', reason: test.reason};
        if (test.value === 0) return null;
        const body = one(statement.body);
        if (body?.status === 'OBSERVED' && body.control === 'BREAK') continue;
        if (body) return body;
      }
    }
    if (statement.kind === 'break') return {status: 'OBSERVED', control: 'BREAK'};
    if (statement.kind === 'continue') return {status: 'OBSERVED', control: 'CONTINUE'};
    return {status: 'BLOCKED', reason: 'STATEMENT'};
  }
  const result = one(fn.body);
  if (!result) return {status: 'BLOCKED', reason: 'NO_RESULT', steps};
  if (result.control) return {status: 'BLOCKED', reason: 'CONTROL', steps};
  return {...result, nativeExecution: 'NOT_PERFORMED', steps};
}

export function executeRegisteredModel(fixtureId) {
  const fixture = fixtures[fixtureId];
  if (!fixture || !Object.hasOwn(fixtures, fixtureId)) throw new TypeError('Unregistered bounded fixture');
  const report = analyzeSystemsSource(fixture.language, fixture.source, fixture.path);
  if (report.status !== 'PARSED') {
    return honesty({fixtureId, status: 'BLOCKED', reason: 'FIXTURE_NOT_PARSED', observed: null, nativeExecution: 'NOT_PERFORMED', executedCustomerSource: false, model: 'BOUNDED_SUBSET_NOT_NATIVE'});
  }
  if (fixture.resultName) {
    const envResult = shellResult(report.model, fixture.resultName);
    return honesty({
      fixtureId,
      status: envResult.status,
      reason: envResult.reason ?? null,
      observed: envResult.observed ?? null,
      expected: fixture.expected,
      matched: envResult.observed === fixture.expected,
      steps: envResult.steps ?? null,
      nativeExecution: 'NOT_PERFORMED',
      executedCustomerSource: false,
      model: 'BOUNDED_SUBSET_NOT_NATIVE',
    });
  }
  const result = runModel(report.model, fixture.entry, fixture.arguments);
  return honesty({
    fixtureId,
    status: result.status,
    reason: result.reason ?? null,
    observed: result.status === 'OBSERVED' ? result.value : null,
    expected: fixture.expected,
    matched: result.status === 'OBSERVED' && result.value === fixture.expected,
    steps: result.steps ?? null,
    nativeExecution: 'NOT_PERFORMED',
    executedCustomerSource: false,
    model: 'BOUNDED_SUBSET_NOT_NATIVE',
  });
}

function shellResult(parsed, name) {
  const fn = parsed.functions[0];
  const env = {};
  let steps = 0;
  function wordValue(value) {
    if (value?.text !== undefined) {
      if (!/^(?:0|[1-9][0-9]*)$/.test(value.text)) return {ok: false, reason: 'NON_INTEGER_TEXT'};
      return {ok: true, value: Number(value.text)};
    }
    return evalExpression(value, env);
  }
  function one(statement) {
    steps += 1;
    if (steps > 1000) return {status: 'BLOCKED', reason: 'STEP_BUDGET'};
    if (statement.kind === 'block') {
      for (const child of statement.statements) {
        const result = one(child);
        if (result) return result;
      }
      return null;
    }
    if (statement.kind === 'declaration') {
      const value = wordValue(statement.value);
      if (!value.ok) return {status: 'BLOCKED', reason: value.reason};
      env[statement.name] = value.value;
      return null;
    }
    if (statement.kind === 'if' || statement.kind === 'while') {
      const runBody = () => one(statement.kind === 'while' ? statement.body : statement.then);
      const test = () => {
        if (!Object.hasOwn(env, statement.test.name)) return {ok: false, reason: 'UNBOUND'};
        return {ok: true, value: String(env[statement.test.name]) === statement.test.value ? 1 : 0};
      };
      if (statement.kind === 'if') {
        const check = test();
        if (!check.ok) return {status: 'BLOCKED', reason: check.reason};
        return one(check.value ? statement.then : statement.else);
      }
      while (true) {
        steps += 1;
        if (steps > 1000) return {status: 'BLOCKED', reason: 'STEP_BUDGET'};
        const check = test();
        if (!check.ok) return {status: 'BLOCKED', reason: check.reason};
        if (!check.value) return null;
        const body = runBody();
        if (body) return body;
      }
    }
    return {status: 'BLOCKED', reason: 'STATEMENT'};
  }
  const result = one(fn.body);
  if (result?.status === 'BLOCKED') return result;
  if (!Object.hasOwn(env, name)) return {status: 'BLOCKED', reason: 'UNBOUND', steps};
  return {status: 'OBSERVED', observed: env[name], steps};
}

export function systemsLanguageCatalogProfiles() {
  const languages = [
    ['c', 'c-bounded-subset', 'Independent bounded C subset. GCC syntax-only observation is separate and is not native execution.'],
    ['cpp', 'cpp-bounded-subset', 'Independent bounded C++ subset. g++ syntax-only observation is separate and is not native execution.'],
    ['rust', 'rust-bounded-subset', 'Independent bounded Rust subset with exact function signature byte ranges. rustc metadata emission is separate and is not native execution.'],
    ['java', 'java-bounded-subset', 'Independent bounded Java subset. javac class output is discarded and is not executed.'],
    ['shell', 'shell-bounded-subset', 'Independent bounded shell subset. External commands, substitutions and redirections are refused. The shell is not started.'],
  ];
  const profiles = {};
  for (const [language, id, limitation] of languages) {
    const base = {
      qualification: 'PARTIAL',
      runStatus: 'NOT_EXECUTED',
      scope: 'SINGLE_FILE',
      limitations: [
        limitation,
        'Language version stays NOT_DETERMINED',
        'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
        'Not fixture-qualified and not a QEMU guest',
        'External dependencies are rejected and not followed',
        'Reaching definitions stay NOT_DECIDED',
      ],
      profiles: [{
        id,
        qualification: 'PARTIAL',
        platform: 'engineering',
        toolchains: ['TestLab bounded frontend'],
        limitations: ['Not fixture-qualified', 'Not a QEMU guest', 'Catalog semanticAnalysis stays NOT_IMPLEMENTED'],
        evidence: {
          independentQualification: 'NOT_QUALIFIED',
          fixtures: ['backend/test/systems-language-frontends.test.js'],
        },
      }],
    };
    profiles[language] = {
      parsing: {
        ...base,
        capabilities: ['DECLARATIONS', 'SYMBOLS', 'DECLARATION_RANGES'],
        profiles: [{...base.profiles[0], id: id + '-syntax'}],
      },
      controlFlow: {
        ...base,
        profiles: [{...base.profiles[0], id: id + '-control-flow'}],
      },
      dataFlow: {
        ...base,
        profiles: [{...base.profiles[0], id: id + '-syntactic-data-flow'}],
      },
      dependencies: {
        ...base,
        profiles: [{...base.profiles[0], id: id + '-dependencies'}],
      },
      bindings: {
        ...base,
        limitations: [
          ...base.limitations,
          'A unique syntactic definition is a recorded candidate inside one function, not a resolved binding',
        ],
        profiles: [{...base.profiles[0], id: id + '-intra-file-bindings'}],
      },
    };
  }
  return profiles;
}

export function systemsSampleObservation(language, source, path) {
  const report = analyzeSystemsSource(language, source, path);
  return publicReport(report);
}
