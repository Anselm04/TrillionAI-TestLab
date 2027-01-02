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
    throw new TypeError('Script source must be bounded ASCII');
  }
  if ([...source].some(char => char.charCodeAt(0) > 126)) throw new TypeError('Script source must be bounded ASCII');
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

function dialectOf(language) {
  return {php: 'bounded-php-subset-1', ruby: 'bounded-ruby-subset-1', lua: 'bounded-lua-subset-1'}[language];
}

const extensions = {
  php: new Set(['.php', '.phtml']),
  ruby: new Set(['.rb']),
  lua: new Set(['.lua']),
};

function blocked(language, path, source, status, message, at = 0, dependency = false) {
  const report = honesty({
    status,
    language,
    dialect: dialectOf(language),
    sourcePath: path,
    sourceSha256: hash(source),
    sourceBytes: Buffer.byteLength(source),
    diagnostics: [{severity: 'error', message, startByte: at, endByte: at}],
    symbols: [],
    functions: [],
    nodes: [],
    controlFlow: {status: 'NOT_RECORDED', successors: []},
    dataFlow: {status: 'NOT_RECORDED', reads: []},
    dependencies: dependency
      ? {status: 'REJECTED_NOT_FOLLOWED', edges: [{status: 'NOT_FOLLOWED', startByte: at}]}
      : {status: 'NOT_FOLLOWED', edges: []},
    completedCapabilities: [],
  });
  return report;
}

class Parser {
  constructor(tokens) {
    this.tokens = tokens;
    this.i = 0;
    this.last = tokens[0];
  }

  peek() { return this.tokens[this.i]; }

  at(kind, value) {
    const token = this.peek();
    return token.kind === kind && (value === undefined || token.value === value);
  }

  eat(kind, value) {
    if (!this.at(kind, value)) {
      throw Object.assign(new Error(`Expected ${value || kind}`), {at: this.peek().start});
    }
    this.last = this.tokens[this.i];
    this.i += 1;
    return this.last;
  }
}

function lex(source, spec) {
  const tokens = [];
  let i = spec.start ?? 0;
  const push = (kind, value, start, message) => tokens.push({kind, value, start, end: i, message});
  while (i < source.length) {
    const char = source[i];
    if (char === ' ' || char === '\t' || char === '\r' || char === '\n') { i += 1; continue; }
    if (spec.lineComment && source.startsWith(spec.lineComment, i)) {
      if (spec.longComment && source.startsWith(spec.longComment, i)) {
        return {error: {message: 'Long comment is outside the bounded subset', at: i, unsupported: true}};
      }
      while (i < source.length && source[i] !== '\n') i += 1;
      continue;
    }
    if (spec.hashComment && char === '#') {
      while (i < source.length && source[i] !== '\n') i += 1;
      continue;
    }
    if (spec.blockComment && source.startsWith(spec.blockComment[0], i)) {
      const start = i;
      i += spec.blockComment[0].length;
      while (i < source.length && !source.startsWith(spec.blockComment[1], i)) i += 1;
      if (i >= source.length) return {error: {message: 'Unterminated comment', at: start}};
      i += spec.blockComment[1].length;
      continue;
    }
    const start = i;
    const rejectedSequence = spec.rejectedSequences.find(item => source.startsWith(item, i));
    if (rejectedSequence) {
      i += rejectedSequence.length;
      push('rejected', rejectedSequence, start, 'Sequence is not followed');
      continue;
    }
    const unsupportedSequence = spec.unsupportedSequences.find(item => source.startsWith(item, i));
    if (unsupportedSequence) {
      i += unsupportedSequence.length;
      push('unsupported', unsupportedSequence, start, 'Sequence is outside the bounded subset');
      continue;
    }
    if (/[A-Za-z_]/.test(char)) {
      i += 1;
      while (i < source.length && /[A-Za-z0-9_]/.test(source[i])) i += 1;
      const value = source.slice(start, i);
      if (spec.rejectedWords.has(value)) push('rejected', value, start, 'Dependency is not followed');
      else if (spec.unsupportedWords.has(value)) push('unsupported', value, start, 'Word is outside the bounded subset');
      else if (spec.keywords.has(value)) push('keyword', value, start);
      else push('ident', value, start);
      continue;
    }
    if (char === '$' && spec.dollarNames) {
      i += 1;
      if (!/[A-Za-z_]/.test(source[i] || '')) return {error: {message: 'Invalid variable', at: start}};
      while (i < source.length && /[A-Za-z0-9_]/.test(source[i])) i += 1;
      push('ident', source.slice(start, i), start);
      continue;
    }
    if (/[0-9]/.test(char)) {
      i += 1;
      while (i < source.length && /[0-9]/.test(source[i])) i += 1;
      if (i < source.length && /[A-Za-z_]/.test(source[i])) return {error: {message: 'Invalid number', at: start}};
      const value = source.slice(start, i);
      if (!/^(?:0|[1-9][0-9]*)$/.test(value) || !Number.isSafeInteger(Number(value))) {
        return {error: {message: 'Invalid number', at: start}};
      }
      push('number', value, start);
      continue;
    }
    const op = spec.operators.find(item => source.startsWith(item, i));
    if (op) {
      i += op.length;
      push('op', op, start);
      continue;
    }
    if (spec.rejectedChars.has(char)) {
      i += 1;
      push('rejected', char, start, 'Character is not interpreted or followed');
      continue;
    }
    return {error: {message: 'Character is outside the bounded subset', at: start}};
  }
  tokens.push({kind: 'eof', value: '', start: source.length, end: source.length});
  return {tokens};
}

function preflight(tokens) {
  const rejected = tokens.find(token => token.kind === 'rejected');
  if (rejected) return {status: 'REJECTED', message: rejected.message, at: rejected.start, dependency: true};
  const unsupported = tokens.find(token => token.kind === 'unsupported');
  if (unsupported) return {status: 'UNSUPPORTED', message: unsupported.message, at: unsupported.start};
  return null;
}

function parseExpression(parser, spec) {
  function primary() {
    if (parser.at('number')) {
      const token = parser.eat('number');
      return {kind: 'number', value: Number(token.value), start: token.start, end: token.end};
    }
    if (parser.at('ident')) {
      const token = parser.eat('ident');
      return {kind: 'name', name: token.value, start: token.start, end: token.end};
    }
    if (parser.at('op', '(')) {
      parser.eat('op', '(');
      const inner = or();
      parser.eat('op', ')');
      return inner;
    }
    throw Object.assign(new Error('Expression is outside the bounded subset'), {at: parser.peek().start});
  }
  function unary() {
    if (parser.at(spec.notKind, spec.not) || parser.at('op', '-')) {
      const token = parser.eat(parser.peek().kind);
      const argument = unary();
      return {kind: 'unary', op: token.value === spec.not ? '!' : token.value, argument, start: token.start, end: argument.end};
    }
    return primary();
  }
  function mul() {
    let left = unary();
    while (parser.at('op', '*')) {
      parser.eat('op', '*');
      const right = unary();
      left = {kind: 'binary', op: '*', left, right, start: left.start, end: right.end};
    }
    return left;
  }
  function add() {
    let left = mul();
    while (parser.at('op', '+') || parser.at('op', '-')) {
      const token = parser.eat('op');
      const right = mul();
      left = {kind: 'binary', op: token.value, left, right, start: left.start, end: right.end};
    }
    return left;
  }
  function rel() {
    let left = add();
    while (parser.at('op') && spec.relations.has(parser.peek().value)) {
      const token = parser.eat('op');
      const right = add();
      left = {kind: 'binary', op: token.value === spec.notEqual ? '!=' : token.value, left, right, start: left.start, end: right.end};
    }
    return left;
  }
  function and() {
    let left = rel();
    while (parser.at(spec.andKind, spec.logicAnd)) {
      parser.eat(spec.andKind, spec.logicAnd);
      const right = rel();
      left = {kind: 'binary', op: '&&', left, right, start: left.start, end: right.end};
    }
    return left;
  }
  function or() {
    let left = and();
    while (parser.at(spec.orKind, spec.logicOr)) {
      parser.eat(spec.orKind, spec.logicOr);
      const right = and();
      left = {kind: 'binary', op: '||', left, right, start: left.start, end: right.end};
    }
    return left;
  }
  return or();
}

const phpExpr = {
  not: '!', notKind: 'op', notEqual: '!=', relations: new Set(['==', '!=', '<', '>', '<=', '>=']),
  logicAnd: '&&', andKind: 'op', logicOr: '||', orKind: 'op',
};
const rubyExpr = phpExpr;
const luaExpr = {
  not: 'not', notKind: 'keyword', notEqual: '~=', relations: new Set(['==', '~=', '<', '>', '<=', '>=']),
  logicAnd: 'and', andKind: 'keyword', logicOr: 'or', orKind: 'keyword',
};

const phpSpec = {
  keywords: new Set(['function', 'if', 'else', 'elseif', 'while', 'return', 'break', 'continue']),
  rejectedWords: new Set(['include', 'include_once', 'require', 'require_once', 'use', 'namespace', 'eval']),
  unsupportedWords: new Set(['class', 'interface', 'trait', 'echo', 'print', 'foreach', 'for', 'switch', 'try', 'catch', 'finally', 'new', 'global', 'static', 'const', 'public', 'private', 'protected', 'array', 'fn', 'match', 'declare', 'goto', 'throw', 'clone', 'instanceof', 'yield', 'abstract', 'final', 'var', 'exit', 'die', 'isset', 'empty']),
  rejectedSequences: ['?>', '<?', '->', '::'],
  unsupportedSequences: ['===', '!==', '++', '--', '+=', '-=', '*=', '=>', '??'],
  operators: ['&&', '||', '==', '!=', '<=', '>=', '+', '-', '*', '!', '=', '(', ')', '{', '}', ',', ';', '<', '>'],
  rejectedChars: new Set(['\\', '`', '\'', '"', '&', '|', '@', '%', '/', '[', ']', '.', '?', ':']),
  dollarNames: true,
  lineComment: '//',
  hashComment: true,
  blockComment: ['/*', '*/'],
  longComment: null,
};

const rubySpec = {
  keywords: new Set(['def', 'end', 'if', 'else', 'elsif', 'while', 'return', 'break', 'next']),
  rejectedWords: new Set(['require', 'require_relative', 'load', 'eval', 'system', 'exec', 'autoload', 'gem']),
  unsupportedWords: new Set(['class', 'module', 'begin', 'rescue', 'ensure', 'unless', 'until', 'for', 'case', 'when', 'yield', 'alias', 'undef', 'self', 'super', 'retry', 'redo', 'do', 'then', 'defined']),
  rejectedSequences: ['::', '=>'],
  unsupportedSequences: ['===', '!==', '+=', '-=', '*=', '...', '..'],
  operators: ['&&', '||', '==', '!=', '<=', '>=', '+', '-', '*', '!', '=', '(', ')', ',', '<', '>'],
  rejectedChars: new Set(['`', '\'', '"', '@', '$', '%', '&', '|', '/', '[', ']', '{', '}', ':', '?', '\\', ';']),
  dollarNames: false,
  lineComment: null,
  hashComment: true,
  blockComment: null,
  longComment: null,
};

const luaSpec = {
  keywords: new Set(['function', 'end', 'if', 'then', 'else', 'elseif', 'while', 'do', 'return', 'break', 'local', 'and', 'or', 'not']),
  rejectedWords: new Set(['require', 'dofile', 'load', 'loadfile', 'loadstring', 'module']),
  unsupportedWords: new Set(['goto', 'for', 'repeat', 'until', 'in', 'nil', 'true', 'false']),
  rejectedSequences: ['::'],
  unsupportedSequences: ['...', '..'],
  operators: ['~=', '==', '<=', '>=', '+', '-', '*', '(', ')', ',', '<', '>', '='],
  rejectedChars: new Set(['`', '\'', '"', '.', ':', '@', '$', '%', '&', '|', '/', '[', ']', '{', '}', '\\', '?', '#', ';']),
  dollarNames: false,
  lineComment: '--',
  hashComment: false,
  blockComment: null,
  longComment: '--[[',
};

function parameter(token, variable) {
  if (variable && !token.value.startsWith('$')) {
    throw Object.assign(new Error('Parameter must be a variable'), {at: token.start});
  }
  if (!variable && token.value.startsWith('$')) {
    throw Object.assign(new Error('Parameter is outside the bounded subset'), {at: token.start});
  }
  return {name: token.value, type: 'NOT_DECLARED', start: token.start, end: token.end};
}

function parameterList(parser, variable) {
  const params = [];
  parser.eat('op', '(');
  if (!parser.at('op', ')')) {
    while (true) {
      params.push(parameter(parser.eat('ident'), variable));
      if (parser.at('op', ',')) { parser.eat('op', ','); continue; }
      break;
    }
  }
  parser.eat('op', ')');
  if (new Set(params.map(item => item.name)).size !== params.length) {
    throw Object.assign(new Error('Duplicate parameter'), {at: params[0].start});
  }
  return params;
}

function block(statements, start, end) {
  return {kind: 'block', statements, start, end};
}

function parsePhpStatement(parser) {
  if (parser.at('keyword', 'if')) return parsePhpIf(parser, false);
  if (parser.at('keyword', 'while')) return parsePhpWhile(parser);
  if (parser.at('keyword', 'return')) {
    const token = parser.eat('keyword', 'return');
    const value = parseExpression(parser, phpExpr);
    const end = parser.eat('op', ';');
    return {kind: 'return', value, start: token.start, end: end.end};
  }
  if (parser.at('keyword', 'break') || parser.at('keyword', 'continue')) {
    const token = parser.eat('keyword');
    const end = parser.eat('op', ';');
    return {kind: token.value, start: token.start, end: end.end};
  }
  if (parser.at('ident')) {
    const name = parser.eat('ident');
    if (!name.value.startsWith('$')) throw Object.assign(new Error('Assignment target must be a variable'), {at: name.start});
    parser.eat('op', '=');
    const value = parseExpression(parser, phpExpr);
    const end = parser.eat('op', ';');
    return {kind: 'assignment', name: name.value, value, start: name.start, end: end.end};
  }
  throw Object.assign(new Error('Statement is outside the bounded subset'), {at: parser.peek().start});
}

function parsePhpBlock(parser) {
  const open = parser.eat('op', '{');
  const statements = [];
  while (!parser.at('op', '}')) {
    if (parser.at('eof')) throw Object.assign(new Error('Unterminated block'), {at: open.start});
    statements.push(parsePhpStatement(parser));
  }
  const close = parser.eat('op', '}');
  return block(statements, open.start, close.end);
}

function parsePhpIf(parser, fromElseIf) {
  const token = fromElseIf ? parser.eat('keyword', 'elseif') : parser.eat('keyword', 'if');
  parser.eat('op', '(');
  const test = parseExpression(parser, phpExpr);
  parser.eat('op', ')');
  const then = parsePhpBlock(parser);
  let elseNode = null;
  if (parser.at('keyword', 'elseif')) elseNode = parsePhpIf(parser, true);
  else if (parser.at('keyword', 'else')) {
    parser.eat('keyword', 'else');
    elseNode = parser.at('keyword', 'if') ? parsePhpIf(parser, false) : parsePhpBlock(parser);
  }
  return {kind: 'if', test, then, else: elseNode, start: token.start, end: (elseNode ?? then).end};
}

function parsePhpWhile(parser) {
  const token = parser.eat('keyword', 'while');
  parser.eat('op', '(');
  const test = parseExpression(parser, phpExpr);
  parser.eat('op', ')');
  const body = parsePhpBlock(parser);
  return {kind: 'while', test, body, start: token.start, end: body.end};
}

function parsePhp(source) {
  const open = /^(?:[ \t\r\n]*)<\?php(?![A-Za-z0-9_])/.exec(source);
  if (!open) {
    const short = source.indexOf('<?');
    if (short >= 0) return {status: 'SYNTAX_ERROR', message: 'Short open tag is outside the bounded subset', at: short};
    return {status: 'SYNTAX_ERROR', message: 'PHP subset requires a <?php opening tag', at: 0};
  }
  const lexed = lex(source, {...phpSpec, start: open[0].length});
  if (lexed.error) {
    return {status: lexed.error.unsupported ? 'UNSUPPORTED' : 'SYNTAX_ERROR', message: lexed.error.message, at: lexed.error.at};
  }
  const stopped = preflight(lexed.tokens);
  if (stopped) return stopped;
  const parser = new Parser(lexed.tokens);
  const functions = [];
  while (!parser.at('eof')) {
    const start = parser.eat('keyword', 'function');
    const name = parser.eat('ident');
    const params = parameterList(parser, true);
    const body = parsePhpBlock(parser);
    functions.push({name: name.value, returnType: 'NOT_DECLARED', params, body, start: start.start, end: body.end});
  }
  return finishFunctions(functions);
}

function parseRubyStatements(parser, stop) {
  const statements = [];
  while (!parser.at('eof') && !(parser.at('keyword') && stop.has(parser.peek().value))) {
    statements.push(parseRubyStatement(parser));
  }
  return statements;
}

function parseRubyIf(parser) {
  const token = parser.at('keyword', 'elsif') ? parser.eat('keyword', 'elsif') : parser.eat('keyword', 'if');
  const test = parseExpression(parser, rubyExpr);
  const thenStatements = parseRubyStatements(parser, new Set(['else', 'elsif', 'end']));
  let elseNode = null;
  let endByte = thenStatements.at(-1)?.end ?? token.end;
  if (parser.at('keyword', 'elsif')) {
    elseNode = parseRubyIf(parser);
    endByte = elseNode.end;
  } else {
    if (parser.at('keyword', 'else')) {
      const elseToken = parser.eat('keyword', 'else');
      const statements = parseRubyStatements(parser, new Set(['end']));
      elseNode = block(statements, elseToken.start, statements.at(-1)?.end ?? elseToken.end);
    }
    const end = parser.eat('keyword', 'end');
    endByte = end.end;
  }
  return {
    kind: 'if', test,
    then: block(thenStatements, token.start, thenStatements.at(-1)?.end ?? token.end),
    else: elseNode,
    start: token.start,
    end: endByte,
  };
}

function parseRubyStatement(parser) {
  if (parser.at('keyword', 'if')) return parseRubyIf(parser);
  if (parser.at('keyword', 'while')) {
    const token = parser.eat('keyword', 'while');
    const test = parseExpression(parser, rubyExpr);
    const statements = parseRubyStatements(parser, new Set(['end']));
    const end = parser.eat('keyword', 'end');
    return {kind: 'while', test, body: block(statements, token.start, end.end), start: token.start, end: end.end};
  }
  if (parser.at('keyword', 'return')) {
    const token = parser.eat('keyword', 'return');
    const value = parseExpression(parser, rubyExpr);
    return {kind: 'return', value, start: token.start, end: value.end};
  }
  if (parser.at('keyword', 'break') || parser.at('keyword', 'next')) {
    const token = parser.eat('keyword');
    return {kind: token.value === 'next' ? 'next' : 'break', start: token.start, end: token.end};
  }
  if (parser.at('ident')) {
    const name = parser.eat('ident');
    parser.eat('op', '=');
    const value = parseExpression(parser, rubyExpr);
    return {kind: 'assignment', name: name.value, value, start: name.start, end: value.end};
  }
  throw Object.assign(new Error('Statement is outside the bounded subset'), {at: parser.peek().start});
}

function parseRuby(source) {
  const lexed = lex(source, rubySpec);
  if (lexed.error) return {status: lexed.error.unsupported ? 'UNSUPPORTED' : 'SYNTAX_ERROR', message: lexed.error.message, at: lexed.error.at};
  const stopped = preflight(lexed.tokens);
  if (stopped) return stopped;
  const parser = new Parser(lexed.tokens);
  const functions = [];
  while (!parser.at('eof')) {
    const start = parser.eat('keyword', 'def');
    const name = parser.eat('ident');
    const params = parser.at('op', '(') ? parameterList(parser, false) : [];
    const statements = parseRubyStatements(parser, new Set(['end']));
    const end = parser.eat('keyword', 'end');
    functions.push({
      name: name.value, returnType: 'NOT_DECLARED', params,
      body: block(statements, start.start, end.end), start: start.start, end: end.end,
    });
  }
  return finishFunctions(functions);
}

function parseLuaStatements(parser, stop) {
  const statements = [];
  while (!parser.at('eof') && !(parser.at('keyword') && stop.has(parser.peek().value))) {
    const statement = parseLuaStatement(parser);
    statements.push(statement);
    if ((statement.kind === 'return' || statement.kind === 'break') &&
        !(parser.at('keyword') && stop.has(parser.peek().value)) && !parser.at('eof')) {
      throw Object.assign(new Error('return or break must end the block'), {at: parser.peek().start});
    }
  }
  return statements;
}

function parseLuaIf(parser) {
  const token = parser.at('keyword', 'elseif') ? parser.eat('keyword', 'elseif') : parser.eat('keyword', 'if');
  const test = parseExpression(parser, luaExpr);
  parser.eat('keyword', 'then');
  const thenStatements = parseLuaStatements(parser, new Set(['else', 'elseif', 'end']));
  let elseNode = null;
  if (parser.at('keyword', 'elseif')) {
    elseNode = parseLuaIf(parser);
    return {
      kind: 'if', test,
      then: block(thenStatements, token.start, thenStatements.at(-1)?.end ?? token.end),
      else: elseNode, start: token.start, end: elseNode.end,
    };
  }
  if (parser.at('keyword', 'else')) {
    const elseToken = parser.eat('keyword', 'else');
    const statements = parseLuaStatements(parser, new Set(['end']));
    elseNode = block(statements, elseToken.start, parser.peek().start);
  }
  const end = parser.eat('keyword', 'end');
  return {
    kind: 'if', test,
    then: block(thenStatements, token.start, thenStatements.at(-1)?.end ?? token.end),
    else: elseNode, start: token.start, end: end.end,
  };
}

function parseLuaStatement(parser) {
  if (parser.at('keyword', 'if')) return parseLuaIf(parser);
  if (parser.at('keyword', 'while')) {
    const token = parser.eat('keyword', 'while');
    const test = parseExpression(parser, luaExpr);
    parser.eat('keyword', 'do');
    const statements = parseLuaStatements(parser, new Set(['end']));
    const end = parser.eat('keyword', 'end');
    return {kind: 'while', test, body: block(statements, token.start, end.end), start: token.start, end: end.end};
  }
  if (parser.at('keyword', 'return')) {
    const token = parser.eat('keyword', 'return');
    const value = parseExpression(parser, luaExpr);
    return {kind: 'return', value, start: token.start, end: value.end};
  }
  if (parser.at('keyword', 'break')) {
    const token = parser.eat('keyword', 'break');
    return {kind: 'break', start: token.start, end: token.end};
  }
  if (parser.at('keyword', 'local')) {
    const token = parser.eat('keyword', 'local');
    if (parser.at('keyword', 'function')) throw Object.assign(new Error('Nested functions are outside the bounded subset'), {at: token.start});
    const name = parser.eat('ident');
    parser.eat('op', '=');
    const value = parseExpression(parser, luaExpr);
    return {kind: 'declaration', name: name.value, value, start: token.start, end: value.end};
  }
  if (parser.at('ident')) {
    const name = parser.eat('ident');
    parser.eat('op', '=');
    const value = parseExpression(parser, luaExpr);
    return {kind: 'assignment', name: name.value, value, start: name.start, end: value.end};
  }
  throw Object.assign(new Error('Statement is outside the bounded subset'), {at: parser.peek().start});
}

function parseLua(source) {
  const lexed = lex(source, luaSpec);
  if (lexed.error) return {status: lexed.error.unsupported ? 'UNSUPPORTED' : 'SYNTAX_ERROR', message: lexed.error.message, at: lexed.error.at};
  const stopped = preflight(lexed.tokens);
  if (stopped) return stopped;
  const parser = new Parser(lexed.tokens);
  const functions = [];
  while (!parser.at('eof')) {
    const local = parser.at('keyword', 'local');
    const start = local ? parser.eat('keyword', 'local') : parser.eat('keyword', 'function');
    if (local) parser.eat('keyword', 'function');
    const name = parser.eat('ident');
    const params = parameterList(parser, false);
    const statements = parseLuaStatements(parser, new Set(['end']));
    const end = parser.eat('keyword', 'end');
    functions.push({
      name: name.value, returnType: 'NOT_DECLARED', params,
      body: block(statements, start.start, end.end), start: start.start, end: end.end,
    });
  }
  return finishFunctions(functions);
}

function finishFunctions(functions) {
  if (!functions.length) return {status: 'SYNTAX_ERROR', message: 'A function declaration is required', at: 0};
  if (new Set(functions.map(fn => fn.name)).size !== functions.length) {
    return {status: 'SYNTAX_ERROR', message: 'Duplicate function', at: functions[1].start};
  }
  return {status: 'PARSED', functions};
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
    if (statement.kind === 'break' || statement.kind === 'continue' || statement.kind === 'next') {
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
  function collectDefs(statement, defs) {
    if (!statement) return;
    if (statement.kind === 'block') statement.statements.forEach(child => collectDefs(child, defs));
    if (statement.kind === 'declaration' || statement.kind === 'assignment') {
      const list = defs.get(statement.name) ?? [];
      list.push({id: statement.kind[0] + ':' + statement.start, kind: 'SYNTACTIC'});
      defs.set(statement.name, list);
    }
    if (statement.kind === 'if') { collectDefs(statement.then, defs); collectDefs(statement.else, defs); }
    if (statement.kind === 'while') collectDefs(statement.body, defs);
  }
  function names(expression, defs) {
    if (!expression) return;
    if (expression.kind === 'name') {
      const definitions = defs.get(expression.name) ?? [];
      reads.push({
        name: expression.name, startByte: expression.start, endByte: expression.end,
        definitions: definitions.map(item => ({...item})), unique: definitions.length === 1,
      });
      return;
    }
    if (expression.kind === 'unary') names(expression.argument, defs);
    if (expression.kind === 'binary') { names(expression.left, defs); names(expression.right, defs); }
  }
  function walk(statement, defs) {
    if (!statement) return;
    if (statement.kind === 'block') return statement.statements.forEach(child => walk(child, defs));
    if (statement.kind === 'declaration' || statement.kind === 'assignment' || statement.kind === 'return') names(statement.value, defs);
    if (statement.kind === 'if') { names(statement.test, defs); walk(statement.then, defs); walk(statement.else, defs); }
    if (statement.kind === 'while') { names(statement.test, defs); walk(statement.body, defs); }
  }
  functions.forEach(fn => {
    const defs = new Map(fn.params.map(param => [param.name, [{id: 'p:' + param.name, kind: 'PARAMETER'}]]));
    collectDefs(fn.body, defs);
    walk(fn.body, defs);
  });
  return {status: reads.some(read => read.definitions.length === 0) ? 'NOT_DECIDED' : 'SYNTACTIC_MAY_REACHING', reads};
}

function symbolsOf(parsed) {
  const symbols = [];
  function locals(statement, fnName) {
    if (!statement) return;
    if (statement.kind === 'block') statement.statements.forEach(child => locals(child, fnName));
    if (statement.kind === 'declaration' || statement.kind === 'assignment') {
      symbols.push({
        kind: statement.kind === 'declaration' ? 'LOCAL' : 'ASSIGNMENT',
        name: statement.name, function: fnName, startByte: statement.start, endByte: statement.end,
      });
    }
    if (statement.kind === 'if') { locals(statement.then, fnName); locals(statement.else, fnName); }
    if (statement.kind === 'while') locals(statement.body, fnName);
  }
  parsed.functions.forEach(fn => {
    symbols.push({
      kind: 'FUNCTION', name: fn.name, returnType: fn.returnType, startByte: fn.start, endByte: fn.end,
      parameters: fn.params.map(param => ({name: param.name, type: param.type})),
    });
    fn.params.forEach(param => symbols.push({
      kind: 'PARAMETER', name: param.name, type: param.type, function: fn.name, startByte: param.start, endByte: param.end,
    }));
    locals(fn.body, fn.name);
  });
  return symbols;
}

function finish(language, path, source, parsed) {
  if (parsed.status !== 'PARSED') return blocked(language, path, source, parsed.status, parsed.message, parsed.at ?? 0, parsed.dependency);
  const flow = controlFlowOf(parsed.functions);
  return honesty({
    status: 'PARSED',
    language,
    dialect: dialectOf(language),
    sourcePath: path,
    sourceSha256: hash(source),
    sourceBytes: Buffer.byteLength(source),
    diagnostics: [],
    symbols: symbolsOf(parsed),
    functions: parsed.functions.map(fn => ({
      name: fn.name, returnType: fn.returnType, startByte: fn.start, endByte: fn.end,
      parameters: fn.params.map(param => ({name: param.name, type: param.type, startByte: param.start, endByte: param.end})),
    })),
    nodes: flow.nodes,
    controlFlow: {status: flow.status, successors: flow.successors},
    dataFlow: dataFlowOf(parsed.functions),
    dependencies: {status: 'NO_EXTERNAL_DEPENDENCY', edges: []},
    completedCapabilities: ['DECLARATIONS', 'SYMBOLS', 'DECLARATION_RANGES', 'CONTROL_FLOW', 'SYNTACTIC_DATA_FLOW'],
    model: parsed,
  });
}

function parseLanguage(language, source) {
  try {
    if (language === 'php') return parsePhp(source);
    if (language === 'ruby') return parseRuby(source);
    return parseLua(source);
  } catch (error) {
    return {status: 'SYNTAX_ERROR', message: error.message, at: error.at ?? 0};
  }
}

export function analyzeScriptSource(language, source, path) {
  if (!extensions[language]) throw new TypeError('Unregistered scripting language');
  if (!relativePath(path)) throw new TypeError('A canonical relative source path is required');
  const text = sourceText(source);
  if (!extensions[language].has(extensionOf(path))) return blocked(language, path, text, 'UNSUPPORTED', 'Extension is outside this language adapter');
  return finish(language, path, text, parseLanguage(language, text));
}

function publicReport(report) {
  const {model, ...visible} = report;
  return visible;
}

export function canonicalScriptReport(report) {
  if (!report || report.model) return null;
  return report;
}

export function scriptingSampleObservation(language, source, path) {
  return publicReport(analyzeScriptSource(language, source, path));
}

const fixtures = Object.freeze({
  'php-add': {
    language: 'php', path: 'add.php',
    source: '<?php\nfunction add($left, $right) {\n  return $left + $right;\n}\n',
    entry: 'add', arguments: [2, 2], expected: 4,
  },
  'php-down': {
    language: 'php', path: 'down.php',
    source: '<?php\nfunction down($n) {\n  $left = $n;\n  while ($left > 0) {\n    $left = $left - 1;\n  }\n  return $left;\n}\n',
    entry: 'down', arguments: [3], expected: 0,
  },
  'php-overflow': {
    language: 'php', path: 'overflow.php',
    source: '<?php\nfunction grow($n) {\n  return $n + $n;\n}\n',
    entry: 'grow', arguments: [2000000000], expected: null,
  },
  'php-spin': {
    language: 'php', path: 'spin.php',
    source: '<?php\nfunction spin($n) {\n  while (1) {\n    $n = $n;\n  }\n  return $n;\n}\n',
    entry: 'spin', arguments: [1], expected: null,
  },
  'ruby-pick': {
    language: 'ruby', path: 'pick.rb',
    source: 'def pick(n)\n  if n > 0\n    return 1\n  else\n    return 0\n  end\nend\n',
    entry: 'pick', arguments: [2], expected: 1,
  },
  'lua-add': {
    language: 'lua', path: 'add.lua',
    source: 'function add(left, right)\n  local sum = left + right\n  return sum\nend\n',
    entry: 'add', arguments: [2, 2], expected: 4,
  },
  'php-zero-branch': {language:'php',path:'fixture.php',source:'<?php\nfunction probe($n) { if ($n) { return 1; } else { return 0; } }\n',entry:'probe',arguments:[0],expected:0},
  'ruby-zero-branch': {language:'ruby',path:'fixture.rb',source:'def probe(n)\n  if n\n    return 1\n  else\n    return 0\n  end\nend\n',entry:'probe',arguments:[0],expected:1},
  'lua-zero-branch': {language:'lua',path:'fixture.lua',source:'function probe(n)\n  if n then\n    return 1\n  else\n    return 0\n  end\nend\n',entry:'probe',arguments:[0],expected:1},
  'php-comparison-false': {language:'php',path:'fixture.php',source:'<?php\nfunction probe($n) { if ($n > 0) { return 1; } else { return 0; } }\n',entry:'probe',arguments:[0],expected:0},
  'ruby-comparison-false': {language:'ruby',path:'fixture.rb',source:'def probe(n)\n  if n > 0\n    return 1\n  else\n    return 0\n  end\nend\n',entry:'probe',arguments:[0],expected:0},
  'lua-comparison-false': {language:'lua',path:'fixture.lua',source:'function probe(n)\n  if n > 0 then\n    return 1\n  else\n    return 0\n  end\nend\n',entry:'probe',arguments:[0],expected:0},
  'php-zero-or': {language:'php',path:'fixture.php',source:'<?php\nfunction probe($n) { if ($n || 9) { return 1; } else { return 0; } }\n',entry:'probe',arguments:[0],expected:1},
  'ruby-zero-or': {language:'ruby',path:'fixture.rb',source:'def probe(n)\n  return n || 9\nend\n',entry:'probe',arguments:[0],expected:0},
  'lua-zero-or': {language:'lua',path:'fixture.lua',source:'function probe(n)\n  return n or 9\nend\n',entry:'probe',arguments:[0],expected:0},

});

// In this enrolled scalar model, comparisons produce booleans rather than
// integer 0/1. Ruby and Lua treat every integer (including 0) as truthy;
// PHP treats integer 0 as false. Keep operand type distinct throughout.
function truthy(language, value) { return typeof value === 'boolean' ? value : language === 'php' ? value !== 0 : true; }

function evalExpression(expression, env, language) {
  if (!expression) return {ok: false, reason: 'EXPRESSION'};
  if (expression.kind === 'number') {
    if (expression.value > INT_MAX || expression.value < INT_MIN) return {ok: false, reason: 'OVERFLOW_NOT_MODELED'};
    return {ok: true, value: expression.value};
  }
  if (expression.kind === 'name') {
    if (!Object.hasOwn(env, expression.name)) return {ok: false, reason: 'UNBOUND'};
    return {ok: true, value: env[expression.name]};
  }
  if (expression.kind === 'unary') {
    const argument = evalExpression(expression.argument, env, language);
    if (!argument.ok) return argument;
    if (expression.op === '!') return {ok: true, value: !truthy(language, argument.value)};
    if (expression.op === '-' && typeof argument.value !== 'number') return {ok: false, reason: 'TYPE_NOT_MODELED'};
    if (expression.op === '-' && argument.value === INT_MIN) return {ok: false, reason: 'OVERFLOW_NOT_MODELED'};
    if (expression.op === '-') return {ok: true, value: -argument.value};
    return {ok: false, reason: 'OPERATOR'};
  }
  if (expression.kind === 'binary') {
    const left = evalExpression(expression.left, env, language);
    if (!left.ok) return left;
    const leftTruth = truthy(language, left.value);
    if ((expression.op === '&&' && !leftTruth) || (expression.op === '||' && leftTruth)) {
      return {ok: true, value: language === 'php' ? leftTruth : left.value};
    }
    const right = evalExpression(expression.right, env, language);
    if (!right.ok) return right;
    if (expression.op === '&&' || expression.op === '||') {
      return {ok: true, value: language === 'php' ? truthy(language, right.value) : right.value};
    }
    if (expression.op === '==' || expression.op === '!=') {
      // PHP loose equality on this scalar subset compares booleans by
      // truthiness; Ruby/Lua never equate an integer to a boolean.
      const equal = language === 'php' && (typeof left.value === 'boolean' || typeof right.value === 'boolean')
        ? leftTruth === truthy(language, right.value) : left.value === right.value;
      return {ok: true, value: expression.op === '==' ? equal : !equal};
    }
    if (typeof left.value !== 'number' || typeof right.value !== 'number') return {ok: false, reason: 'TYPE_NOT_MODELED'};
    if (expression.op === '+') {
      const value = left.value + right.value;
      if (value > INT_MAX || value < INT_MIN) return {ok: false, reason: 'OVERFLOW_NOT_MODELED'};
      return {ok: true, value};
    }
    if (expression.op === '-') {
      const value = left.value - right.value;
      if (value > INT_MAX || value < INT_MIN) return {ok: false, reason: 'OVERFLOW_NOT_MODELED'};
      return {ok: true, value};
    }
    if (expression.op === '*') {
      const value = left.value * right.value;
      if (value > INT_MAX || value < INT_MIN) return {ok: false, reason: 'OVERFLOW_NOT_MODELED'};
      return {ok: true, value};
    }
    if (expression.op === '<') return {ok: true, value: left.value < right.value};
    if (expression.op === '>') return {ok: true, value: left.value > right.value};
    if (expression.op === '<=') return {ok: true, value: left.value <= right.value};
    if (expression.op === '>=') return {ok: true, value: left.value >= right.value};
    return {ok: false, reason: 'OPERATOR'};
  }
  return {ok: false, reason: 'EXPRESSION'};
}

function runModel(parsed, entry, args, language) {
  const fn = parsed.functions.find(item => item.name === entry);
  if (!fn || fn.params.length !== args.length || args.some(value => !Number.isSafeInteger(value) || value > INT_MAX || value < INT_MIN)) {
    return {status: 'BLOCKED', reason: 'ENTRY'};
  }
  const env = Object.fromEntries(fn.params.map((param, index) => [param.name, args[index]]));
  let steps = 0;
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
    if (statement.kind === 'declaration' || statement.kind === 'assignment') {
      const value = evalExpression(statement.value, env, language);
      if (!value.ok) return {status: 'BLOCKED', reason: value.reason};
      env[statement.name] = value.value;
      return null;
    }
    if (statement.kind === 'return') {
      const value = evalExpression(statement.value, env, language);
      if (!value.ok) return {status: 'BLOCKED', reason: value.reason};
      return {status: 'OBSERVED', value: value.value, steps};
    }
    if (statement.kind === 'if') {
      const test = evalExpression(statement.test, env, language);
      if (!test.ok) return {status: 'BLOCKED', reason: test.reason};
      const branch = truthy(language, test.value) ? statement.then : statement.else;
      return branch ? one(branch) : null;
    }
    if (statement.kind === 'while') {
      while (true) {
        steps += 1;
        if (steps > 1000) return {status: 'BLOCKED', reason: 'STEP_BUDGET'};
        const test = evalExpression(statement.test, env, language);
        if (!test.ok) return {status: 'BLOCKED', reason: test.reason};
        if (!truthy(language, test.value)) return null;
        const body = one(statement.body);
        if (body?.control === 'BREAK') return null;
        if (body?.control === 'CONTINUE') continue;
        if (body) return body;
      }
    }
    if (statement.kind === 'break') return {status: 'OBSERVED', control: 'BREAK'};
    if (statement.kind === 'continue' || statement.kind === 'next') return {status: 'OBSERVED', control: 'CONTINUE'};
    return {status: 'BLOCKED', reason: 'STATEMENT'};
  }
  const result = one(fn.body);
  if (!result) return {status: 'BLOCKED', reason: 'NO_RESULT', steps};
  if (result.control) return {status: 'BLOCKED', reason: 'CONTROL', steps};
  return {...result, nativeExecution: 'NOT_PERFORMED'};
}

export function executeRegisteredScriptModel(fixtureId) {
  const fixture = fixtures[fixtureId];
  if (!fixture || !Object.hasOwn(fixtures, fixtureId)) throw new TypeError('Unregistered bounded fixture');
  const report = analyzeScriptSource(fixture.language, fixture.source, fixture.path);
  if (report.status !== 'PARSED') {
    return honesty({
      fixtureId, status: 'BLOCKED', reason: 'FIXTURE_NOT_PARSED', observed: null,
      nativeExecution: 'NOT_PERFORMED', executedCustomerSource: false, model: 'BOUNDED_SUBSET_NOT_NATIVE',
    });
  }
  const result = runModel(report.model, fixture.entry, fixture.arguments, fixture.language);
  return honesty({
    fixtureId,
    sourceSha256: report.sourceSha256,
    invocationSha256: hash(fixture.entry + '(' + fixture.arguments.join(', ') + ')'),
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

export function scriptingLanguageCatalogProfiles() {
  const languages = [
    ['php', 'php-bounded-subset', 'Independent bounded PHP subset. php -l observation is separate and does not execute the file.'],
    ['ruby', 'ruby-bounded-subset', 'Independent bounded Ruby subset. ruby -c observation is separate and does not execute the file.'],
    ['lua', 'lua-bounded-subset', 'Independent bounded Lua subset. luac -p observation is separate and does not execute the chunk.'],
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
        'Requires, loads, eval, quoted text and module access are rejected and not followed',
        'Reaching definitions stay NOT_DECIDED',
        'Syntactic reads use a function-wide may-set and are not path-sensitive',
      ],
      profiles: [{
        id,
        qualification: 'PARTIAL',
        platform: 'engineering',
        toolchains: ['TestLab bounded frontend'],
        limitations: ['Not fixture-qualified', 'Not a QEMU guest', 'Catalog semanticAnalysis stays NOT_IMPLEMENTED'],
        evidence: {
          independentQualification: 'NOT_QUALIFIED',
          fixtures: ['backend/test/scripting-language-frontends.test.js'],
        },
      }],
    };
    profiles[language] = {
      parsing: {...base, capabilities: ['DECLARATIONS', 'SYMBOLS', 'DECLARATION_RANGES'], profiles: [{...base.profiles[0], id: id + '-syntax'}]},
      controlFlow: {...base, profiles: [{...base.profiles[0], id: id + '-control-flow'}]},
      dataFlow: {...base, profiles: [{...base.profiles[0], id: id + '-syntactic-data-flow'}]},
      dependencies: {...base, profiles: [{...base.profiles[0], id: id + '-dependencies'}]},
      bindings: {
        ...base,
        limitations: [...base.limitations, 'Syntactic reads record candidate definitions. They are not path-sensitive name resolution.'],
        profiles: [{...base.profiles[0], id: id + '-intra-file-bindings'}],
      },
    };
  }
  return profiles;
}
