import {createHash} from 'node:crypto';
import {validateGraphqlQuery, validateSqlQuery, validateSqlJoinedQuery} from './query-schema-validation.js';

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
    throw new TypeError('Query source must be bounded ASCII');
  }
  if ([...source].some(char => char.charCodeAt(0) > 126)) throw new TypeError('Query source must be bounded ASCII');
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
  return {sql: 'bounded-sql-subset-1', graphql: 'bounded-graphql-subset-1'}[language];
}

const extensions = {
  sql: new Set(['.sql']),
  graphql: new Set(['.graphql', '.gql']),
};

function blocked(language, path, source, status, message, at = 0, dependency = false) {
  return honesty({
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
    dataFlow: {status: 'NOT_RECORDED', reads: [], projections: []},
    dependencies: dependency
      ? {status: 'REJECTED_NOT_FOLLOWED', edges: [{status: 'NOT_FOLLOWED', startByte: at}]}
      : {status: 'NOT_FOLLOWED', edges: []},
    completedCapabilities: [],
  });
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
    if (!this.at(kind, value)) throw Object.assign(new Error(`Expected ${value || kind}`), {at: this.peek().start});
    const token = this.tokens[this.i];
    this.i += 1;
    return token;
  }
}

const sqlRejected = new Set(['attach', 'detach', 'load', 'copy', 'pragma', 'vacuum', 'begin', 'commit', 'rollback', 'insert', 'update', 'delete', 'create', 'drop', 'alter', 'replace', 'execute', 'call', 'grant', 'revoke', 'infile', 'outfile', 'source', 'use']);
const sqlUnsupported = new Set(['join', 'union', 'intersect', 'except', 'group', 'order', 'limit', 'offset', 'having', 'window', 'with', 'values', 'case', 'when', 'then', 'else', 'end', 'cast', 'like', 'glob', 'between', 'in', 'is', 'null', 'true', 'false', 'exists', 'recursive', 'inner', 'left', 'right', 'full', 'cross', 'on', 'using']);
const sqlKeywords = new Set(['select', 'from', 'where', 'and', 'or', 'not', 'as', ...sqlRejected, ...sqlUnsupported]);

function lexSql(source, {joined = false} = {}) {
  const tokens = [];
  let i = 0;
  const push = (kind, value, start, message) => tokens.push({kind, value, start, end: i, message});
  while (i < source.length) {
    const char = source[i];
    if (char === ' ' || char === '\t' || char === '\r' || char === '\n') { i += 1; continue; }
    if (source.startsWith('--', i)) {
      while (i < source.length && source[i] !== '\n') i += 1;
      continue;
    }
    if (source.startsWith('/*', i)) {
      const start = i;
      i += 2;
      while (i < source.length && !source.startsWith('*/', i)) i += 1;
      if (i >= source.length) return {error: {message: 'Unterminated comment', at: start}};
      i += 2;
      continue;
    }
    const start = i;
    if (char === "'") {
      i += 1;
      let value = '';
      while (i < source.length) {
        if (source[i] === "'" && source[i + 1] === "'") { value += "'"; i += 2; continue; }
        if (source[i] === "'") { i += 1; push('string', value, start); break; }
        value += source[i];
        i += 1;
      }
      if (tokens.at(-1)?.start !== start) return {error: {message: 'Unterminated string', at: start}};
      continue;
    }
    if (/[A-Za-z_]/.test(char)) {
      i += 1;
      while (i < source.length && /[A-Za-z0-9_]/.test(source[i])) i += 1;
      const raw = source.slice(start, i);
      const word = raw.toLowerCase();
      if (sqlRejected.has(word)) push('rejected', word, start, 'SQL dependency or write is not followed');
      else if (joined && ['join','inner','left','on'].includes(word)) push('keyword', word, start);
      else if (sqlUnsupported.has(word)) push('unsupported', word, start, 'SQL construct is outside the bounded subset');
      else if (sqlKeywords.has(word)) push('keyword', word, start);
      else push('ident', raw, start);
      continue;
    }
    if (/[0-9]/.test(char)) {
      i += 1;
      while (i < source.length && /[0-9]/.test(source[i])) i += 1;
      const value = source.slice(start, i);
      if (!/^(?:0|[1-9][0-9]*)$/.test(value) || !Number.isSafeInteger(Number(value))) {
        return {error: {message: 'Invalid number', at: start}};
      }
      push('number', value, start);
      continue;
    }
    const op = ['<>', '!=', '<=', '>=', '=', '<', '>', '*', ',', ';', '(', ')'].find(item => source.startsWith(item, i));
    if (op) { i += op.length; push(op === '*' ? 'star' : 'op', op, start); continue; }
    if (joined && char === '.') { i += 1; push('op', '.', start); continue; }
    if (char === '.' || char === '"' || char === '`' || char === '@' || char === '\\') {
      i += 1;
      push('rejected', char, start, 'Qualified or quoted SQL name is not followed');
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
  if (tokens.length > 2048) return {status: 'UNSUPPORTED', message: 'Query token budget exceeded', at: tokens[2048].start};
  let depth = 0;
  for (const token of tokens) {
    if (token.kind !== 'op') continue;
    if (['(', '{'].includes(token.value)) depth += 1;
    if ([')', '}'].includes(token.value)) depth = Math.max(0, depth - 1);
    if (depth > 32) return {status: 'UNSUPPORTED', message: 'Query nesting budget exceeded', at: token.start};
  }
  const unsupported = tokens.find(token => token.kind === 'unsupported');
  if (unsupported) return {status: 'UNSUPPORTED', message: unsupported.message, at: unsupported.start};
  return null;
}

function parseSqlExpression(parser) {
  function primary() {
    if (parser.at('number')) {
      const token = parser.eat('number');
      return {kind: 'number', value: Number(token.value), start: token.start, end: token.end};
    }
    if (parser.at('string')) {
      const token = parser.eat('string');
      return {kind: 'string', value: token.value, start: token.start, end: token.end};
    }
    if (parser.at('ident')) {
      const token = parser.eat('ident');
      if (parser.at('op', '(')) throw Object.assign(new Error('Function calls are outside the bounded subset'), {at: token.start, unsupported: true});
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
  function not() {
    if (parser.at('keyword', 'not')) {
      const token = parser.eat('keyword', 'not');
      const argument = not();
      return {kind: 'not', argument, start: token.start, end: argument.end};
    }
    return primary();
  }
  function rel() {
    const left = not();
    if (parser.at('op') && ['=', '<>', '!=', '<', '>', '<=', '>='].includes(parser.peek().value)) {
      const token = parser.eat('op');
      const right = not();
      return {kind: 'compare', op: token.value === '<>' ? '!=' : token.value, left, right, start: left.start, end: right.end};
    }
    return left;
  }
  function and() {
    let left = rel();
    while (parser.at('keyword', 'and')) {
      parser.eat('keyword', 'and');
      const right = rel();
      left = {kind: 'and', left, right, start: left.start, end: right.end};
    }
    return left;
  }
  function or() {
    let left = and();
    while (parser.at('keyword', 'or')) {
      parser.eat('keyword', 'or');
      const right = and();
      left = {kind: 'or', left, right, start: left.start, end: right.end};
    }
    return left;
  }
  return or();
}

// Explicit opt-in: restricted, read-only joined SELECT declaration analysis.
// No connection to a database and no execution of submitted queries.
function parseJoinedSql(source) {
  const lexed=lexSql(source,{joined:true});
  if(lexed.error)return {status:'SYNTAX_ERROR',...lexed.error};
  const stopped=preflight(lexed.tokens);if(stopped)return stopped;
  const parser=new Parser(lexed.tokens);
  const err=(message,at=parser.peek().start)=>{throw Object.assign(new Error(message),{at,unsupported:true});};
  const word=()=>parser.eat('ident');
  const ref=()=>{
    const first=word();
    if(!parser.at('op','.'))return {column:first,qualifier:null};
    parser.eat('op','.');return {qualifier:first,column:word()};
  };
  const alias=()=>{if(!parser.at('keyword','as'))return null;parser.eat('keyword','as');return word();};
  const table=()=>({name:word(),alias:alias()});
  const operand=()=>{
    if(parser.at('number')||parser.at('string'))return {literal:parser.eat(parser.peek().kind)};
    return {ref:ref()};
  };
  const comparison=()=>{
    const left=operand(),op=parser.eat('op');
    if(!['=','<>','!=','<','>','<=','>='].includes(op.value))err('Unsupported predicate operator',op.start);
    return {left,op,right:operand()};
  };
  try{
    parser.eat('keyword','select');const projections=[];
    while(true){
      projections.push({ref:ref(),alias:alias()});
      if(projections.length>128)err('Projection budget exceeded');
      if(!parser.at('op',','))break;parser.eat('op',',');
    }
    parser.eat('keyword','from');const base=table(),joins=[];
    while(parser.at('keyword','join')||parser.at('keyword','inner')||parser.at('keyword','left')){
      const kind=parser.at('keyword','join')?'INNER':parser.eat('keyword').value.toUpperCase();
      parser.eat('keyword','join');const next=table();parser.eat('keyword','on');
      const left=ref();parser.eat('op','=');const right=ref();
      joins.push({kind,table:next,left,right});
      if(joins.length>7)err('Join budget exceeded');
    }
    if(!joins.length)err('Joined SELECT requires at least one join');
    const predicates=[];
    if(parser.at('keyword','where')){
      parser.eat('keyword','where');
      while(true){
        predicates.push(comparison());
        if(predicates.length>64)err('Predicate budget exceeded');
        if(!parser.at('keyword','and'))break;parser.eat('keyword','and');
      }
    }
    if(parser.at('op',';'))parser.eat('op',';');
    parser.eat('eof');
    return {status:'PARSED',base,joins,projections,predicates};
  }catch(error){return {status:error.unsupported?'UNSUPPORTED':'SYNTAX_ERROR',message:error.message,at:error.at??0};}
}

function namesOf(expression, bucket) {
  if (!expression) return;
  if (expression.kind === 'name') bucket.push(expression);
  if (expression.kind === 'not') namesOf(expression.argument, bucket);
  if (expression.kind === 'compare' || expression.kind === 'and' || expression.kind === 'or') {
    namesOf(expression.left, bucket);
    namesOf(expression.right, bucket);
  }
}

function parseSql(source) {
  const lexed = lexSql(source);
  if (lexed.error) return {status: 'SYNTAX_ERROR', message: lexed.error.message, at: lexed.error.at};
  const stopped = preflight(lexed.tokens);
  if (stopped) return stopped;
  try {
    const parser = new Parser(lexed.tokens);
    const select = parser.eat('keyword', 'select');
    const projections = [];
    if (parser.at('star')) {
      const star = parser.eat('star');
      projections.push({kind: 'star', name: '*', start: star.start, end: star.end});
    } else {
      while (true) {
        const name = parser.eat('ident');
        if (parser.at('op', '(')) throw Object.assign(new Error('Function calls are outside the bounded subset'), {at: name.start, unsupported: true});
        let alias = null;
        if (parser.at('keyword', 'as')) {
          parser.eat('keyword', 'as');
          alias = parser.eat('ident');
        }
        projections.push({kind: 'column', name: name.value, alias: alias?.value ?? null, start: name.start, end: alias?.end ?? name.end});
        if (parser.at('op', ',')) { parser.eat('op', ','); continue; }
        break;
      }
    }
    parser.eat('keyword', 'from');
    const table = parser.eat('ident');
    let where = null;
    if (parser.at('keyword', 'where')) {
      parser.eat('keyword', 'where');
      where = parseSqlExpression(parser);
    }
    if (parser.at('op', ';')) parser.eat('op', ';');
    if (!parser.at('eof')) return {status: 'SYNTAX_ERROR', message: 'Only one SQL statement is accepted', at: parser.peek().start};
    return {status: 'PARSED', selectStart: select.start, selectEnd: table.end, table, projections, where};
  } catch (error) {
    return {status: error.unsupported ? 'UNSUPPORTED' : 'SYNTAX_ERROR', message: error.message, at: error.at ?? 0};
  }
}

function lexGraphql(source) {
  const tokens = [];
  let i = 0;
  const push = (kind, value, start, message) => tokens.push({kind, value, start, end: i, message});
  const rejected = new Set(['fragment', 'mutation', 'subscription', 'schema', 'extend', 'scalar', 'type', 'interface', 'union', 'enum', 'input', 'directive', 'import']);
  const keywords = new Set(['query', 'true', 'false', ...rejected]);
  while (i < source.length) {
    const char = source[i];
    if (char === ' ' || char === '\t' || char === '\r' || char === '\n') { i += 1; continue; }
    if (char === '#') {
      const start = i;
      let text = '';
      i += 1;
      while (i < source.length && source[i] !== '\n' && source[i] !== '\r') { text += source[i]; i += 1; }
      if (/^\s*import\b/i.test(text)) push('rejected', '#import', start, 'GraphQL import is not followed');
      continue;
    }
    const start = i;
    if (char === '"') {
      i += 1;
      let value = '';
      while (i < source.length && source[i] !== '"') {
        if (source[i] === '\\' || source[i] === '\n' || source[i] === '\r') return {error: {message: 'String escape is outside the bounded subset', at: start}};
        value += source[i];
        i += 1;
      }
      if (source[i] !== '"') return {error: {message: 'Unterminated string', at: start}};
      i += 1;
      push('string', value, start);
      continue;
    }
    if (/[A-Za-z_]/.test(char)) {
      i += 1;
      while (i < source.length && /[A-Za-z0-9_]/.test(source[i])) i += 1;
      const value = source.slice(start, i);
      if (rejected.has(value)) push('rejected', value, start, 'GraphQL definition or import is not followed');
      else if (keywords.has(value)) push('keyword', value, start);
      else push('ident', value, start);
      continue;
    }
    if (/[0-9]/.test(char)) {
      i += 1;
      while (i < source.length && /[0-9]/.test(source[i])) i += 1;
      const value = source.slice(start, i);
      if (!/^(?:0|[1-9][0-9]*)$/.test(value) || !Number.isSafeInteger(Number(value))) return {error: {message: 'Invalid number', at: start}};
      push('number', value, start);
      continue;
    }
    if ('{}():,'.includes(char)) { i += 1; push('op', char, start); continue; }
    if (char === '$' || char === '@' || char === '.' || char === '&') {
      i += 1;
      push('rejected', char, start, 'GraphQL variable, directive or spread is not followed');
      continue;
    }
    return {error: {message: 'Character is outside the bounded subset', at: start}};
  }
  tokens.push({kind: 'eof', value: '', start: source.length, end: source.length});
  return {tokens};
}

function parseGraphqlValue(parser) {
  if (parser.at('number')) {
    const token = parser.eat('number');
    return {kind: 'number', value: Number(token.value), start: token.start, end: token.end};
  }
  if (parser.at('string')) {
    const token = parser.eat('string');
    return {kind: 'string', value: token.value, start: token.start, end: token.end};
  }
  if (parser.at('keyword', 'true') || parser.at('keyword', 'false')) {
    const token = parser.eat('keyword');
    return {kind: 'boolean', value: token.value === 'true', start: token.start, end: token.end};
  }
  if (parser.at('ident')) {
    const token = parser.eat('ident');
    return {kind: 'enum', value: token.value, start: token.start, end: token.end};
  }
  throw Object.assign(new Error('Value is outside the bounded subset'), {at: parser.peek().start});
}

function parseGraphqlSelection(parser) {
  const open = parser.eat('op', '{');
  const fields = [];
  while (!parser.at('op', '}')) {
    if (parser.at('eof')) throw Object.assign(new Error('Unterminated selection'), {at: open.start});
    const name = parser.eat('ident');
    const args = [];
    if (parser.at('op', '(')) {
      parser.eat('op', '(');
      do {
        const arg = parser.eat('ident');
        parser.eat('op', ':');
        const value = parseGraphqlValue(parser);
        args.push({name: arg.value, value, start: arg.start, end: value.end});
        if (!parser.at('op', ',')) break;
        parser.eat('op', ',');
      } while (!parser.at('op', ')'));
      parser.eat('op', ')');
    }
    const selection = parser.at('op', '{') ? parseGraphqlSelection(parser) : [];
    fields.push({name: name.value, args, selection, start: name.start, end: parser.tokens[parser.i - 1].end});
  }
  parser.eat('op', '}');
  if (!fields.length) throw Object.assign(new Error('A selection is required'), {at: open.start});
  return fields;
}

function parseGraphql(source) {
  const lexed = lexGraphql(source);
  if (lexed.error) return {status: 'SYNTAX_ERROR', message: lexed.error.message, at: lexed.error.at};
  const stopped = preflight(lexed.tokens);
  if (stopped) return stopped;
  try {
    const parser = new Parser(lexed.tokens);
    const keyword = parser.eat('keyword', 'query');
    const name = parser.at('ident') ? parser.eat('ident') : null;
    const selection = parseGraphqlSelection(parser);
    if (!parser.at('eof')) return {status: 'SYNTAX_ERROR', message: 'Only one query operation is accepted', at: parser.peek().start};
    return {status: 'PARSED', name, selection, start: keyword.start, end: parser.tokens[parser.i - 1].end};
  } catch (error) {
    return {status: 'SYNTAX_ERROR', message: error.message, at: error.at ?? 0};
  }
}

function graphqlPaths(selection, prefix = '') {
  const paths = [];
  const args = [];
  for (const field of selection) {
    const path = prefix ? prefix + '.' + field.name : field.name;
    paths.push(path);
    field.args.forEach(arg => args.push({field: field.name, name: arg.name, value: arg.value.value}));
    const nested = graphqlPaths(field.selection, path);
    paths.push(...nested.paths);
    args.push(...nested.args);
  }
  return {paths, args};
}

function sqlSymbols(parsed) {
  const symbols = [{kind: 'TABLE', name: parsed.table.value, startByte: parsed.table.start, endByte: parsed.table.end}];
  const seen = new Set();
  for (const projection of parsed.projections) {
    if (projection.kind === 'column' && !seen.has(projection.name)) {
      seen.add(projection.name);
      symbols.push({kind: 'COLUMN', name: projection.name, role: 'PROJECTION', startByte: projection.start, endByte: projection.end});
    }
  }
  const reads = [];
  namesOf(parsed.where, reads);
  reads.forEach(read => {
    if (!seen.has(read.name)) {
      seen.add(read.name);
      symbols.push({kind: 'COLUMN', name: read.name, role: 'PREDICATE', startByte: read.start, endByte: read.end});
    }
  });
  return {symbols, reads};
}

function graphqlSymbols(parsed) {
  const symbols = [];
  if (parsed.name) symbols.push({kind: 'OPERATION', name: parsed.name.value, startByte: parsed.name.start, endByte: parsed.name.end});
  function walk(selection) {
    selection.forEach(field => {
      symbols.push({kind: 'FIELD', name: field.name, startByte: field.start, endByte: field.end});
      walk(field.selection);
    });
  }
  walk(parsed.selection);
  return symbols;
}

function finishSql(path, source, parsed) {
  if (parsed.status !== 'PARSED') return blocked('sql', path, source, parsed.status, parsed.message, parsed.at ?? 0, parsed.dependency);
  const collected = sqlSymbols(parsed);
  const star = parsed.projections.some(item => item.kind === 'star');
  return honesty({
    status: 'PARSED',
    language: 'sql',
    dialect: dialectOf('sql'),
    sourcePath: path,
    sourceSha256: hash(source),
    sourceBytes: Buffer.byteLength(source),
    diagnostics: [],
    symbols: collected.symbols,
    functions: [],
    nodes: [{id: 's0', kind: 'select', startByte: parsed.selectStart, endByte: parsed.selectEnd}],
    controlFlow: {status: 'NOT_APPLICABLE', successors: []},
    dataFlow: {
      status: 'NOT_DECIDED',
      reads: collected.reads.map(read => ({name: read.name, startByte: read.start, endByte: read.end, definitions: [], unique: false})),
      projections: star ? ['*'] : parsed.projections.map(item => item.alias ?? item.name),
    },
    dependencies: {status: 'NO_EXTERNAL_DEPENDENCY', edges: []},
    completedCapabilities: ['DECLARATIONS', 'SYMBOLS', 'DECLARATION_RANGES'],
    model: parsed,
  });
}

function finishGraphql(path, source, parsed) {
  if (parsed.status !== 'PARSED') return blocked('graphql', path, source, parsed.status, parsed.message, parsed.at ?? 0, parsed.dependency);
  const walked = graphqlPaths(parsed.selection);
  return honesty({
    status: 'PARSED',
    language: 'graphql',
    dialect: dialectOf('graphql'),
    sourcePath: path,
    sourceSha256: hash(source),
    sourceBytes: Buffer.byteLength(source),
    diagnostics: [],
    symbols: graphqlSymbols(parsed),
    functions: [],
    nodes: [{id: 's0', kind: 'query', startByte: parsed.start, endByte: parsed.end}],
    controlFlow: {status: 'NOT_APPLICABLE', successors: []},
    dataFlow: {status: 'NOT_DECIDED', reads: [], projections: walked.paths},
    dependencies: {status: 'NO_EXTERNAL_DEPENDENCY', edges: []},
    completedCapabilities: ['DECLARATIONS', 'SYMBOLS', 'DECLARATION_RANGES'],
    model: {selection: parsed.selection, paths: walked.paths, args: walked.args, operation: parsed.name?.value ?? null},
  });
}

export function analyzeQuerySource(language, source, path) {
  if (!extensions[language]) throw new TypeError('Unregistered query language');
  if (!relativePath(path)) throw new TypeError('A canonical relative source path is required');
  const text = sourceText(source);
  if (!extensions[language].has(extensionOf(path))) return blocked(language, path, text, 'UNSUPPORTED', 'Extension is outside this language adapter');
  return language === 'sql' ? finishSql(path, text, parseSql(text)) : finishGraphql(path, text, parseGraphql(text));
}

/**
 * Statically validate one supported query against supplied schema data.
 * The schema digest identifies the declaration used for this observation.
 */
export function analyzeQueryAgainstSchema({language, source, path, schema, revisionSha256, profile} = {}) {
  if (typeof revisionSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(revisionSha256)) {
    throw new TypeError('Query revision digest required');
  }
  if(profile!==undefined && !['joined-select-v1','graphql-document-v1'].includes(profile))throw new TypeError('Unknown query schema profile');
  if(profile==='graphql-document-v1'){
    if(language!=='graphql'||!relativePath(path)||!extensions.graphql.has(extensionOf(path)))throw new TypeError('Canonical GraphQL path required');
    const text=sourceText(source),validation=validateGraphqlQuery(text,null,schema,{documentProfile:true});
    return honesty({status:validation.status==='VALIDATED'?'PARSED':'NOT_VALIDATED',language:'graphql',dialect:'bounded-graphql-document-1',sourcePath:path,sourceSha256:hash(text),sourceBytes:Buffer.byteLength(text),revisionSha256,
      diagnostics:validation.diagnostics,semanticAnalysis:validation.status==='VALIDATED'?'BOUNDED_DECLARED_DOCUMENT_BINDING':'NOT_CONFIRMED',
      schemaValidation:{scope:'DECLARED_READ_ONLY_DOCUMENT_VALIDATION',...validation}});
  }
  if(profile==='joined-select-v1'){
    if(language!=='sql'||!relativePath(path)||!extensions.sql.has(extensionOf(path)))throw new TypeError('Canonical SQL path required');
    const text=sourceText(source),parsed=parseJoinedSql(text);
    const validation=validateSqlJoinedQuery(parsed.status==='PARSED'?parsed:null,schema);
    return honesty({status:parsed.status,language:'sql',dialect:'bounded-sql-joined-select-1',sourcePath:path,sourceSha256:hash(text),sourceBytes:Buffer.byteLength(text),revisionSha256,
      diagnostics:parsed.status==='PARSED'?[]:[{severity:'error',message:parsed.message,startByte:parsed.at??0,endByte:parsed.at??0}],
      semanticAnalysis:parsed.status==='PARSED'?'BOUNDED_DECLARED_RELATION_BINDING':'NOT_PERFORMED',schemaValidation:{scope:'DECLARED_JOIN_RELATION_BINDING',...validation}});
  }
  const report = analyzeQuerySource(language, source, path);
  const validation = language === 'sql'
    ? validateSqlQuery(report.model, schema)
    : validateGraphqlQuery(source, report.model, schema);
  return {
    ...publicReport(report), revisionSha256,
    schemaValidation: {
      scope: language === 'sql' ? 'DECLARED_SINGLE_TABLE_NAME_BINDING' : 'DECLARED_SDL_QUERY_VALIDATION',
      ...validation,
    },
  };
}

function publicReport(report) {
  const {model, ...visible} = report;
  return visible;
}

export function querySampleObservation(language, source, path) {
  return publicReport(analyzeQuerySource(language, source, path));
}

const people = Object.freeze([
  Object.freeze({name: 'ann', age: 20}),
  Object.freeze({name: 'bob', age: 16}),
]);

const fixtures = Object.freeze({
  'sql-adults': {
    language: 'sql', path: 'adults.sql', table: 'people', rows: people,
    source: 'SELECT name FROM people WHERE age > 17\n',
    expected: [{name: 'ann'}],
  },
  'sql-none': {
    language: 'sql', path: 'none.sql', table: 'people', rows: people,
    source: 'SELECT name FROM people WHERE age > 100\n',
    expected: [],
  },
  'graphql-person': {
    language: 'graphql', path: 'person.graphql',
    source: 'query Person {\n  person(age: 18) {\n    name\n  }\n}\n',
    expectedPaths: ['person', 'person.name'],
    expectedArgs: [{field: 'person', name: 'age', value: 18}],
  },
});

function evalSql(expression, row) {
  if (!expression) return {ok: true, value: 1, type: 'number'};
  if (expression.kind === 'number') {
    if (expression.value > INT_MAX || expression.value < INT_MIN) return {ok: false, reason: 'OVERFLOW_NOT_MODELED'};
    return {ok: true, value: expression.value, type: 'number'};
  }
  if (expression.kind === 'string') return {ok: true, value: expression.value, type: 'string'};
  if (expression.kind === 'name') {
    if (!Object.hasOwn(row, expression.name)) return {ok: false, reason: 'COLUMN'};
    const value = row[expression.name];
    if (typeof value === 'number') return {ok: true, value, type: 'number'};
    if (typeof value === 'string') return {ok: true, value, type: 'string'};
    return {ok: false, reason: 'TYPE'};
  }
  if (expression.kind === 'not') {
    const argument = evalSql(expression.argument, row);
    if (!argument.ok) return argument;
    if (argument.type !== 'number') return {ok: false, reason: 'TYPE'};
    return {ok: true, value: argument.value === 0 ? 1 : 0, type: 'number'};
  }
  if (expression.kind === 'and' || expression.kind === 'or') {
    const left = evalSql(expression.left, row);
    if (!left.ok) return left;
    if (left.type !== 'number') return {ok: false, reason: 'TYPE'};
    if (expression.kind === 'and' && left.value === 0) return {ok: true, value: 0, type: 'number'};
    if (expression.kind === 'or' && left.value !== 0) return {ok: true, value: 1, type: 'number'};
    const right = evalSql(expression.right, row);
    if (!right.ok) return right;
    if (right.type !== 'number') return {ok: false, reason: 'TYPE'};
    return {ok: true, value: right.value === 0 ? 0 : 1, type: 'number'};
  }
  if (expression.kind === 'compare') {
    const left = evalSql(expression.left, row);
    if (!left.ok) return left;
    const right = evalSql(expression.right, row);
    if (!right.ok) return right;
    if (left.type !== right.type) return {ok: false, reason: 'TYPE'};
    if (left.type === 'string' && !['=', '!='].includes(expression.op)) return {ok: false, reason: 'TYPE'};
    const same = left.value === right.value;
    let value = 0;
    if (expression.op === '=' ) value = same ? 1 : 0;
    else if (expression.op === '!=') value = same ? 0 : 1;
    else if (expression.op === '<') value = left.value < right.value ? 1 : 0;
    else if (expression.op === '>') value = left.value > right.value ? 1 : 0;
    else if (expression.op === '<=') value = left.value <= right.value ? 1 : 0;
    else if (expression.op === '>=') value = left.value >= right.value ? 1 : 0;
    else return {ok: false, reason: 'OPERATOR'};
    return {ok: true, value, type: 'number'};
  }
  return {ok: false, reason: 'EXPRESSION'};
}

function runSqlModel(report, fixture) {
  const parsed = report.model;
  if (parsed.table.value !== fixture.table) return {status: 'BLOCKED', reason: 'TABLE'};
  if (parsed.projections.some(item => item.kind !== 'column' || item.alias)) return {status: 'BLOCKED', reason: 'PROJECTION'};
  const rows = [];
  for (const row of fixture.rows) {
    const test = evalSql(parsed.where, row);
    if (!test.ok) return {status: 'BLOCKED', reason: test.reason};
    if (test.value === 0) continue;
    const projected = {};
    for (const column of parsed.projections) {
      if (!Object.hasOwn(row, column.name)) return {status: 'BLOCKED', reason: 'COLUMN'};
      projected[column.name] = row[column.name];
    }
    rows.push(projected);
  }
  return {status: 'OBSERVED', value: rows};
}

export function executeRegisteredQueryModel(fixtureId) {
  const fixture = fixtures[fixtureId];
  if (!fixture || !Object.hasOwn(fixtures, fixtureId)) throw new TypeError('Unregistered bounded fixture');
  const report = analyzeQuerySource(fixture.language, fixture.source, fixture.path);
  if (report.status !== 'PARSED') {
    return honesty({
      fixtureId, status: 'BLOCKED', reason: 'FIXTURE_NOT_PARSED', observed: null,
      nativeExecution: 'NOT_PERFORMED', executedCustomerSource: false, model: 'BOUNDED_SUBSET_NOT_NATIVE',
    });
  }
  if (fixture.language === 'graphql') {
    const matched = JSON.stringify(report.model.paths) === JSON.stringify(fixture.expectedPaths) &&
      JSON.stringify(report.model.args) === JSON.stringify(fixture.expectedArgs);
    return honesty({
      fixtureId, status: 'OBSERVED', reason: null, observed: {paths: report.model.paths, args: report.model.args},
      expected: {paths: fixture.expectedPaths, args: fixture.expectedArgs}, matched,
      nativeExecution: 'NOT_PERFORMED', executedCustomerSource: false, model: 'BOUNDED_SELECTION_NOT_RESOLVED',
    });
  }
  const result = runSqlModel(report, fixture);
  return honesty({
    fixtureId,
    status: result.status,
    reason: result.reason ?? null,
    observed: result.status === 'OBSERVED' ? result.value : null,
    expected: fixture.expected,
    matched: result.status === 'OBSERVED' && JSON.stringify(result.value) === JSON.stringify(fixture.expected),
    nativeExecution: 'NOT_PERFORMED',
    executedCustomerSource: false,
    model: 'BOUNDED_ROWS_NOT_A_DATABASE',
  });
}

export function queryLanguageCatalogProfiles() {
  const languages = [
    ['sql', 'sql-bounded-subset', 'Independent bounded SQL SELECT subset. No database is opened and writes, loads and qualified names are not followed.'],
    ['graphql', 'graphql-bounded-subset', 'Independent bounded GraphQL query subset. Resolvers are not called and imports, variables and definitions are not followed.'],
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
        'Procedural control flow is NOT_APPLICABLE',
        'Column and resolver bindings stay NOT_DECIDED',
        'Not fixture-qualified and not a QEMU guest',
      ],
      profiles: [{
        id,
        qualification: 'PARTIAL',
        platform: 'engineering',
        toolchains: ['TestLab bounded frontend'],
        limitations: ['Not fixture-qualified', 'Not a QEMU guest', 'Catalog semanticAnalysis stays NOT_IMPLEMENTED'],
        evidence: {
          independentQualification: 'NOT_QUALIFIED',
          fixtures: ['backend/test/query-language-frontends.test.js'],
        },
      }],
    };
    profiles[language] = {
      parsing: {...base, capabilities: ['DECLARATIONS', 'SYMBOLS', 'DECLARATION_RANGES'], profiles: [{...base.profiles[0], id: id + '-syntax'}]},
      controlFlow: {...base, profiles: [{...base.profiles[0], id: id + '-control-flow'}]},
      dataFlow: {...base, profiles: [{...base.profiles[0], id: id + '-syntactic-data-flow'}]},
      dependencies: {...base, profiles: [{...base.profiles[0], id: id + '-dependencies'}]},
    };
  }
  return profiles;
}
