import {createHash} from 'node:crypto';

const maxSourceBytes = 64 * 1024;
const maxTokens = 2048;
const maxDepth = 48;
const punctuation = new Set(['(', ')', '{', '}', ':', ',', ';', '=', '+', '-', '*', '<', '>', '!', '&&', '||', '==', '!=', '<=', '>=']);
const sourceDigest = source => createHash('sha256').update(source).digest('hex');
const types = new Set(['Int', 'Boolean']);
const reserved = new Set((
  'abstract case catch class def do else enum export extends false final finally for forSome given if implicit import ' +
  'inline lazy match new null object opaque open override package private protected return sealed super then this throw ' +
  'trait transparent true try type val var while with yield derives end extension infix using as erased macro'
).split(' '));
const precedence = new Map([
  ['||', 1], ['&&', 2], ['==', 3], ['!=', 3],
  ['<', 4], ['<=', 4], ['>', 4], ['>=', 4], ['+', 5], ['-', 5], ['*', 6],
]);

class ParseIssue extends Error {
  constructor(status, message, startByte) {
    super(message);
    this.status = status;
    this.startByte = startByte;
  }
}

function tokenize(source) {
  const pattern = /([ \t\r\n]+|\/\/[^\r\n]*)|([a-zA-Z][a-zA-Z0-9_]*|_+[a-zA-Z0-9_]+)|([0-9]+)|([(){};,]|[!#%&*+\-/:<=>?@\\^|~]+)/y;
  const tokens = [];
  let offset = 0;
  let byte = 0;
  let separator = false;
  while (offset < source.length) {
    pattern.lastIndex = offset;
    const match = pattern.exec(source);
    if (!match) throw new ParseIssue('UNSUPPORTED', 'Token is outside the Scala subset', byte);
    const [value, trivia, word, number] = match;
    const startByte = byte;
    offset = pattern.lastIndex;
    byte += Buffer.byteLength(value);
    if (trivia !== undefined) {
      separator ||= /[\r\n]/.test(value);
      continue;
    }
    if (['import', 'package', 'export'].includes(word)) {
      throw new ParseIssue('REJECTED', 'External declarations are outside the submitted scope', startByte);
    }
    if (tokens.length >= maxTokens) throw new ParseIssue('UNSUPPORTED', 'Scala token budget exceeded', startByte);
    const kind = word !== undefined ? 'word' : number !== undefined ? 'number' : 'punctuation';
    if (kind === 'punctuation' && !punctuation.has(value)) {
      throw new ParseIssue('UNSUPPORTED', 'Operator is outside the Scala subset', startByte);
    }
    tokens.push({value, kind, startByte, endByte: byte, separator});
    separator = false;
  }
  tokens.push({value: '', kind: 'end', startByte: byte, endByte: byte, separator});
  return tokens;
}

function parse(tokens) {
  let cursor = 0;
  const peek = () => tokens[cursor];
  const consume = () => tokens[cursor++];
  const take = value => peek().value === value ? consume() : null;
  const fail = (message, status = 'SYNTAX_ERROR') => {
    throw new ParseIssue(status, message, peek().startByte);
  };
  function expect(value) {
    return take(value) ?? fail('Expected ' + value);
  }
  function name() {
    if (peek().kind !== 'word' || reserved.has(peek().value) || peek().value.endsWith('_')) {
      fail('Expected a supported identifier');
    }
    const {value, startByte, endByte} = consume();
    return {name: value, startByte, endByte};
  }
  function type() {
    if (!types.has(peek().value)) fail('Type is outside the Scala subset', 'UNSUPPORTED');
    return consume().value;
  }
  function list(item) {
    expect('(');
    const items = [];
    if (!take(')')) {
      do items.push(item()); while (take(','));
      expect(')');
    }
    return items;
  }
  function primary(depth) {
    const start = peek().startByte;
    const node = primaryNode(depth);
    return {...node, expressionStartByte: start, expressionEndByte: tokens[cursor - 1].endByte};
  }
  function primaryNode(depth) {
    const token = peek();
    if (take('(')) {
      const result = expression(depth + 1);
      expect(')');
      return result;
    }
    if (take('{')) {
      const locals = [];
      while (take('val')) {
        const symbol = name();
        expect(':');
        const declaredType = type();
        expect('=');
        locals.push({...symbol, declaredType, initializer: expression(depth + 1)});
        expect(';');
      }
      const result = expression(depth + 1);
      expect('}');
      return {kind: 'block', startByte: token.startByte, locals, result};
    }
    if (take('if')) {
      const condition = expression(depth + 1);
      expect('then');
      const whenTrue = expression(depth + 1);
      expect('else');
      const whenFalse = expression(depth + 1);
      return {kind: 'if', startByte: token.startByte, condition, whenTrue, whenFalse};
    }
    if (take('!')) return {kind: 'not', startByte: token.startByte, operand: expression(depth + 1, 7)};
    if (take('true') || take('false')) return {kind: 'literal', startByte: token.startByte, type: 'Boolean'};
    if (token.kind === 'number') {
      if (!/^(0|[1-9][0-9]{0,9})$/.test(token.value) || Number(token.value) > 2147483647) {
        fail('Integer literal is outside the Scala subset', 'UNSUPPORTED');
      }
      consume();
      return {kind: 'literal', startByte: token.startByte, type: 'Int'};
    }
    const identifier = name();
    if (peek().value === '(' && !peek().separator) {
      return {kind: 'call', ...identifier, args: list(() => expression(depth + 1))};
    }
    return {kind: 'read', ...identifier};
  }
  function expression(depth, minimum = 1) {
    if (depth > maxDepth) fail('Scala nesting budget exceeded', 'UNSUPPORTED');
    let left = primary(depth);
    let chain = 0;
    while (!peek().separator && (precedence.get(peek().value) ?? 0) >= minimum) {
      if (++chain > maxDepth) fail('Scala expression budget exceeded', 'UNSUPPORTED');
      const operator = consume();
      const right = expression(depth + 1, precedence.get(operator.value) + 1);
      left = {kind: 'binary', startByte: operator.startByte, operator: operator.value, left, right,
        expressionStartByte: left.expressionStartByte, expressionEndByte: right.expressionEndByte};
    }
    return left;
  }
  const functions = [];
  while (peek().kind !== 'end') {
    if (!take('def')) fail('Only top-level functions are supported', 'UNSUPPORTED');
    const symbol = name();
    const parameters = list(() => {
      const parameter = name();
      expect(':');
      return {...parameter, declaredType: type()};
    });
    expect(':');
    const returnType = type();
    expect('=');
    const bodyStartByte = peek().startByte;
    const body = expression(0);
    const bodyEndByte = tokens[cursor - 1].endByte;
    functions.push({...symbol, parameters, returnType, bodyStartByte, bodyEndByte, body});
    if (!take(';') && peek().kind !== 'end' && !peek().separator) fail('Expected a declaration separator');
  }
  if (!functions.length) fail('Expected a function');
  return functions;
}

function parseFile(source, path) {
  if (typeof source !== 'string' || Buffer.byteLength(source) > maxSourceBytes ||
      typeof path !== 'string' || path.length > 4096 || /[\\\0]/.test(path) ||
      path.split('/').some(part => !part || part === '.' || part === '..')) {
    throw new TypeError('A bounded Scala source and relative path are required');
  }
  try {
    if (!path.endsWith('.scala')) throw new ParseIssue('UNSUPPORTED', 'Expected a .scala file', 0);
    return {status: 'PARSED', functions: parse(tokenize(source)), diagnostics: []};
  } catch (error) {
    if (!(error instanceof ParseIssue)) throw error;
    return {status: error.status, functions: [], diagnostics: [{message: error.message, startByte: error.startByte}]};
  }
}

export function scalaSampleObservation(source, path) {
  const {status, diagnostics, functions} = parseFile(source, path);
  const declarations = functions.map(({body, ...declaration}) => declaration);
  const expressionRanges = [];
  let owner = null;
  function collect(node, parentId = null, role = 'FUNCTION_BODY', index = null) {
    const id = expressionRanges.length;
    expressionRanges.push({id, parentId, role, index, owner, kind: node.kind, startByte: node.expressionStartByte, endByte: node.expressionEndByte,
      ...(node.operator ? {operator: node.operator} : {}), ...(node.name ? {name: node.name} : {}), ...(node.type ? {literalType: node.type} : {})});
    for (const [role, child] of [['LEFT_OPERAND', node.left], ['RIGHT_OPERAND', node.right],
      ['OPERAND', node.operand], ['CONDITION', node.condition], ['TRUE_BRANCH', node.whenTrue],
      ['FALSE_BRANCH', node.whenFalse]]) {
      if (child) collect(child, id, role);
    }
    (node.locals ?? []).forEach((local, index) => collect(local.initializer, id, 'LOCAL_INITIALIZER', index));
    if (node.result) collect(node.result, id, 'BLOCK_RESULT');
    (node.args ?? []).forEach((arg, index) => collect(arg, id, 'CALL_ARGUMENT', index));
  }
  for (const [index, fn] of functions.entries()) {
    owner = {index, name: fn.name, startByte: fn.startByte, endByte: fn.endByte};
    collect(fn.body);
  }
  return {
    schemaVersion: 1,
    language: 'scala',
    languageVersion: 'NOT_DETERMINED',
    dialect: 'bounded-scala-3-top-level-1',
    status,
    sourcePath: path,
    sourceSha256: sourceDigest(source),
    sourceBytes: Buffer.byteLength(source),
    diagnostics,
    declarations,
    expressionRanges,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    executed: false,
    nativeExecution: 'NOT_PERFORMED',
    proof: 'NOT_A_PROOF',
  };
}

export function scalaLanguageCatalogProfile() {
  const limitations = [
    'Scala 3 style top-level functions with explicit Int and Boolean types',
    'Imports, packages, scripts, compiler and runtime are outside the profile',
    'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
  ];
  return {
    qualification: 'PARTIAL',
    scope: 'SINGLE_FILE',
    runStatus: 'NOT_EXECUTED',
    capabilities: ['DECLARATIONS', 'DECLARATION_RANGES', 'FUNCTION_BODY_RANGES', 'EXPRESSION_RANGES', 'EXPRESSION_PARENT_LINKS', 'EXPRESSION_EDGE_ROLES', 'EXPRESSION_FUNCTION_OWNERSHIP', 'EXPRESSION_TOKEN_METADATA'],
    limitations,
    profiles: [{
      id: 'scala-bounded-subset-syntax',
      qualification: 'PARTIAL',
      platform: 'engineering',
      toolchains: ['TestLab bounded frontend'],
      limitations,
      evidence: {independentQualification: 'NOT_QUALIFIED', fixtures: ['backend/test/scala-bounded-analysis.test.js']},
    }],
  };
}

export function scalaSubmittedCatalogProfile(id) {
  const limitations = [
    'Up to sixteen submitted files in the same unnamed package',
    'Explicit Int and Boolean types, lexical reads and unqualified direct calls',
    'Bounded expression type observations and binding evidence are withheld on any submitted diagnostic',
    'Overloads, imports, external definitions and implicit resolution are outside the profile',
    'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
  ];
  return {
    qualification: 'PARTIAL',
    scope: 'SUBMITTED_SET',
    runStatus: 'NOT_EXECUTED',
    limitations,
    profiles: [{
      id,
      qualification: 'PARTIAL',
      platform: 'engineering',
      toolchains: ['TestLab bounded frontend'],
      limitations,
      evidence: {independentQualification: 'NOT_QUALIFIED', fixtures: ['backend/test/scala-bounded-analysis.test.js']},
    }],
  };
}

export function analyzeSubmittedScala(files) {
  if (!Array.isArray(files) || files.length < 1 || files.length > 16) {
    throw new TypeError('One to sixteen Scala files are required');
  }
  const paths = new Set();
  const program = files.map(({path, source}) => {
    if (paths.has(path)) throw new TypeError('Duplicate submitted Scala path');
    paths.add(path);
    const parsed = parseFile(source, path);
    return {...parsed, path, sourceSha256: sourceDigest(source)};
  });
  const diagnostics = program.flatMap(file => file.diagnostics.map(item => ({
    ...item, path: file.path, status: file.status,
  })));
  const bindings = [];
  const calls = [];
  const expressionTypes = [];
  const report = status => ({
    status, diagnostics, bindings: status === 'ANALYZED' ? bindings : [], calls: status === 'ANALYZED' ? calls : [],
    expressionTypes: status === 'ANALYZED' ? expressionTypes : [], executed: false,
    sources: program.map(({path, sourceSha256}) => ({path, sourceSha256})),
    semanticAnalysis: 'BOUNDED_SUBMITTED_SCALA', reachability: 'NOT_DECIDED', proof: 'NOT_A_PROOF',
  });
  if (diagnostics.length) return report('NOT_ANALYZED');

  const global = new Map();
  for (const {path, functions} of program) {
    for (const fn of functions) {
      if (global.has(fn.name)) {
        diagnostics.push({path, startByte: fn.startByte, code: 'DUPLICATE_OR_OVERLOADED_FUNCTION'});
      }
      global.set(fn.name, {...fn, path});
    }
  }
  if (diagnostics.length) return report('NOT_ANALYZED');

  for (const fn of global.values()) {
    const path = fn.path;
    const location = node => ({path, startByte: node.startByte, endByte: node.endByte});
    const issue = (node, code) => diagnostics.push({path, startByte: node.startByte, code});
    function requireType(node, actual, expected) {
      if (actual !== null && actual !== expected) issue(node, 'TYPE_MISMATCH');
    }
    function declare(scope, symbol) {
      if (scope.has(symbol.name)) issue(symbol, 'DUPLICATE_BINDING');
      else scope.set(symbol.name, {symbol, initialized: false});
    }
    function visit(node, scopes) {
      const type = infer(node, scopes);
      if (type !== null) expressionTypes.push({path, functionName: fn.name, startByte: node.expressionStartByte, endByte: node.expressionEndByte, kind: node.kind, type});
      return type;
    }
    function infer(node, scopes) {
      if (node.kind === 'literal') return node.type;
      if (node.kind === 'block') {
        const local = new Map();
        const nested = [local, ...scopes];
        for (const symbol of node.locals) declare(local, symbol);
        for (const symbol of node.locals) {
          requireType(symbol, visit(symbol.initializer, nested), symbol.declaredType);
          local.get(symbol.name).initialized = true;
        }
        return visit(node.result, nested);
      }
      if (node.kind === 'if') {
        requireType(node.condition, visit(node.condition, scopes), 'Boolean');
        const left = visit(node.whenTrue, scopes);
        const right = visit(node.whenFalse, scopes);
        if (left !== null && right !== null && left !== right) {
          issue(node, 'UNSUPPORTED_BRANCH_TYPE_JOIN');
        }
        return left === right ? left : null;
      }
      if (node.kind === 'not') {
        requireType(node.operand, visit(node.operand, scopes), 'Boolean');
        return 'Boolean';
      }
      if (node.kind === 'binary') {
        const left = visit(node.left, scopes);
        const right = visit(node.right, scopes);
        if (['==', '!='].includes(node.operator)) {
          if (left !== null && right !== null && left !== right) {
            issue(node, 'UNSUPPORTED_MIXED_EQUALITY');
          }
          return 'Boolean';
        }
        const boolean = ['&&', '||'].includes(node.operator);
        const operandType = boolean ? 'Boolean' : 'Int';
        requireType(node.left, left, operandType);
        requireType(node.right, right, operandType);
        return ['+', '-', '*'].includes(node.operator) ? 'Int' : 'Boolean';
      }
      const local = scopes.find(scope => scope.has(node.name))?.get(node.name);
      if (node.kind === 'read') {
        if (!local) {
          issue(node, 'UNRESOLVED_VALUE');
          return null;
        }
        if (!local.initialized) {
          issue(node, 'UNSUPPORTED_UNINITIALIZED_BINDING');
          return null;
        }
        bindings.push({read: location(node), declaration: location(local.symbol)});
        return local.symbol.declaredType;
      }
      const args = node.args.map(arg => visit(arg, scopes));
      const target = global.get(node.name);
      if (local || !target) {
        issue(node, local ? 'NON_CALLABLE_BINDING' : 'UNRESOLVED_CALL');
        return null;
      }
      if (args.length !== target.parameters.length) {
        issue(node, 'ARITY_MISMATCH');
        return null;
      }
      args.forEach((arg, index) => requireType(node.args[index], arg, target.parameters[index].declaredType));
      calls.push({
        call: location(node),
        target: {path: target.path, startByte: target.startByte, endByte: target.endByte},
      });
      return target.returnType;
    }
    const parameters = new Map();
    for (const parameter of fn.parameters) {
      declare(parameters, parameter);
      parameters.get(parameter.name).initialized = true;
    }
    requireType(fn.body, visit(fn.body, [parameters]), fn.returnType);
  }
  return report(diagnostics.length ? 'DIAGNOSTICS' : 'ANALYZED');
}

const maxFlowNodes = 512;

function emptyFlow(source, path, status, diagnostics, dependencyStatus) {
  return {
    schemaVersion: 1,
    language: 'scala',
    languageVersion: 'NOT_DETERMINED',
    status,
    sourcePath: path,
    sourceSha256: sourceDigest(source),
    sourceBytes: Buffer.byteLength(source),
    diagnostics,
    nodes: [],
    controlFlow: {status: 'NOT_RECORDED', successors: []},
    dataFlow: {status: 'NOT_RECORDED', reads: [], reachingDefinitions: 'NOT_DECIDED'},
    dependencies: {status: dependencyStatus, edges: []},
    semanticAnalysis: 'NOT_IMPLEMENTED',
    reachability: 'NOT_DECIDED',
    executed: false,
    proof: 'NOT_A_PROOF',
  };
}

export function analyzeScalaFlow(source, path) {
  const parsed = parseFile(source, path);
  const dependencyStatus = parsed.status === 'REJECTED' ? 'REJECTED'
    : parsed.status === 'PARSED' ? 'NO_EXTERNAL_DEPENDENCY' : 'NOT_RECORDED';
  if (parsed.status !== 'PARSED') return emptyFlow(source, path, parsed.status, parsed.diagnostics, dependencyStatus);
  const nodes = [];
  const successors = [];
  const reads = [];
  function add(kind, startByte, endByte) {
    if (nodes.length >= maxFlowNodes) throw new ParseIssue('UNSUPPORTED', 'Scala flow budget exceeded', startByte);
    const node = {id: 'n' + nodes.length, kind, startByte, endByte};
    nodes.push(node);
    return node;
  }
  function link(from, to, edge) {
    successors.push({from: from.id, to: to.id, edge});
  }
  function walk(node, functionName) {
    if (node.kind === 'literal') return add('LITERAL', node.expressionStartByte, node.expressionEndByte);
    if (node.kind === 'read') {
      reads.push({name: node.name, function: functionName, startByte: node.startByte, endByte: node.endByte});
      return add('READ', node.expressionStartByte, node.expressionEndByte);
    }
    if (node.kind === 'not') {
      const self = add('NOT', node.expressionStartByte, node.expressionEndByte);
      link(self, walk(node.operand, functionName), 'OPERAND');
      return self;
    }
    if (node.kind === 'binary') {
      const self = add('BINARY', node.expressionStartByte, node.expressionEndByte);
      link(self, walk(node.left, functionName), 'LEFT');
      link(self, walk(node.right, functionName), 'RIGHT');
      return self;
    }
    if (node.kind === 'call') {
      const self = add('CALL', node.expressionStartByte, node.expressionEndByte);
      for (const arg of node.args) link(self, walk(arg, functionName), 'ARGUMENT');
      return self;
    }
    if (node.kind === 'if') {
      const self = add('IF', node.expressionStartByte, node.expressionEndByte);
      link(self, walk(node.condition, functionName), 'CONDITION');
      link(self, walk(node.whenTrue, functionName), 'THEN');
      link(self, walk(node.whenFalse, functionName), 'ELSE');
      return self;
    }
    if (node.kind === 'block') {
      const self = add('BLOCK', node.expressionStartByte, node.expressionEndByte);
      let previous = null;
      for (const local of node.locals) {
        const init = walk(local.initializer, functionName);
        const localNode = add('LOCAL', local.startByte, local.endByte);
        link(previous ?? self, localNode, previous ? 'NEXT' : 'ENTER');
        link(localNode, init, 'INIT');
        previous = localNode;
      }
      link(previous ?? self, walk(node.result, functionName), 'RESULT');
      return self;
    }
    throw new ParseIssue('UNSUPPORTED', 'Scala expression is outside the flow subset', node?.startByte ?? 0);
  }
  try {
    for (const fn of parsed.functions) {
      const entry = add('FUNCTION', fn.startByte, fn.bodyEndByte);
      link(entry, walk(fn.body, fn.name), 'BODY');
    }
  } catch (error) {
    if (!(error instanceof ParseIssue)) throw error;
    return emptyFlow(source, path, error.status, [{message: error.message, startByte: error.startByte}], 'NOT_RECORDED');
  }
  return {
    ...emptyFlow(source, path, 'PARSED', [], 'NO_EXTERNAL_DEPENDENCY'),
    nodes,
    controlFlow: {status: 'SYNTACTIC_SUCCESSORS', successors},
    dataFlow: {status: 'SYNTACTIC_MAY_REACHING', reads, reachingDefinitions: 'NOT_DECIDED'},
  };
}

function scalaFlowProfile(id) {
  const limitations = [
    'Syntactic structure of the bounded Scala expression subset only',
    'Successor edges are not an execution trace and reads are not reaching definitions',
    'A rejected import is not recorded as a dependency edge',
    'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
    'Not fixture-qualified and not a compiler',
  ];
  return {
    qualification: 'PARTIAL',
    scope: 'SINGLE_FILE',
    runStatus: 'NOT_EXECUTED',
    limitations,
    profiles: [{
      id,
      qualification: 'PARTIAL',
      platform: 'engineering',
      toolchains: ['TestLab bounded frontend'],
      limitations,
      evidence: {independentQualification: 'NOT_QUALIFIED', fixtures: ['backend/test/scala-bounded-analysis.test.js']},
    }],
  };
}

export function scalaFlowCatalogProfiles() {
  return {
    controlFlow: scalaFlowProfile('scala-bounded-subset-control-flow'),
    dataFlow: scalaFlowProfile('scala-bounded-subset-syntactic-data-flow'),
    dependencies: scalaFlowProfile('scala-bounded-subset-dependencies'),
  };
}
