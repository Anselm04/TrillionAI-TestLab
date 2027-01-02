import {createHash} from 'node:crypto';

const hash = value => createHash('sha256').update(value).digest('hex');
const maxSource = 64 * 1024;

const dialects = new Map([
  ['julia', {extensions: ['.jl']}],
  ['r', {extensions: ['.r', '.R']}],
  ['matlab', {extensions: ['.m']}],
  ['powershell', {extensions: ['.ps1', '.psm1', '.psd1']}],
  ['swift', {extensions: ['.swift']}],
  ['objective-c', {extensions: ['.m']}],
  ['haskell', {extensions: ['.hs']}],
  ['elixir', {extensions: ['.ex', '.exs']}],
  ['erlang', {extensions: ['.erl']}],
  ['ocaml', {extensions: ['.ml']}],
  ['fsharp', {extensions: ['.fs', '.fsx']}],
  ['clojure', {extensions: ['.clj', '.cljs']}],
  ['terraform', {extensions: ['.tf']}],
  ['solidity', {extensions: ['.sol']}],
  ['vyper', {extensions: ['.vy']}],
  ['fortran', {extensions: ['.f90', '.f95', '.f03', '.f08']}],
  ['cobol', {extensions: ['.cob', '.cbl']}],
  ['verilog', {extensions: ['.v']}],
  ['vhdl', {extensions: ['.vhd', '.vhdl']}],
  ['systemverilog', {extensions: ['.sv']}],
]);

const blockers = /\b(?:import|include|require|using|package|library|open)\b|#include|\buse\b/;
const outside = /\b(?:while|for|loop|class|struct|match|case)\b|@/;

class Syntax extends Error {
  constructor(message, startByte, status = 'SYNTAX_ERROR') {
    super(message);
    this.status = status;
    this.startByte = startByte;
  }
}

class Scan {
  constructor(source) { this.s = source; this.i = 0; }
  skip() {
    while (this.i < this.s.length) {
      const char = this.s[this.i];
      if (char === ' ' || char === '\t' || char === '\r' || char === '\n') { this.i += 1; continue; }
      if (char === '#' || (char === '/' && this.s[this.i + 1] === '/')) {
        while (this.i < this.s.length && this.s[this.i] !== '\n') this.i += 1;
        continue;
      }
      break;
    }
  }
  starts(text) { this.skip(); return this.s.startsWith(text, this.i); }
  expect(text) {
    if (!this.starts(text)) throw new Syntax('Expected ' + text, this.i);
    const start = this.i;
    this.i += text.length;
    return {start, end: this.i};
  }
  ident(dollar = false) {
    this.skip();
    const start = this.i;
    if (dollar && this.s[this.i] === '$') this.i += 1;
    if (!/[A-Za-z_]/.test(this.s[this.i] ?? '')) throw new Syntax('Expected a name', this.i);
    this.i += 1;
    while (/[A-Za-z0-9_]/.test(this.s[this.i] ?? '')) this.i += 1;
    return {name: this.s.slice(start, this.i), startByte: start, endByte: this.i};
  }
  rest() { this.skip(); return this.i < this.s.length; }
}

function extensionOf(path) {
  const name = path.slice(path.lastIndexOf('/') + 1);
  const dot = name.lastIndexOf('.');
  return dot <= 0 ? '' : name.slice(dot);
}

function base(language, source, path, status, diagnostics, extra) {
  return {
    schemaVersion: 1, status, language, dialect: 'bounded-' + language + '-subset-1',
    languageVersion: 'NOT_DETERMINED', semanticAnalysis: 'NOT_IMPLEMENTED', executed: false,
    nativeExecution: 'NOT_PERFORMED', proof: 'NOT_A_PROOF', implementationLinked: false,
    reachingDefinitions: 'NOT_DECIDED', sourcePath: path, sourceSha256: hash(source),
    sourceBytes: Buffer.byteLength(source), diagnostics, functions: [], symbols: [],
    controlFlow: {status: 'NOT_RECORDED', successors: []},
    dataFlow: {status: 'NOT_RECORDED', reads: []},
    dependencies: status === 'REJECTED'
      ? {status: 'REJECTED_NOT_FOLLOWED', edges: [{status: 'NOT_FOLLOWED', startByte: diagnostics[0]?.startByte ?? 0}]}
      : {status: 'NO_EXTERNAL_DEPENDENCY', edges: []},
    completedCapabilities: [],
    ...extra,
  };
}

function failed(language, source, path, error) {
  const diagnostic = {severity: 'error', message: error.message, startByte: error.startByte ?? 0, endByte: error.startByte ?? 0};
  return base(language, source, path, error.status ?? 'SYNTAX_ERROR', [diagnostic]);
}

function readOf(token) {
  return {name: token.name, startByte: token.startByte, endByte: token.endByte, resolution: 'NOT_DECIDED'};
}

function flow(condition, thenNode, elseNode) {
  const successors = [];
  if (thenNode) successors.push({from: condition.id, to: thenNode.id, edge: 'THEN'});
  if (elseNode) successors.push({from: condition.id, to: elseNode.id, edge: 'ELSE'});
  return {status: 'SYNTACTIC_SUCCESSORS', successors};
}

function done(language, source, path, functions, symbols, controlFlow, reads) {
  return {
    ...base(language, source, path, 'PARSED', []),
    functions, symbols, controlFlow, dataFlow: {status: 'SYNTACTIC_MAY_REACHING', reads, reachingDefinitions: 'NOT_DECIDED'},
    completedCapabilities: ['DECLARATIONS', 'DECLARATION_RANGES'],
  };
}

function parseComparison(scan, parameter) {
  const left = scan.ident(parameter.startsWith('$'));
  if (left.name !== parameter) throw new Syntax('Comparison is outside the bounded subset', left.startByte);
  scan.skip();
  if (scan.starts('-gt')) scan.expect('-gt');
  else if (scan.starts('>')) scan.expect('>');
  else throw new Syntax('Comparison is outside the bounded subset', scan.i);
  scan.skip();
  if (!scan.starts('0')) throw new Syntax('Only a zero comparison is in the bounded subset', scan.i);
  scan.expect('0');
  return readOf(left);
}

function parseReturned(scan, parameter) {
  if (scan.starts('0')) {
    scan.expect('0');
    return {id: 'return-zero', kind: 'RETURN', reads: []};
  }
  if (scan.starts('return')) {
    scan.expect('return');
    if (scan.starts('(')) {
      scan.expect('(');
      if (scan.starts('0')) {
        scan.expect('0');
        scan.expect(')');
        return {id: 'return-zero', kind: 'RETURN', reads: []};
      }
      const name = scan.ident(parameter.startsWith('$'));
      scan.expect(')');
      if (name.name !== parameter) throw new Syntax('Return is outside the bounded subset', name.startByte);
      return {id: 'return-name', kind: 'RETURN', reads: [readOf(name)]};
    }
    if (scan.starts('0')) {
      scan.expect('0');
      return {id: 'return-zero', kind: 'RETURN', reads: []};
    }
    const name = scan.ident(parameter.startsWith('$'));
    if (name.name !== parameter) throw new Syntax('Return is outside the bounded subset', name.startByte);
    return {id: 'return-name', kind: 'RETURN', reads: [readOf(name)]};
  }
  const name = scan.ident(parameter.startsWith('$'));
  if (name.name !== parameter) throw new Syntax('Result is outside the bounded subset', name.startByte);
  return {id: 'result-name', kind: 'RESULT', reads: [readOf(name)]};
}

function parseIfReturn(scan, parameter, closer) {
  const condition = scan.expect('if');
  if (scan.starts('(')) {
    scan.expect('(');
    parseComparison(scan, parameter);
    scan.expect(')');
  } else parseComparison(scan, parameter);
  if (scan.starts('{')) {
    scan.expect('{');
    const thenNode = parseReturned(scan, parameter);
    if (scan.starts(';')) scan.expect(';');
    scan.expect('}');
    scan.expect('else');
    scan.expect('{');
    const elseNode = parseReturned(scan, parameter);
    if (scan.starts(';')) scan.expect(';');
    scan.expect('}');
    return {condition: {id: 'if', startByte: condition.start, endByte: condition.end}, thenNode, elseNode,
      reads: [...thenNode.reads, ...elseNode.reads]};
  }
  if (scan.starts('do')) scan.expect('do');
  else if (scan.starts('then')) scan.expect('then');
  else if (scan.starts(':')) scan.expect(':');
  const thenNode = parseReturned(scan, parameter);
  if (scan.starts(';')) scan.expect(';');
  if (!scan.starts('else')) throw new Syntax('Expected else', scan.i);
  scan.expect('else');
  if (scan.starts('{')) scan.expect('{');
  if (scan.starts(':')) scan.expect(':');
  const elseNode = parseReturned(scan, parameter);
  if (scan.starts(';')) scan.expect(';');
  if (closer === 'end' || closer === 'end-if') scan.expect('end');
  if (closer === 'end-if') scan.expect('if');
  return {condition: {id: 'if', startByte: condition.start, endByte: condition.end}, thenNode, elseNode,
    reads: [...thenNode.reads, ...elseNode.reads]};
}

function functionSymbol(name, parameter) {
  return [
    {name: name.name, kind: 'FUNCTION', startByte: name.startByte, endByte: name.endByte},
    {name: parameter.name, kind: 'PARAMETER', startByte: parameter.startByte, endByte: parameter.endByte},
  ];
}

function parseBraceFunction(language, source, path, header) {
  const scan = new Scan(source);
  header(scan);
  const name = scan.ident(language === 'powershell');
  if (language === 'powershell') scan.expect('(');
  else if (language === 'swift') {
    scan.expect('(');
  } else scan.expect('(');
  const parameter = language === 'swift'
    ? (() => { const item = scan.ident(); scan.expect(':'); scan.expect('Int'); return item; })()
    : language === 'solidity'
      ? (() => { scan.expect('int'); return scan.ident(); })()
      : language === 'objective-c'
        ? (() => { scan.expect('int'); return scan.ident(); })()
        : language === 'powershell'
          ? scan.ident(true)
          : scan.ident();
  scan.expect(')');
  if (language === 'swift') { scan.expect('->'); scan.expect('Int'); }
  if (language === 'solidity') { scan.expect('returns'); scan.expect('('); scan.expect('int'); scan.expect(')'); }
  if (language === 'r') scan.expect('{');
  else scan.expect('{');
  const parsed = parseIfReturn(scan, parameter.name, 'brace');
  scan.expect('}');
  if (scan.rest()) throw new Syntax('Trailing source is outside the bounded subset', scan.i);
  return done(language, source, path, [{name: name.name, parameters: [parameter], startByte: name.startByte, endByte: name.endByte}],
    functionSymbol(name, parameter), flow(parsed.condition, parsed.thenNode, parsed.elseNode),
    [readOf({...parameter, name: parameter.name}), ...parsed.reads]);
}

function parseEndFunction(language, source, path) {
  const scan = new Scan(source);
  if (language === 'elixir') scan.expect('def');
  else if (language === 'matlab') scan.expect('function');
  else scan.expect('function');
  let result = null;
  let name;
  let parameter;
  if (language === 'matlab') {
    result = scan.ident();
    scan.expect('=');
    name = scan.ident();
    scan.expect('(');
    parameter = scan.ident();
    scan.expect(')');
    const condition = scan.expect('if');
    parseComparison(scan, parameter.name);
    const thenTarget = scan.ident();
    if (thenTarget.name !== result.name) throw new Syntax('Assignment is outside the bounded subset', thenTarget.startByte);
    scan.expect('=');
    const thenRead = scan.ident();
    if (thenRead.name !== parameter.name) throw new Syntax('Assignment is outside the bounded subset', thenRead.startByte);
    if (scan.starts(';')) scan.expect(';');
    scan.expect('else');
    const elseTarget = scan.ident();
    if (elseTarget.name !== result.name) throw new Syntax('Assignment is outside the bounded subset', elseTarget.startByte);
    scan.expect('=');
    scan.expect('0');
    if (scan.starts(';')) scan.expect(';');
    scan.expect('end');
    scan.expect('end');
    if (scan.rest()) throw new Syntax('Trailing source is outside the bounded subset', scan.i);
    const symbols = [...functionSymbol(name, parameter), {name: result.name, kind: 'RESULT', startByte: result.startByte, endByte: result.endByte}];
    return done(language, source, path, [{name: name.name, parameters: [parameter], startByte: name.startByte, endByte: name.endByte}],
      symbols, flow({id: 'if', startByte: condition.start, endByte: condition.end}, {id: 'assign-then'}, {id: 'assign-else'}),
      [readOf(thenRead)]);
  } else {
    name = scan.ident();
    scan.expect('(');
    parameter = scan.ident();
    scan.expect(')');
  }
  if (language === 'elixir') scan.expect('do');
  const parsed = parseIfReturn(scan, parameter.name, 'end');
  scan.expect('end');
  if (scan.rest()) throw new Syntax('Trailing source is outside the bounded subset', scan.i);
  const symbols = functionSymbol(name, parameter);
  if (result) symbols.push({name: result.name, kind: 'RESULT', startByte: result.startByte, endByte: result.endByte});
  return done(language, source, path, [{name: name.name, parameters: [parameter], startByte: name.startByte, endByte: name.endByte}],
    symbols, flow(parsed.condition, parsed.thenNode, parsed.elseNode), parsed.reads);
}

function parseExpressionFunction(language, source, path) {
  const scan = new Scan(source);
  if (language !== 'haskell') scan.expect('let');
  const name = scan.ident();
  const parameter = scan.ident();
  scan.expect('=');
  scan.expect('if');
  const comparison = parseComparison(scan, parameter.name);
  scan.expect('then');
  const thenNode = parseReturned(scan, parameter.name);
  scan.expect('else');
  const elseNode = parseReturned(scan, parameter.name);
  if (scan.rest()) throw new Syntax('Trailing source is outside the bounded subset', scan.i);
  return done(language, source, path, [{name: name.name, parameters: [parameter], startByte: name.startByte, endByte: name.endByte}],
    functionSymbol(name, parameter),
    flow({id: 'if', startByte: source.indexOf('if'), endByte: source.indexOf('if') + 2}, thenNode, elseNode),
    [comparison, ...thenNode.reads, ...elseNode.reads]);
}

function parseErlang(source, path) {
  const scan = new Scan(source);
  const name = scan.ident();
  scan.expect('(');
  const parameter = scan.ident();
  scan.expect(')');
  scan.expect('->');
  const condition = scan.expect('if');
  parseComparison(scan, parameter.name);
  scan.expect('->');
  const thenNode = parseReturned(scan, parameter.name);
  scan.expect(';');
  scan.expect('true');
  scan.expect('->');
  const elseNode = parseReturned(scan, parameter.name);
  scan.expect('end');
  scan.expect('.');
  if (scan.rest()) throw new Syntax('Trailing source is outside the bounded subset', scan.i);
  return done('erlang', source, path, [{name: name.name, parameters: [parameter], startByte: name.startByte, endByte: name.endByte}],
    functionSymbol(name, parameter), flow({id: 'if', startByte: condition.start, endByte: condition.end}, thenNode, elseNode),
    [readOf(parameter), ...thenNode.reads, ...elseNode.reads]);
}

function parseClojure(source, path) {
  const scan = new Scan(source);
  scan.expect('(');
  scan.expect('defn');
  const name = scan.ident();
  scan.expect('[');
  const parameter = scan.ident();
  scan.expect(']');
  scan.expect('(');
  scan.expect('if');
  scan.expect('(');
  scan.expect('>');
  const comparison = scan.ident();
  if (comparison.name !== parameter.name) throw new Syntax('Comparison is outside the bounded subset', comparison.startByte);
  scan.expect('0');
  scan.expect(')');
  const thenNode = parseReturned(scan, parameter.name);
  const elseNode = parseReturned(scan, parameter.name);
  scan.expect(')');
  scan.expect(')');
  if (scan.rest()) throw new Syntax('Trailing source is outside the bounded subset', scan.i);
  return done('clojure', source, path, [{name: name.name, parameters: [parameter], startByte: name.startByte, endByte: name.endByte}],
    functionSymbol(name, parameter), flow({id: 'if', startByte: source.indexOf('if'), endByte: source.indexOf('if') + 2}, thenNode, elseNode),
    [readOf(comparison), ...thenNode.reads, ...elseNode.reads]);
}

function parseVyper(source, path) {
  const scan = new Scan(source);
  scan.expect('def');
  const name = scan.ident();
  scan.expect('(');
  const parameter = scan.ident();
  scan.expect(':');
  scan.expect('int128');
  scan.expect(')');
  scan.expect('->');
  scan.expect('int128');
  scan.expect(':');
  const parsed = parseIfReturn(scan, parameter.name, 'indent');
  if (scan.rest()) throw new Syntax('Trailing source is outside the bounded subset', scan.i);
  return done('vyper', source, path, [{name: name.name, parameters: [parameter], startByte: name.startByte, endByte: name.endByte}],
    functionSymbol(name, parameter), flow(parsed.condition, parsed.thenNode, parsed.elseNode), parsed.reads);
}

function parseFortran(source, path) {
  const scan = new Scan(source);
  scan.expect('function');
  const name = scan.ident();
  scan.expect('(');
  const parameter = scan.ident();
  scan.expect(')');
  scan.expect('result');
  scan.expect('(');
  const result = scan.ident();
  scan.expect(')');
  scan.expect('if');
  scan.expect('(');
  parseComparison(scan, parameter.name);
  scan.expect(')');
  scan.expect('then');
  const target = scan.ident();
  if (target.name !== result.name) throw new Syntax('Assignment is outside the bounded subset', target.startByte);
  scan.expect('=');
  const thenRead = scan.ident();
  if (thenRead.name !== parameter.name) throw new Syntax('Assignment is outside the bounded subset', thenRead.startByte);
  scan.expect('else');
  const other = scan.ident();
  if (other.name !== result.name) throw new Syntax('Assignment is outside the bounded subset', other.startByte);
  scan.expect('=');
  scan.expect('0');
  scan.expect('end');
  scan.expect('if');
  scan.expect('end');
  scan.expect('function');
  const closing = scan.ident();
  if (closing.name !== name.name) throw new Syntax('Function closer does not match', closing.startByte);
  if (scan.rest()) throw new Syntax('Trailing source is outside the bounded subset', scan.i);
  const symbols = [...functionSymbol(name, parameter), {name: result.name, kind: 'RESULT', startByte: result.startByte, endByte: result.endByte}];
  return done('fortran', source, path, [{name: name.name, parameters: [parameter], startByte: name.startByte, endByte: name.endByte}],
    symbols, flow({id: 'if', startByte: source.indexOf('if'), endByte: source.indexOf('if') + 2},
      {id: 'assign-then'}, {id: 'assign-else'}), [readOf(thenRead)]);
}

function parseVhdl(source, path) {
  const scan = new Scan(source);
  scan.expect('function');
  const name = scan.ident();
  scan.expect('(');
  const parameter = scan.ident();
  scan.expect(':');
  scan.expect('integer');
  scan.expect(')');
  scan.expect('return');
  scan.expect('integer');
  scan.expect('is');
  scan.expect('begin');
  const parsed = parseIfReturn(scan, parameter.name, 'end-if');
  scan.expect(';');
  scan.expect('end');
  scan.expect('function');
  scan.expect(';');
  if (scan.rest()) throw new Syntax('Trailing source is outside the bounded subset', scan.i);
  return done('vhdl', source, path, [{name: name.name, parameters: [parameter], startByte: name.startByte, endByte: name.endByte}],
    functionSymbol(name, parameter), flow(parsed.condition, parsed.thenNode, parsed.elseNode), parsed.reads);
}

function parseVerilog(language, source, path) {
  const scan = new Scan(source);
  scan.expect('function');
  scan.expect('int');
  const name = scan.ident();
  let parameter;
  if (language === 'systemverilog') {
    scan.expect('(');
    scan.expect('int');
    parameter = scan.ident();
    scan.expect(')');
    scan.expect(';');
  } else {
    scan.expect(';');
    scan.expect('input');
    scan.expect('int');
    parameter = scan.ident();
    scan.expect(';');
  }
  scan.expect('if');
  scan.expect('(');
  parseComparison(scan, parameter.name);
  scan.expect(')');
  const assigned = scan.ident();
  if (assigned.name !== name.name) throw new Syntax('Assignment is outside the bounded subset', assigned.startByte);
  scan.expect('=');
  const thenRead = scan.ident();
  if (thenRead.name !== parameter.name) throw new Syntax('Assignment is outside the bounded subset', thenRead.startByte);
  scan.expect(';');
  scan.expect('else');
  const other = scan.ident();
  if (other.name !== name.name) throw new Syntax('Assignment is outside the bounded subset', other.startByte);
  scan.expect('=');
  scan.expect('0');
  scan.expect(';');
  scan.expect('endfunction');
  if (scan.rest()) throw new Syntax('Trailing source is outside the bounded subset', scan.i);
  return done(language, source, path, [{name: name.name, parameters: [parameter], startByte: name.startByte, endByte: name.endByte}],
    functionSymbol(name, parameter), flow({id: 'if', startByte: source.indexOf('if'), endByte: source.indexOf('if') + 2},
      {id: 'assign-then'}, {id: 'assign-else'}), [readOf(thenRead)]);
}

function parseCobol(source, path) {
  const scan = new Scan(source);
  const name = scan.ident();
  scan.expect('.');
  const condition = scan.expect('IF');
  const parameter = scan.ident();
  scan.expect('>');
  scan.expect('0');
  scan.expect('THEN');
  scan.expect('MOVE');
  const moved = scan.ident();
  if (moved.name !== parameter.name) throw new Syntax('MOVE is outside the bounded subset', moved.startByte);
  scan.expect('TO');
  const target = scan.ident();
  scan.expect('ELSE');
  scan.expect('MOVE');
  scan.expect('0');
  scan.expect('TO');
  const other = scan.ident();
  if (other.name !== target.name) throw new Syntax('MOVE is outside the bounded subset', other.startByte);
  scan.expect('END-IF');
  scan.expect('.');
  if (scan.rest()) throw new Syntax('Trailing source is outside the bounded subset', scan.i);
  return done('cobol', source, path, [{name: name.name, parameters: [parameter], startByte: name.startByte, endByte: name.endByte}],
    [{name: name.name, kind: 'PARAGRAPH', startByte: name.startByte, endByte: name.endByte},
      {name: parameter.name, kind: 'DATA_NAME', startByte: parameter.startByte, endByte: parameter.endByte},
      {name: target.name, kind: 'DATA_NAME', startByte: target.startByte, endByte: target.endByte}],
    flow({id: 'if', startByte: condition.start, endByte: condition.end}, {id: 'move-then'}, {id: 'move-else'}),
    [readOf(moved)]);
}

function parseTerraform(source, path) {
  const scan = new Scan(source);
  scan.expect('variable');
  scan.expect('"');
  const name = scan.ident();
  scan.expect('"');
  scan.expect('{');
  scan.expect('type');
  scan.expect('=');
  scan.expect('number');
  scan.expect('default');
  scan.expect('=');
  scan.expect('1');
  scan.expect('}');
  if (scan.rest()) throw new Syntax('Trailing source is outside the bounded subset', scan.i);
  return done('terraform', source, path, [{name: name.name, parameters: [], startByte: name.startByte, endByte: name.endByte}],
    [{name: name.name, kind: 'VARIABLE', startByte: name.startByte, endByte: name.endByte}],
    {status: 'NOT_RECORDED', successors: []}, []);
}

function parseR(source, path) {
  const scan = new Scan(source);
  const name = scan.ident();
  scan.expect('<-');
  scan.expect('function');
  scan.expect('(');
  const parameter = scan.ident();
  scan.expect(')');
  scan.expect('{');
  const parsed = parseIfReturn(scan, parameter.name, 'brace');
  scan.expect('}');
  if (scan.rest()) throw new Syntax('Trailing source is outside the bounded subset', scan.i);
  return done('r', source, path, [{name: name.name, parameters: [parameter], startByte: name.startByte, endByte: name.endByte}],
    functionSymbol(name, parameter), flow(parsed.condition, parsed.thenNode, parsed.elseNode), parsed.reads);
}

const parsers = {
  julia: (source, path) => parseEndFunction('julia', source, path),
  matlab: (source, path) => parseEndFunction('matlab', source, path),
  elixir: (source, path) => parseEndFunction('elixir', source, path),
  r: parseR,
  powershell: (source, path) => parseBraceFunction('powershell', source, path, scan => scan.expect('function')),
  swift: (source, path) => parseBraceFunction('swift', source, path, scan => scan.expect('func')),
  'objective-c': (source, path) => parseBraceFunction('objective-c', source, path, scan => scan.expect('int')),
  solidity: (source, path) => parseBraceFunction('solidity', source, path, scan => scan.expect('function')),
  haskell: (source, path) => parseExpressionFunction('haskell', source, path),
  ocaml: (source, path) => parseExpressionFunction('ocaml', source, path),
  fsharp: (source, path) => parseExpressionFunction('fsharp', source, path),
  erlang: parseErlang,
  clojure: parseClojure,
  vyper: parseVyper,
  fortran: parseFortran,
  vhdl: parseVhdl,
  verilog: (source, path) => parseVerilog('verilog', source, path),
  systemverilog: (source, path) => parseVerilog('systemverilog', source, path),
  cobol: parseCobol,
  terraform: parseTerraform,
};

function validate(language, source, path) {
  const spec = dialects.get(language);
  if (!spec) throw new TypeError('Unregistered grammar subset');
  if (typeof path !== 'string' || path.length > 4096 || path.startsWith('/') || path.includes('\\') ||
      /[\x00-\x1f\x7f]/.test(path) || path.split('/').some(part => !part || part === '.' || part === '..')) {
    throw new TypeError('Canonical relative source path required');
  }
  if (!spec.extensions.includes(extensionOf(path))) throw new TypeError('Extension is outside the grammar subset');
  if (typeof source !== 'string' || Buffer.byteLength(source) !== source.length || source.length < 1 || source.length > maxSource) {
    throw new TypeError('Grammar subset source must be bounded ASCII');
  }
  if ([...source].some(char => char.charCodeAt(0) > 126)) throw new TypeError('Grammar subset source must be bounded ASCII');
}

export const grammarBoundedLanguageIds = [...dialects.keys()];

export function analyzeGrammarSubset(language, source, path) {
  validate(language, source, path);
  const blockedAt = source.search(blockers);
  if (blockedAt >= 0) {
    return base(language, source, path, 'REJECTED', [{
      severity: 'error', message: 'External declarations are outside the submitted scope', startByte: blockedAt, endByte: blockedAt,
    }]);
  }
  const unsupportedAt = source.search(outside);
  if (unsupportedAt >= 0) {
    return base(language, source, path, 'UNSUPPORTED', [{
      severity: 'error', message: 'Construct is outside the bounded subset', startByte: unsupportedAt, endByte: unsupportedAt,
    }]);
  }
  try {
    return parsers[language](source, path);
  } catch (error) {
    if (error instanceof Syntax) return failed(language, source, path, error);
    throw error;
  }
}

function profile(language, suffix) {
  const limitations = [
    'Bounded single-file subset only. This is not the language, a compiler, or an execution.',
    'Imports and external names are rejected and are not followed.',
    'Successor edges are not an execution trace. Reads are not reaching definitions.',
    'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
  ];
  return {
    qualification: 'PARTIAL', scope: 'SINGLE_FILE', runStatus: 'NOT_EXECUTED', limitations,
    profiles: [{
      id: language + '-bounded-subset-' + suffix, qualification: 'PARTIAL', platform: 'engineering',
      toolchains: ['TestLab bounded frontend'], limitations,
      evidence: {independentQualification: 'NOT_QUALIFIED', fixtures: ['backend/test/grammar-bounded-subset.test.js']},
    }],
  };
}

export function grammarBoundedSyntaxProfile(language) {
  return profile(language, 'syntax').profiles[0];
}

export function grammarBoundedFlowProfiles(language) {
  return {
    controlFlow: profile(language, 'control-flow'),
    dataFlow: profile(language, 'syntactic-data-flow'),
    dependencies: profile(language, 'dependencies'),
  };
}
