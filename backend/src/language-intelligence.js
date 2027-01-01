import {createHash} from 'node:crypto';
import {isUtf8} from 'node:buffer';

const definitions = [
  ['c','C','programming',['.c','.h']],
  ['cpp','C++','programming',['.h','.cc','.cpp','.cxx','.hh','.hpp','.hxx']],
  ['rust','Rust','programming',['.rs']],
  ['assembly','Assembly','programming',['.s','.asm','.S']],
  ['zig','Zig','programming',['.zig']],
  ['ada','Ada','programming',['.adb','.ads']],
  ['javascript','JavaScript','programming',['.js','.cjs','.mjs','.jsx']],
  ['typescript','TypeScript','programming',['.ts','.cts','.mts','.tsx']],
  ['dart','Dart','programming',['.dart']],
  ['html','HTML','markup',['.html','.htm']],
  ['css','CSS','stylesheet',['.css']],
  ['webassembly','WebAssembly','binary',['.wasm','.wat']],
  ['go','Go','programming',['.go']],
  ['java','Java','programming',['.java']],
  ['kotlin','Kotlin','programming',['.kt','.kts']],
  ['csharp','C#','programming',['.cs']],
  ['scala','Scala','programming',['.scala','.sc']],
  ['php','PHP','programming',['.php','.phtml']],
  ['ruby','Ruby','programming',['.rb']],
  ['python','Python','programming',['.py','.pyw','.pyi']],
  ['julia','Julia','programming',['.jl']],
  ['r','R','programming',['.r','.R']],
  ['matlab','MATLAB','programming',['.m']],
  ['shell','Shell','programming',['.sh','.bash','.zsh']],
  ['powershell','PowerShell','programming',['.ps1','.psm1','.psd1']],
  ['swift','Swift','programming',['.swift']],
  ['objective-c','Objective-C','programming',['.m']],
  ['haskell','Haskell','programming',['.hs','.lhs']],
  ['elixir','Elixir','programming',['.ex','.exs']],
  ['erlang','Erlang','programming',['.erl','.hrl']],
  ['ocaml','OCaml','programming',['.ml','.mli']],
  ['fsharp','F#','programming',['.fs','.fsi','.fsx']],
  ['clojure','Clojure','programming',['.clj','.cljs','.cljc','.edn']],
  ['sql','SQL','query',['.sql']],
  ['graphql','GraphQL','query',['.graphql','.gql']],
  ['terraform','Terraform','configuration',['.tf','.tfvars']],
  ['yaml','YAML','configuration',['.yaml','.yml']],
  ['dockerfile','Dockerfile','configuration',[]],
  ['protobuf','Protocol Buffers','schema',['.proto']],
  ['solidity','Solidity','programming',['.sol']],
  ['vyper','Vyper','programming',['.vy']],
  ['lua','Lua','programming',['.lua']],
  ['fortran','Fortran','programming',['.f','.for','.f77','.f90','.f95','.f03','.f08']],
  ['cobol','COBOL','programming',['.cob','.cbl']],
  ['verilog','Verilog','hardware-description',['.v','.vh']],
  ['vhdl','VHDL','hardware-description',['.vhd','.vhdl']],
  ['systemverilog','SystemVerilog','hardware-description',['.sv','.svh']],
];

const catalog = new Map(definitions.map(([id,label,kind,extensions]) => [
  id, Object.freeze({id,label,kind,extensions:Object.freeze([...extensions])})
]));
const extensionIndex = new Map();
for (const definition of definitions) {
  const id = definition[0];
  const extensions = definition[3];
  for (const extension of extensions) {
    const key = extension.toLowerCase();
    const current = extensionIndex.get(key) ?? [];
    current.push(id);
    extensionIndex.set(key,current);
  }
}
for (const [key,value] of extensionIndex) extensionIndex.set(key,Object.freeze([...new Set(value)]));

const shebangs = [
  [/^python([0-9]{1,3}(?:\.[0-9]{1,3}){0,2})?$/,'python'],
  [/^node$/,'javascript'],
  [/^(?:bash|zsh|sh|dash)$/,'shell'],
  [/^pwsh$/,'powershell'],
  [/^ruby([0-9]{1,3}(?:\.[0-9]{1,3}){0,2})?$/,'ruby'],
  [/^php([0-9]{1,3}(?:\.[0-9]{1,3}){0,2})?$/,'php'],
  [/^lua([0-9]{1,3}(?:\.[0-9]{1,3}){0,2})?$/,'lua'],
  [/^julia$/,'julia'],
  [/^Rscript$/,'r'],
  [/^swift$/,'swift'],
  [/^dart$/,'dart'],
  [/^escript$/,'erlang'],
  [/^elixir$/,'elixir'],
  [/^(?:runghc|runhaskell)$/,'haskell'],
  [/^ocaml$/,'ocaml'],
  [/^clojure$/,'clojure'],
];

const validPath = path => typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
  path.isWellFormed() && !/[\\\x00-\x1f\x7f]/.test(path) && !path.startsWith('/') &&
  path.split('/').every(part => part && part !== '.' && part !== '..');

function bytesOf(value) {
  const string = typeof value === 'string';
  if (!string && !(value instanceof Uint8Array)) throw new TypeError('Source bytes are required');
  const length = string ? Buffer.byteLength(value,'utf8') : value.byteLength;
  if (length > 64 * 1024 * 1024) throw new RangeError('Language identification input exceeds 64 MiB');
  if (string && !value.isWellFormed()) throw new TypeError('Well-formed UTF-8 source required');
  return string ? Buffer.from(value,'utf8') : Buffer.from(value);
}

function candidatesForPath(path) {
  const name = path.slice(path.lastIndexOf('/') + 1);
  if (/^(?:Dockerfile|Containerfile)(?:\..*)?$/i.test(name)) return ['dockerfile'];
  if (name.toLowerCase() === 'makefile' || name.toLowerCase() === 'gnu makefile') return [];
  const dot = name.lastIndexOf('.');
  if (dot <= 0) return [];
  const extension = name.slice(dot).toLowerCase();
  // Uppercase preprocessed assembly (.S) normalizes to the same suffix as .s.
  // Resolve the architecture-neutral assembly family explicitly.
  if (extension === '.s' || extension === '.asm') return ['assembly'];
  return [...(extensionIndex.get(extension) ?? [])];
}

function shebangInterpreter(firstLine) {
  if (!firstLine?.startsWith('#!')) return null;
  if (!/^#![\t\x20-\x7e]*$/.test(firstLine)) return null;
  const invocation = firstLine.slice(2).trim();
  if (!invocation) return null;
  const words = invocation.split(/[ \t]+/);
  const basename = word => word.slice(word.lastIndexOf('/') + 1);
  let interpreter = basename(words[0]);
  if (interpreter === 'env') {
    const command = words[words[1] === '-S' ? 2 : 1];
    // Assignments and env option values may themselves end in interpreter names.
    if (!command || command.startsWith('-') || command.includes('=')) return null;
    interpreter = basename(command);
  }
  for (const [pattern, language] of shebangs) {
    const match = pattern.exec(interpreter);
    if (match) return {language, interpreter, requestedVersion: match[1]};
  }
  return null;
}

// A truncated line must never look like a complete directive. Retain just
// the first two bounded lines for explicit format and interpreter evidence.
function initialLines(source) {
  const prefix = source.subarray(0, 8192);
  const lines = [];
  let start = 0;
  for (let index = 0; index < 2; index++) {
    const newline = prefix.indexOf(10, start);
    if (newline < 0 && prefix.length !== source.length) break;
    const end = newline < 0 ? prefix.length : newline;
    if (end - start > 514) break;
    lines.push(prefix.toString('utf8', start, end).replace(/\r$/, ''));
    if (newline < 0) break;
    start = newline + 1;
  }
  return lines;
}

function declaredFormat(language, lines, shebang, evidence) {
  const [first, second] = lines;
  let dialect;
  if (language === 'shell' && ['bash', 'dash', 'zsh'].includes(shebang?.interpreter)) {
    dialect = shebang.interpreter;
  } else if (language === 'protobuf') {
    dialect = /^[ \t]*syntax[ \t]*=[ \t]*(["'])(proto[23])\1[ \t]*;[ \t]*$/.exec(first)?.[2];
  }
  if (dialect) {
    evidence.push({kind: 'DIALECT', value: dialect});
    return {dialect};
  }
  if (language === 'yaml' && /^---[ \t]*$/.test(second)) {
    const version = /^%YAML[ \t]+(1\.[12])[ \t]*$/.exec(first)?.[1];
    if (version) {
      evidence.push({kind: 'DECLARED_YAML_VERSION', value: version});
      return {languageVersion: version};
    }
  }
  return {};
}

function result(status,candidates,evidence,extra={}) {
  const unique = [...new Set(candidates)];
  return Object.freeze({
    schemaVersion:1,
    status,
    language:status === 'IDENTIFIED' ? unique[0] : null,
    candidates:Object.freeze(unique),
    dialect:status === 'IDENTIFIED' && unique[0] === 'sql' ? 'UNKNOWN_SQL_DIALECT' :
      status === 'IDENTIFIED' && unique[0] === 'assembly' ? 'ARCHITECTURE_REQUIRED' : 'NOT_DETERMINED',
    languageVersion:'NOT_DETERMINED',
    framework:'NOT_DETERMINED',
    evidence:Object.freeze(evidence.map(item=>Object.freeze(item))),
    ...extra
  });
}

/**
 * Deterministic source classification only. This does not parse grammar,
 * infer semantic meaning, or claim a compiler/runtime version.
 */
export function identifySourceLanguage({path,bytes,declaredLanguage}={}) {
  if (!validPath(path)) throw new TypeError('A canonical relative source path is required');
  const source = bytesOf(bytes);
  const sourceSha256 = createHash('sha256').update(source).digest('hex');
  const identify = (status,candidates,evidence,extra={}) => result(status,candidates,evidence,{
    sourcePath:path,sourceBytes:source.length,sourceSha256,...extra
  });
  if (declaredLanguage !== undefined && !catalog.has(declaredLanguage)) {
    throw new TypeError('Declared language is not in the supported identification catalog');
  }
  const extensionCandidates = candidatesForPath(path);
  const evidence = [];
  if (declaredLanguage) evidence.push({kind:'DECLARED_LANGUAGE',value:declaredLanguage});
  if (extensionCandidates.length) {
    const name = path.slice(path.lastIndexOf('/') + 1);
    const special = /^(?:Dockerfile|Containerfile)(?:\..*)?$/i.test(name);
    evidence.push({kind:'FILE_EXTENSION', value:special ? name : name.slice(name.lastIndexOf('.'))});
  }
  const binaryWasm = source.length >= 4 && source.subarray(0,4).equals(Buffer.from([0,0x61,0x73,0x6d]));
  if (binaryWasm) {
    const wasmCandidates = [...extensionCandidates];
    if (declaredLanguage && !wasmCandidates.includes(declaredLanguage)) wasmCandidates.push(declaredLanguage);
    if (wasmCandidates.some(id => id !== 'webassembly')) wasmCandidates.push('webassembly');
    const binaryEvidence = [{kind:'BINARY_MAGIC',value:'\\0asm'}, ...evidence];
    if (wasmCandidates.some(id => id !== 'webassembly')) return identify('CONFLICT',wasmCandidates,binaryEvidence,{sourceKind:'BINARY'});
    if (source.length >= 8 && source.readUInt32LE(4) === 1) {
      binaryEvidence.push({kind:'BINARY_FORMAT_VERSION',value:'1'});
    }
    return identify('IDENTIFIED',['webassembly'],binaryEvidence,{sourceKind:'BINARY'});
  }
  // Validate every submitted byte without decoding the full input to a
  // second 64 MiB string. WebAssembly magic is handled before the NUL gate.
  if (source.includes(0) || !isUtf8(source)) {
    return identify('UNIDENTIFIED',[],[{kind:'DECODING',value:'INVALID_UTF8_OR_BINARY'}],{sourceKind:'NON_TEXT'});
  }
  const lines = initialLines(source);
  const interpreter = shebangInterpreter(lines[0]);
  const shebang = interpreter?.language;
  if (shebang) {
    evidence.push({kind:'SHEBANG',value:shebang});
    evidence.push({kind:'INTERPRETER',value:interpreter.interpreter});
    if (interpreter.requestedVersion) {
      evidence.push({kind:'REQUESTED_INTERPRETER_VERSION',value:interpreter.requestedVersion});
    }
  }
  const candidates = [...extensionCandidates];
  if (shebang && !candidates.includes(shebang)) candidates.push(shebang);
  if (declaredLanguage && !candidates.includes(declaredLanguage)) candidates.push(declaredLanguage);
  if (candidates.length > 1) return identify('CONFLICT',candidates,evidence,{sourceKind:'TEXT'});
  if (candidates.length === 1) {
    const format = declaredFormat(candidates[0], lines, interpreter, evidence);
    return identify('IDENTIFIED',candidates,evidence,{sourceKind:'TEXT',...format});
  }
  return identify('UNIDENTIFIED',[],evidence,{sourceKind:'TEXT'});
}

export function listLanguageCatalog() {
  return [...catalog.values()].map(item=>({...item,extensions:[...item.extensions]}));
}
