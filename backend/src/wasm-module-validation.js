import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {posix} from 'node:path';
import {identifySourceLanguage} from './language-intelligence.js';

const require = createRequire(import.meta.url);
const MAX_SOURCE_BYTES = 64 * 1024;
const MAX_BINARY_BYTES = 128 * 1024;
const MAX_SYMBOLS = 256;
const header = Buffer.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]);
const digest = value => createHash('sha256').update(value).digest('hex');

function textDiagnostic(error, bytes) {
  const line = /fixture\.wat:(\d+):(\d+): error: ([^\r\n]+)/u.exec(error.message);
  if (!line) return {code: 'INVALID_WAT', message: 'WABT rejected the text module', startByte: null};
  const number = Number(line[1]);
  const column = Number(line[2]);
  let startByte = 0;
  for (let index = 1; index < number && startByte >= 0; index += 1) {
    const next = bytes.indexOf(0x0a, startByte);
    startByte = next < 0 ? -1 : next + 1;
  }
  const offset = startByte + column - 1;
  return {
    code: 'INVALID_WAT', message: line[3].slice(0, 256), line: number, column,
    startByte: startByte >= 0 && offset >= startByte && offset <= bytes.length ? offset : null,
  };
}

function binaryDiagnostic(error, bytes) {
  const offset = /@\+(\d+)\s*$/.exec(error.message);
  const startByte = offset ? Number(offset[1]) : null;
  return {
    code: 'INVALID_WASM', message: error.message.replace(/^WebAssembly\.Module\(\): /, '').slice(0, 256),
    startByte: startByte !== null && startByte <= bytes.length ? startByte : null,
  };
}

function readLeb(binary, offset) {
  let value = 0;
  let shift = 0;
  let cursor = offset;
  while (cursor < binary.length && shift <= 28) {
    const byte = binary[cursor];
    cursor += 1;
    value |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return {value, next: cursor};
    shift += 7;
  }
  return null;
}

function binarySections(binary) {
  const sections = [];
  let offset = 8;
  while (offset < binary.length) {
    const startByte = offset;
    const id = binary[offset];
    if (id > 11) return null;
    const size = readLeb(binary, offset + 1);
    if (!size) return null;
    const endByte = size.next + size.value;
    if (endByte > binary.length) return null;
    sections.push({id, startByte, endByte});
    offset = endByte;
  }
  return offset === binary.length ? sections : null;
}

// Decode only the explicitly enrolled numeric core function types from
// already engine-validated bytes. Do not guess proposal/reference types,
// imported memories/tables/globals, or instantiate customer modules.
function observeNumericFunctionSignatures(binary,sections,imports,exports) {
  const unavailable = reason => ({status:'UNASSESSED',reason,imports:[],exports:[]});
  if(!sections||imports.some(entry=>entry.kind!=='function'))return unavailable('UNSUPPORTED_SECTION_OR_IMPORT_KIND');
  const valueTypes=new Map([[0x7f,'i32'],[0x7e,'i64'],[0x7d,'f32'],[0x7c,'f64']]);
  function readSection(id,read){
    const section=sections.find(s=>s.id===id);if(!section)return [];
    const length=readLeb(binary,section.startByte+1);
    let cursor=length.next;const end=section.endByte;
    function byte(){if(cursor>=end)throw Error('Section end');return binary[cursor++];}
    function u32(){
      const n=readLeb(binary,cursor);
      if(!n||n.next>end||n.value<0||n.value>MAX_BINARY_BYTES)throw Error('Bounded integer');
      cursor=n.next;return n.value;
    }
    function vector(get){const n=u32();if(n>MAX_SYMBOLS)throw Error('Vector budget');return Array.from({length:n},get);}
    function name(){const size=u32();if(size>1024||cursor+size>end)throw Error('Name budget');const value=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(binary.subarray(cursor,cursor+size));cursor+=size;return value;}
    const result=read({byte,u32,vector,name});
    if(cursor!==end)throw Error('Unconsumed section');
    return result;
  }
  try{
    const types=readSection(1,({byte,vector})=>vector(()=>{
      if(byte()!==0x60)throw Error('Not core function type');
      const val=()=>{const type=valueTypes.get(byte());if(!type)throw Error('Unsupported value type');return type;};
      return {parameters:vector(val),results:vector(val)};
    }));
    const imported=readSection(2,({byte,u32,vector,name})=>vector(()=>{
      const module=name(),field=name();if(byte()!==0)throw Error('Unsupported import kind');
      const index=u32();if(!types[index])throw Error('Unknown type');
      return {module,name:field,signature:types[index],typeIndex:index};
    }));
    const defined=readSection(3,({u32,vector})=>vector(()=>{const index=u32();if(!types[index])throw Error('Unknown type');return index;}));
    const functionTypes=[...imported.map(entry=>entry.typeIndex),...defined];
    if(functionTypes.length>MAX_SYMBOLS||imported.length!==imports.length||imported.some((entry,i)=>entry.module!==imports[i].module||entry.name!==imports[i].name))throw Error('Engine import mismatch');
    const exported=readSection(7,({byte,u32,vector,name})=>vector(()=>{
      const field=name(),kind=byte(),index=u32();
      if(kind!==0)return {name:field,kind};
      if(functionTypes[index]===undefined)throw Error('Unknown function index');
      return {name:field,kind,signature:types[functionTypes[index]],functionIndex:index};
    }));
    const kinds=['function','table','memory','global','tag'];
    if(exported.length!==exports.length||exported.some((entry,i)=>entry.name!==exports[i].name||kinds[entry.kind]!==exports[i].kind))throw Error('Engine export mismatch');
    return {status:'NUMERIC_FUNCTION_SIGNATURES_OBSERVED',imports:imported,exports:exported.filter(x=>x.kind===0).map(({kind,...rest})=>rest)};
  }catch{return unavailable('UNSUPPORTED_OR_BUDGET_EXCEEDED');}
}

export async function validateWasmModule(path, source) {
  if (!(source instanceof Uint8Array) || source.length > MAX_SOURCE_BYTES) {
    throw new TypeError('Bounded WebAssembly module bytes required');
  }
  const bytes = Buffer.from(source);
  const identity = identifySourceLanguage({path, bytes});
  const extension = posix.extname(path).toLowerCase();
  const base = {
    schemaVersion: 1, language: 'webassembly', sourcePath: path, sourceSha256: identity.sourceSha256,
    sourceBytes: bytes.length, format: extension === '.wat' ? 'TEXT' : 'BINARY',
    engine: `V8 ${process.versions.v8}`, executed: false, instantiated: false,
  };
  const rejected = (status, diagnostic) => ({...base, status, diagnostics: [diagnostic], imports: [], exports: []});
  if (!['.wat', '.wasm'].includes(extension)) {
    return rejected('UNSUPPORTED_FORMAT', {code: 'WASM_EXTENSION_REQUIRED', startByte: 0});
  }
  let binary = bytes;
  if (extension === '.wat') {
    if (identity.sourceKind !== 'TEXT') return rejected('INVALID', {code: 'WAT_REQUIRES_UTF8', startByte: 0});
    let text;
    try {
      text = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes);
    } catch {
      return rejected('INVALID', {code: 'WAT_REQUIRES_UTF8', startByte: 0});
    }
    const wabt = await require('wabt')();
    base.textToolchain = 'wabt@1.0.39';
    let parsed;
    try {
      parsed = wabt.parseWat('fixture.wat', text);
      parsed.resolveNames();
      parsed.validate();
      binary = Buffer.from(parsed.toBinary({canonicalize_lebs: true, write_debug_names: false}).buffer);
    } catch (error) {
      return rejected('INVALID', textDiagnostic(error, bytes));
    } finally {
      parsed?.destroy();
    }
  }
  if (binary.length > MAX_BINARY_BYTES) {
    return rejected('LIMIT', {code: 'WASM_BINARY_BUDGET', startByte: null});
  }
  if (!binary.subarray(0, 4).equals(header.subarray(0, 4))) {
    return rejected('INVALID', {code: 'WASM_MAGIC_REQUIRED', startByte: 0});
  }
  if (binary.length < header.length) {
    return rejected('INVALID', {code: 'WASM_HEADER_TRUNCATED', startByte: binary.length});
  }
  if (!binary.subarray(4, 8).equals(header.subarray(4, 8))) {
    return rejected('UNSUPPORTED_VERSION', {code: 'WASM_CORE_VERSION_1_REQUIRED', startByte: 4});
  }
  let module;
  try {
    module = new WebAssembly.Module(binary);
  } catch (error) {
    if (!(error instanceof WebAssembly.CompileError)) throw error;
    const finding = binaryDiagnostic(error, binary);
    if (extension === '.wat') {
      finding.binaryStartByte = finding.startByte;
      finding.startByte = null;
    }
    return rejected('INVALID', finding);
  }
  const imports = WebAssembly.Module.imports(module);
  const exports = WebAssembly.Module.exports(module);
  if (imports.length + exports.length > MAX_SYMBOLS) {
    return rejected('LIMIT', {code: 'WASM_SYMBOL_BUDGET', startByte: null});
  }
  const sections = binarySections(binary);
  return {
    ...base, status: 'VALIDATED', binaryVersion: 1, binarySha256: digest(binary),
    diagnostics: [], imports, exports,
    functionSignatures: observeNumericFunctionSignatures(binary,sections,imports,exports),
    sections: sections ?? [],
    declarationRanges: (sections ?? []).filter(section => section.id === 2 || section.id === 7),
    rangeBasis: sections
      ? (extension === '.wasm' ? 'SUBMITTED_BINARY' : 'ASSEMBLED_BINARY_NOT_SOURCE')
      : 'NOT_RECORDED',
  };
}

export async function compareSubmittedWasmInterfaces({modules, revisionSha256} = {}) {
  if (!Array.isArray(modules) || modules.length < 1 || modules.length > 16 ||
      typeof revisionSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(revisionSha256)) {
    throw new TypeError('Bounded, revision-scoped WebAssembly module set required');
  }
  const names = new Set();
  const paths = new Set();
  const enrolled = modules.map(({name, path, source, sourceSha256}) => {
    if (typeof name !== 'string' || name.length < 1 || name.length > 128 || /[\x00-\x1f\x7f]/.test(name) ||
        names.has(name) || paths.has(path)) throw new TypeError('Unique WebAssembly module names and paths required');
    if (!(source instanceof Uint8Array) || source.length > MAX_SOURCE_BYTES || sourceSha256 !== digest(source)) {
      throw Error('WebAssembly source digest mismatch');
    }
    names.add(name);
    paths.add(path);
    return {name, path, source: Buffer.from(source)};
  });

  const declarations = new Map();
  for (const {name, path, source} of enrolled) {
    const report = await validateWasmModule(path, source);
    declarations.set(name, {name, report, exportsByName: new Map(report.exports.map(symbol => [symbol.name, symbol.kind]))});
  }

  const references = [];
  for (const {name, report} of declarations.values()) {
    for (const imported of report.imports) {
      const target = declarations.get(imported.module);
      const exported = target?.exportsByName.get(imported.name);
      const status = !target ? 'EXTERNAL_NOT_FOLLOWED' :
        target.report.status !== 'VALIDATED' ? 'DECLARED_PROVIDER_INVALID' :
        exported === undefined ? 'EXPORT_MISSING' : exported !== imported.kind ? 'KIND_MISMATCH' : 'NAME_AND_KIND_MATCH';
      references.push({
        consumer: name, module: imported.module, name: imported.name, kind: imported.kind,
        providerPath: target?.report.sourcePath ?? null, status,
      });
    }
  }
  return {
    schemaVersion: 1, revisionSha256, scope: 'SUBMITTED_MODULE_NAMES_AND_EXTERNAL_KINDS',
    status: [...declarations.values()].every(({report}) => report.status === 'VALIDATED') &&
      references.every(reference => reference.status === 'NAME_AND_KIND_MATCH') ? 'DECLARED_NAMES_AND_KINDS_MATCH' : 'UNRESOLVED',
    modules: [...declarations.values()].map(({name, report}) => ({name, ...report})),
    references, signatures: 'NOT_CHECKED', instantiated: false, executed: false,
  };
}

/** A separate opt-in signature comparison preserves the older name/kind
 * interface contract. Numeric parameter/result vectors are ordered, including
 * imported-function reexports and multiple results. Never link or execute. */
export async function compareSubmittedWasmFunctionSignatures(input){
  const base=await compareSubmittedWasmInterfaces(input);
  const modules=new Map(base.modules.map(module=>[module.name,module]));
  const counters=new Map();
  const references=base.references.map(reference=>{
    const i=counters.get(reference.consumer)??0;counters.set(reference.consumer,i+1);
    if(reference.status!=='NAME_AND_KIND_MATCH')return reference;
    const consumer=modules.get(reference.consumer),provider=modules.get(reference.module);
    const left=consumer.functionSignatures?.imports[i]?.signature;
    const right=provider.functionSignatures?.exports.find(item=>item.name===reference.name)?.signature;
    if(reference.kind!=='function'||!left||!right)return {...reference,status:'SIGNATURE_UNASSESSED'};
    const same=JSON.stringify(left)===JSON.stringify(right);
    return {...reference,consumerSignature:left,providerSignature:right,status:same?'FUNCTION_SIGNATURE_MATCH':'FUNCTION_SIGNATURE_MISMATCH'};
  });
  return {...base,scope:'SUBMITTED_NUMERIC_FUNCTION_SIGNATURES',references,
    signatures:'BOUNDED_NUMERIC_CORE_FUNCTION_TYPES',status:base.modules.every(module=>module.status==='VALIDATED'&&module.functionSignatures?.status==='NUMERIC_FUNCTION_SIGNATURES_OBSERVED')&&references.every(r=>r.status==='FUNCTION_SIGNATURE_MATCH')?'DECLARED_FUNCTION_SIGNATURES_MATCH':'UNRESOLVED'};
}

export const wasmLanguageCatalogProfile = {
  qualification: 'PARTIAL', runStatus: 'NOT_EXECUTED', scope: 'SINGLE_MODULE',
  capabilities: ['BINARY_VERSION', 'VALIDATION', 'IMPORTS', 'EXPORTS', 'DECLARATION_RANGES'],
  limitations: [
    'WABT text assembly and V8 binary validation. Modules are not instantiated.',
    'Declaration ranges are import and export section spans of a submitted .wasm module. Assembled text is not a source range.',
  ],
  profiles: [{
    id: 'webassembly-core-module-validation', qualification: 'PARTIAL', platform: 'engineering',
    toolchains: ['wabt@1.0.39', 'Node.js V8 WebAssembly'],
    limitations: ['Kind matching does not verify import signatures, runtime behavior or proposal portability.'],
    evidence: {independentQualification: 'NOT_QUALIFIED', fixtures: ['backend/test/wasm-module-validation.test.js']},
  }],
};
