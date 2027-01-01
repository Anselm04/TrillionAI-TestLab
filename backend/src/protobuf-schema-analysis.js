import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {cyclicDependencyGroups} from './dependency-cycles.js';
import {bindProto3SourceRanges} from './protobuf-source-ranges.js';

const require = createRequire(import.meta.url);
const maxBytes = 32 * 1024;
const maxTokens = 4096;
const sha = /^[a-f0-9]{64}$/;
const scalar = new Set([
  'double', 'float', 'int32', 'int64', 'uint32', 'uint64', 'sint32', 'sint64', 'fixed32', 'fixed64',
  'sfixed32', 'sfixed64', 'bool', 'string', 'bytes',
]);
const mapKey = new Set([...scalar].filter(type => !['double', 'float', 'bytes'].includes(type)));
const digest = item => createHash('sha256').update(item).digest('hex');
const fieldContract = field => ({
  name: field.name, number: field.number, type: field.type, mapKey: field.mapKey,
  cardinality: field.cardinality, oneof: field.oneof,
});
const methodContract = method => method && ({
  name: method.name, request: method.request, response: method.response,
  requestStream: method.requestStream, responseStream: method.responseStream,
});
const validPath = path => typeof path === 'string' && path.length <= 4096 && path.endsWith('.proto') &&
  !/[\\\x00-\x1f\x7f]/.test(path) && path.split('/').every(part => part && part !== '.' && part !== '..');

function readSchema(source, tokenize) {
  const tokens = tokenize(source);
  const header = [];
  const imports = [];
  let depth = 0;
  let count = 0;
  let pending = null;
  for (let token = tokens.next(); token !== null; token = tokens.next()) {
    count += 1;
    if (count > maxTokens || depth > 48) return {code: 'SCHEMA_LIMIT', line: tokens.line};
    if (header.length < 6) header.push(token);
    if (token === '"' || token === "'") {
      const text = tokens.next();
      const end = tokens.next();
      if (header.length <= 4) header.push(text, end);
      if (end !== token || typeof text !== 'string') return {code: 'UNTERMINATED_STRING', line: tokens.line};
      count += 2;
      if (pending === 'modifier' || pending === 'public' || pending === 'weak') {
        if (!validPath(text)) return {code: 'NONCANONICAL_IMPORT', line: tokens.line};
        imports.push({path: text, mode: pending === 'modifier' ? 'DIRECT' : pending.toUpperCase()});
        pending = 'semicolon';
      }
      continue;
    }
    if (pending === 'semicolon') {
      if (token !== ';') return {code: 'PROTO_PARSE_ERROR', line: tokens.line};
      pending = null;
      continue;
    }
    if (pending === 'public' || pending === 'weak' || pending === 'modifier') {
      if (pending === 'modifier' && (token === 'public' || token === 'weak')) {
        pending = token;
        continue;
      }
      return {code: pending === 'modifier' ? 'IMPORT_MODE_UNSUPPORTED' : 'PROTO_PARSE_ERROR', line: tokens.line};
    }
    if (token === '{') depth += 1;
    else if (token === '}') depth -= 1;
    else if (depth === 0 && token === 'import') pending = 'modifier';
  }
  if (pending) return {code: 'PROTO_PARSE_ERROR', line: tokens.line};
  if (header[0] !== 'syntax' || header[1] !== '=' || header[3] !== 'proto3' || header[5] !== ';') {
    return {code: 'PROTO3_REQUIRED', line: 1};
  }
  if (new Set(imports.map(edge => edge.path)).size !== imports.length) return {code: 'DUPLICATE_IMPORT', line: 1};
  return {imports};
}

function scanStatus(code) {
  if (code === 'SCHEMA_LIMIT') return 'LIMIT';
  if (['UNTERMINATED_STRING', 'DUPLICATE_IMPORT', 'PROTO_PARSE_ERROR', 'PARSER_IMPORT_DISAGREEMENT'].includes(code)) return 'INVALID';
  return 'UNSUPPORTED';
}

function parseFailure(error) {
  const line = /\bline (\d+)\b/.exec(error.message)?.[1];
  return {code: 'PROTO_PARSE_ERROR', line: line ? Number(line) : null, message: error.message.slice(0, 256)};
}

function declarationsOf(root, protobuf) {
  const declarations = [];
  function walk(namespace) {
    for (const node of namespace.nestedArray ?? []) {
      if (node instanceof protobuf.Type) {
        declarations.push({
          kind: 'MESSAGE', name: node.fullName, reserved: node.reserved ?? [],
          fields: node.fieldsArray.map(field => ({
            name: field.name, number: field.id, type: field.type, mapKey: field.map ? field.keyType : null,
            cardinality: field.map ? 'MAP' : field.repeated ? 'REPEATED' : field.options?.proto3_optional ? 'OPTIONAL' : 'SINGULAR',
            oneof: field.options?.proto3_optional ? null : field.partOf?.name ?? null,
          })),
        });
      } else if (node instanceof protobuf.Enum) {
        declarations.push({
        kind: 'ENUM', name: node.fullName, reserved: node.reserved ?? [],
        values: Object.entries(node.values).map(([name, number]) => ({name, number})),
      });
      } else if (node instanceof protobuf.Service) {
        declarations.push({kind: 'SERVICE', name: node.fullName, methods: node.methodsArray.map(method => ({
          name: method.name, request: method.requestType, response: method.responseType,
          requestStream: method.requestStream === true, responseStream: method.responseStream === true,
        }))});
      }
      walk(node);
    }
  }
  walk(root);
  return declarations;
}

export function analyzeProtobufSchema(path, source) {
  if (!validPath(path) || typeof source !== 'string' || !source.isWellFormed() || Buffer.byteLength(source) > maxBytes) {
    throw new TypeError('Bounded UTF-8 .proto source and canonical path required');
  }
  const protobuf = require('protobufjs');
  const base = {
    schemaVersion: 1, sourcePath: path, sourceSha256: digest(source), toolchain: 'protobufjs@8.8.1',
    executed: false, generatedCode: false,
  };
  const blocked = (status, diagnostic) => ({
    ...base, status, declarations: [], imports: [], importEdges: [], diagnostics: [diagnostic],
  });
  let parsed;
  let importEdges;
  try {
    const scanned = readSchema(source, protobuf.tokenize);
    if (scanned.code) return blocked(scanStatus(scanned.code), scanned);
    importEdges = scanned.imports;
    parsed = protobuf.parse(source, {keepCase: true});
  } catch (error) {
    return blocked(error instanceof RangeError ? 'LIMIT' : 'INVALID', parseFailure(error));
  }
  const parsedImports = parsed.imports ?? [];
  const parsedWeak = parsed.weakImports ?? [];
  const scannedImports = importEdges.filter(edge => edge.mode !== 'WEAK').map(edge => edge.path);
  const scannedWeak = importEdges.filter(edge => edge.mode === 'WEAK').map(edge => edge.path);
  if (JSON.stringify(scannedImports) !== JSON.stringify(parsedImports) ||
      JSON.stringify(scannedWeak) !== JSON.stringify(parsedWeak)) {
    return blocked('INVALID', {code: 'PARSER_IMPORT_DISAGREEMENT'});
  }
  const declarations = declarationsOf(parsed.root, protobuf);
  for (const item of declarations) {
    for (const field of item.fields ?? []) {
      if (!Number.isSafeInteger(field.number) || field.number < 1 || field.number > 536870911 ||
          (field.number >= 19000 && field.number <= 19999)) {
        return blocked('INVALID', {code: 'INVALID_FIELD_NUMBER', declaration: item.name, field: field.name});
      }
      if (field.mapKey !== null && !mapKey.has(field.mapKey)) {
        return blocked('INVALID', {code: 'INVALID_MAP_KEY', declaration: item.name, field: field.name});
      }
    }
    if (item.kind === 'ENUM' && item.values[0]?.number !== 0) {
      return blocked('INVALID', {code: 'PROTO3_ENUM_REQUIRES_ZERO_FIRST', declaration: item.name});
    }
  }
  const bound = bindProto3SourceRanges(source, {
    packageName: parsed.package ?? null, imports: importEdges, declarations,
  });
  const recorded = bound.sourceRanges.status === 'RECORDED';
  return {
    ...base, status: 'PARSED', syntax: 'proto3', package: parsed.package ?? null,
    declarations: recorded ? bound.declarations : declarations,
    imports: importEdges.map(edge => edge.path),
    importEdges: recorded ? bound.imports : importEdges,
    diagnostics: [], sourceRanges: bound.sourceRanges,
  };
}

function filesExposedBy(path, byPath) {
  const exposed = new Set();
  const pending = [path];
  while (pending.length) {
    const current = pending.pop();
    if (exposed.has(current)) continue;
    const report = byPath.get(current);
    if (report?.status !== 'PARSED') continue;
    exposed.add(current);
    for (const edge of report.importEdges) if (edge.mode === 'PUBLIC') pending.push(edge.path);
  }
  return exposed;
}

function visibleFiles(path, report, byPath) {
  const visible = new Set([path]);
  for (const edge of report.importEdges) {
    if (byPath.get(edge.path)?.status !== 'PARSED') continue;
    for (const exposed of filesExposedBy(edge.path, byPath)) visible.add(exposed);
  }
  return visible;
}

function resolveType(type, scope, symbols, prefixes) {
  if (type.startsWith('.')) return symbols.get(type);
  const prefix = scope ? scope.slice(1).split('.') : [];
  const [head] = type.split('.');
  while (prefix.length) {
    const qualifier = '.' + prefix.join('.') + '.';
    const symbol = symbols.get(qualifier + type);
    if (symbol || prefixes.has(qualifier + head)) return symbol;
    prefix.pop();
  }
  return symbols.get('.' + type);
}

export function analyzeSubmittedProtobuf({revisionSha256, files} = {}) {
  if (typeof revisionSha256 !== 'string' || !sha.test(revisionSha256) ||
      !Array.isArray(files) || files.length < 1 || files.length > 32) throw new TypeError('Bounded revision-scoped schema set required');
  const byPath = new Map();
  const symbols = new Map();
  const diagnostics = [];
  const references = [];
  for (const {path, source, sourceSha256} of files) {
    if (byPath.has(path)) throw new TypeError('Duplicate .proto path');
    const report = analyzeProtobufSchema(path, source);
    if (sourceSha256 !== report.sourceSha256) throw Error('Protobuf source digest mismatch');
    byPath.set(path, report);
    diagnostics.push(...report.diagnostics.map(item => ({path, ...item})));
    if (report.status === 'PARSED' && report.sourceRanges.status !== 'RECORDED') {
      diagnostics.push({code: 'UNVERIFIED_DECLARATION_COVERAGE', path, reason: report.sourceRanges.reason});
    }
    for (const item of report.declarations) {
      if (symbols.has(item.name)) {
        symbols.set(item.name, {ambiguous: true});
        diagnostics.push({code: 'DUPLICATE_DECLARATION', path, name: item.name});
        continue;
      }
      symbols.set(item.name, {path, name: item.name, kind: item.kind, range: item.range});
    }
  }

  const prefixes = new Set();
  for (const name of symbols.keys()) {
    const parts = name.split('.');
    while (parts.length >= 2) {
      prefixes.add(parts.join('.'));
      parts.pop();
    }
  }
  const graph = new Map([...byPath].map(([path, report]) =>
    [path, new Set((report.importEdges ?? []).map(edge => edge.path).filter(imported => byPath.has(imported)))]));
  for (const paths of cyclicDependencyGroups(graph)) diagnostics.push({code: 'IMPORT_CYCLE', paths});

  for (const [path, report] of byPath) {
    if (report.status !== 'PARSED') continue;
    const visible = visibleFiles(path, report, byPath);
    for (const edge of report.importEdges) {
      const dependency = byPath.get(edge.path);
      if (dependency?.status === 'PARSED') continue;
      diagnostics.push({
        code: !dependency && edge.mode === 'WEAK' ? 'WEAK_IMPORT_ABSENT' :
          dependency ? 'INVALID_IMPORTED_SCHEMA' : 'EXTERNAL_IMPORT_UNRESOLVED',
        path, imported: edge.path, mode: edge.mode,
      });
    }

    const add = (owner, {name: member, range}, role, type, scope) => {
      if (role === 'FIELD' && scalar.has(type)) return;
      const symbol = resolveType(type, scope, symbols, prefixes);
      const visibleSymbol = symbol && visible.has(symbol.path);
      const kindAllowed = symbol?.kind === 'MESSAGE' || (role === 'FIELD' && symbol?.kind === 'ENUM');
      const status = !symbol ? 'UNRESOLVED_TYPE' : symbol.ambiguous ? 'AMBIGUOUS_TYPE' :
        !visibleSymbol ? 'IMPORT_REQUIRED' : !kindAllowed ? 'WRONG_DECLARATION_KIND' : 'RESOLVED';
      const target = status === 'RESOLVED' ? symbol : null;
      references.push({path, owner, member, memberRange: range ?? null, role, type, status,
        targetPath: target?.path ?? null, targetName: target?.name ?? null,
        targetKind: target?.kind ?? null, targetRange: target?.range ?? null});
      if (status !== 'RESOLVED') diagnostics.push({code: status, path, owner, member, role, type});
    };
    for (const item of report.declarations) {
      for (const field of item.fields ?? []) add(item.name, field, 'FIELD', field.type, item.name);
      for (const method of item.methods ?? []) {
        const scope = item.name.slice(0, item.name.lastIndexOf('.'));
        add(item.name, method, 'RPC_REQUEST', method.request, scope);
        add(item.name, method, 'RPC_RESPONSE', method.response, scope);
      }
    }
  }
  return {
    schemaVersion: 1, revisionSha256, scope: 'SUBMITTED_PROTO3_DIRECT_PUBLIC_AND_WEAK_IMPORTS',
    status: diagnostics.length ? 'UNRESOLVED' : 'DECLARATIONS_RESOLVED',
    files: [...byPath.values()], references, diagnostics, generatedCode: false, executed: false,
  };
}

// A short type name can bind to a different declaration after a change in an
// enclosing scope. Ignore file moves and range shifts for the contract itself.
function resolvedContracts(report) {
  const targets = new Map(report.references.map(({owner, member, role, targetName, targetKind}) =>
    [JSON.stringify([owner, member, role]), [targetName, targetKind]]));
  const target = (owner, member, role) => targets.get(JSON.stringify([owner, member, role]));
  return {
    field: (owner, field) => JSON.stringify([fieldContract(field), target(owner, field.name, 'FIELD')]),
    method: (owner, method) => method && JSON.stringify([methodContract(method),
      target(owner, method.name, 'RPC_REQUEST'), target(owner, method.name, 'RPC_RESPONSE')]),
  };
}

export function compareProtobufDeclarations(before, after) {
  const prior = analyzeSubmittedProtobuf(before);
  const next = analyzeSubmittedProtobuf(after);
  if (prior.revisionSha256 === next.revisionSha256) throw new TypeError('Distinct Protobuf revisions required');
  const result = {
    beforeRevisionSha256: prior.revisionSha256, afterRevisionSha256: next.revisionSha256,
    scope: 'DECLARED_MESSAGE_FIELD_AND_SERVICE_SIGNATURE_CHANGES', findings: [],
    compatibility: 'NOT_ESTABLISHED', status: 'UNRESOLVED',
  };
  if (prior.status !== 'DECLARATIONS_RESOLVED' || next.status !== 'DECLARATIONS_RESOLVED') return result;
  const previousContracts = resolvedContracts(prior);
  const currentContracts = resolvedContracts(next);
  const current = new Map(next.files.flatMap(file => file.declarations.map(item => [item.name, item])));
  for (const item of prior.files.flatMap(file => file.declarations)) {
    const replacement = current.get(item.name);
    const finding = (code, member) => result.findings.push({code, declaration: item.name, member});
    if (!replacement || replacement.kind !== item.kind) {
      finding('DECLARATION_REMOVED_OR_CHANGED');
      continue;
    }
    const newFields = new Map(replacement.fields?.map(field => [field.number, field]));
    for (const field of item.fields ?? []) {
      const nextField = newFields.get(field.number);
      if (!nextField) {
        const reserved = replacement.reserved ?? [];
        if (!reserved.includes(field.name) || !reserved.some(range =>
          Array.isArray(range) && range[0] <= field.number && range[1] >= field.number)) {
          finding('REMOVED_FIELD_WITHOUT_FULL_RESERVATION', field.name);
        }
      } else if (previousContracts.field(item.name, field) !== currentContracts.field(item.name, nextField)) {
        finding('FIELD_CONTRACT_CHANGED_AT_NUMBER', field.name);
      }
    }
    const enumValues = new Map(replacement.values?.map(value => [value.name, value.number]));
    for (const value of item.values ?? []) {
      if (enumValues.get(value.name) !== value.number) finding('ENUM_VALUE_REMOVED_OR_CHANGED', value.name);
    }
    const methods = new Map(replacement.methods?.map(method => [method.name, method]));
    for (const method of item.methods ?? []) {
      if (previousContracts.method(item.name, method) !== currentContracts.method(item.name, methods.get(method.name))) {
        finding('RPC_CONTRACT_CHANGED', method.name);
      }
    }
  }
  result.status = result.findings.length ? 'CHANGES_REVIEW_REQUIRED' : 'NO_MODELED_CHANGES';
  return result;
}

export const protobufLanguageCatalogProfile = {
  qualification: 'PARTIAL', runStatus: 'NOT_EXECUTED', scope: 'SINGLE_FILE',
  capabilities: ['DECLARATIONS', 'SYMBOLS', 'IMPORTS', 'PUBLIC_REEXPORTS', 'DECLARATION_RANGES'],
  limitations: [
    'Proto3 declarations, direct imports and public re-export visibility inside one submitted set. A weak import is classified, but a missing target stays unresolved and no external provider is loaded.',
    'Exact UTF-8 declaration ranges are recorded only when a separate bounded span model agrees with the Protobuf.js declarations. A disagreement or an unmodeled construct leaves the spans unrecorded.',
    'semanticAnalysis stays NOT_IMPLEMENTED. Ranges are not type resolution, execution, or a proof.',
  ],
  profiles: [{
    id: 'protobuf-proto3-static-declarations', qualification: 'PARTIAL', platform: 'engineering',
    toolchains: ['protobufjs@8.8.1'],
    limitations: ['No generated clients, wire compatibility verdict, editions, proto2, external schema providers, or a parent-linked token AST. semanticAnalysis stays NOT_IMPLEMENTED.'],
    evidence: {independentQualification: 'NOT_QUALIFIED', fixtures: ['backend/test/protobuf-schema-analysis.test.js']},
  }],
};
