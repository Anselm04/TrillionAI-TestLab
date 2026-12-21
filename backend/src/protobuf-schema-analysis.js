import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {cyclicDependencyGroups} from './dependency-cycles.js';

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
const validPath = path => typeof path === 'string' && path.length <= 4096 && path.endsWith('.proto') &&
  !/[\\\x00-\x1f\x7f]/.test(path) && path.split('/').every(part => part && part !== '.' && part !== '..');

function readSchema(source, tokenize) {
  const tokens = tokenize(source);
  const header = [];
  let depth = 0;
  let count = 0;
  let last;
  for (let token = tokens.next(); token !== null; token = tokens.next()) {
    count += 1;
    if (count > maxTokens || depth > 48) return {code: 'SCHEMA_LIMIT', line: tokens.line};
    if (header.length < 6) header.push(token);
    if (token === '"' || token === "'") {
      const text = tokens.next();
      const end = tokens.next();
      if (header.length <= 4) header.push(text, end);
      if (end !== token) return {code: 'UNTERMINATED_STRING', line: tokens.line};
      count += 2;
      last = null;
      continue;
    }
    if (token === '{') depth += 1;
    if (token === '}') depth -= 1;
    if (depth === 0 && last === 'import' && ['public', 'weak', 'option'].includes(token)) {
      return {code: 'IMPORT_MODE_UNSUPPORTED', line: tokens.line};
    }
    last = token;
  }
  if (header[0] !== 'syntax' || header[1] !== '=' || header[3] !== 'proto3' || header[5] !== ';') {
    return {code: 'PROTO3_REQUIRED', line: 1};
  }
  return null;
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
        declarations.push({kind: 'ENUM', name: node.fullName, values: Object.entries(node.values).map(([name, number]) => ({name, number}))});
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
  const blocked = (status, diagnostic) => ({...base, status, declarations: [], imports: [], diagnostics: [diagnostic]});
  let parsed;
  try {
    const rejected = readSchema(source, protobuf.tokenize);
    if (rejected) {
      const status = rejected.code === 'SCHEMA_LIMIT' ? 'LIMIT' :
        rejected.code === 'UNTERMINATED_STRING' ? 'INVALID' : 'UNSUPPORTED';
      return blocked(status, rejected);
    }
    parsed = protobuf.parse(source, {keepCase: true});
  } catch (error) {
    return blocked(error instanceof RangeError ? 'LIMIT' : 'INVALID', parseFailure(error));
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
  const imports = [...new Set(parsed.imports ?? [])];
  if (imports.some(path => !validPath(path))) return blocked('UNSUPPORTED', {code: 'NONCANONICAL_IMPORT'});
  return {...base, status: 'PARSED', syntax: 'proto3', package: parsed.package ?? null, declarations, imports, diagnostics: []};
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
    for (const item of report.declarations) {
      if (symbols.has(item.name)) {
        diagnostics.push({code: 'DUPLICATE_DECLARATION', path, name: item.name});
        continue;
      }
      symbols.set(item.name, {path, kind: item.kind});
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
    [path, new Set(report.imports.filter(imported => byPath.has(imported)))]));
  for (const paths of cyclicDependencyGroups(graph)) diagnostics.push({code: 'IMPORT_CYCLE', paths});

  for (const [path, report] of byPath) {
    const allowed = new Set([path, ...report.imports]);
    for (const imported of report.imports) {
      const dependency = byPath.get(imported);
      if (dependency?.status !== 'PARSED') diagnostics.push({
        code: dependency ? 'INVALID_IMPORTED_SCHEMA' : 'EXTERNAL_IMPORT_UNRESOLVED', path, imported,
      });
    }

    const add = (owner, member, role, type, scope) => {
      if (role === 'FIELD' && scalar.has(type)) return;
      const symbol = resolveType(type, scope, symbols, prefixes);
      const visible = symbol && allowed.has(symbol.path);
      const kindAllowed = symbol?.kind === 'MESSAGE' || (role === 'FIELD' && symbol?.kind === 'ENUM');
      const status = !symbol ? 'UNRESOLVED_TYPE' : !visible ? 'IMPORT_REQUIRED' : !kindAllowed ? 'WRONG_DECLARATION_KIND' : 'RESOLVED';
      references.push({path, owner, member, role, type, targetPath: visible && kindAllowed ? symbol.path : null, status});
      if (status !== 'RESOLVED') diagnostics.push({code: status, path, owner, member, role, type});
    };
    for (const item of report.declarations) {
      for (const field of item.fields ?? []) add(item.name, field.name, 'FIELD', field.type, item.name);
      for (const method of item.methods ?? []) {
        const scope = item.name.slice(0, item.name.lastIndexOf('.'));
        add(item.name, method.name, 'RPC_REQUEST', method.request, scope);
        add(item.name, method.name, 'RPC_RESPONSE', method.response, scope);
      }
    }
  }
  return {
    schemaVersion: 1, revisionSha256, scope: 'DIRECT_SUBMITTED_PROTO3_IMPORTS',
    status: diagnostics.length ? 'UNRESOLVED' : 'DECLARATIONS_RESOLVED',
    files: [...byPath.values()], references, diagnostics, generatedCode: false, executed: false,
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
      } else if (JSON.stringify(field) !== JSON.stringify(nextField)) {
        finding('FIELD_CONTRACT_CHANGED_AT_NUMBER', field.name);
      }
    }
    const enumValues = new Map(replacement.values?.map(value => [value.name, value.number]));
    for (const value of item.values ?? []) {
      if (enumValues.get(value.name) !== value.number) finding('ENUM_VALUE_REMOVED_OR_CHANGED', value.name);
    }
    const methods = new Map(replacement.methods?.map(method => [method.name, method]));
    for (const method of item.methods ?? []) {
      if (JSON.stringify(method) !== JSON.stringify(methods.get(method.name))) finding('RPC_CONTRACT_CHANGED', method.name);
    }
  }
  result.status = result.findings.length ? 'CHANGES_REVIEW_REQUIRED' : 'NO_MODELED_CHANGES';
  return result;
}

export const protobufLanguageCatalogProfile = {
  qualification: 'PARTIAL', runStatus: 'NOT_EXECUTED', scope: 'SINGLE_FILE',
  capabilities: ['DECLARATIONS', 'SYMBOLS', 'IMPORTS'],
  limitations: ['Proto3 declarations and direct submitted-file imports. External schema loading and code generation are not performed.'],
  profiles: [{
    id: 'protobuf-proto3-static-declarations', qualification: 'PARTIAL', platform: 'engineering',
    toolchains: ['protobufjs@8.8.1'],
    limitations: ['No generated clients, wire compatibility verdict, editions or public and weak imports.'],
    evidence: {independentQualification: 'NOT_QUALIFIED', fixtures: ['backend/test/protobuf-schema-analysis.test.js']},
  }],
};
