import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {cyclicDependencyGroups} from './dependency-cycles.js';

const require = createRequire(import.meta.url);
const MAX_BYTES = 32 * 1024;
const MAX_NODES = 1024;
const MAX_DEPTH = 48;
const MAX_DIAGNOSTICS = 32;

const profiles = {
  yaml: {toolchain: 'yaml@2.9.1', dialect: 'yaml-1.2-core', matches: name => /\.ya?ml$/i.test(name)},
  dockerfile: {
    toolchain: 'dockerfile-ast@0.7.1', dialect: 'dockerfile-static-stages',
    matches: name => /^(Dockerfile|Containerfile)(?:\..+)?$/i.test(name),
  },
};

function byteOffsets(source) {
  const offsets = new Uint32Array(source.length + 1);
  let char = 0;
  let byte = 0;
  for (const point of source) {
    offsets[char] = byte;
    if (point.length === 2) offsets[char + 1] = byte;
    char += point.length;
    byte += Buffer.byteLength(point);
  }
  offsets[char] = byte;
  return (start, end) => ({
    startByte: offsets[Math.min(start, source.length)],
    endByte: offsets[Math.min(end, source.length)],
  });
}

function yamlObservation(source, span) {
  const yaml = require('yaml');
  const documents = yaml.parseAllDocuments(source, {version: '1.2', schema: 'core', uniqueKeys: true, merge: false});
  const nodes = [];
  const references = [];
  const diagnostics = [];
  const report = (status) => ({
    status, nodes: status === 'ANALYZED' ? nodes : [], references: status === 'ANALYZED' ? references : [],
    diagnostics: diagnostics.slice(0, MAX_DIAGNOSTICS),
    diagnosticsTruncated: diagnostics.length > MAX_DIAGNOSTICS,
  });
  for (const document of documents) {
    for (const error of document.errors) {
      diagnostics.push({code: error.code, ...span(...error.pos)});
    }
  }
  if (diagnostics.length) return report('INVALID');
  for (const [index, document] of documents.entries()) {
    if (document.directives.yaml.version !== '1.2' || document.warnings.length) {
      const warning = document.warnings[0];
      diagnostics.push({code: warning?.code ?? 'YAML_VERSION_UNSUPPORTED', ...span(...(warning?.pos ?? [0, 0]))});
      return report('UNSUPPORTED');
    }
    const anchors = new Map();
    const nodeIds = new WeakMap();
    let budgetExceeded = false;
    yaml.visit(document, (key, node, path) => {
      if (nodes.length >= MAX_NODES || path.length > MAX_DEPTH) {
        budgetExceeded = true;
        return yaml.visit.BREAK;
      }
      const pair = yaml.isPair(node);
      const nodeRange = pair && node.key?.range ? [node.key.range[0], (node.value?.range ?? node.key.range)[1]] : node.range;
      if (!nodeRange) return;
      const [start, end] = nodeRange;
      const id = nodes.length;
      const kind = pair ? 'PAIR' : yaml.isAlias(node) ? 'ALIAS' : yaml.isMap(node) ? 'MAPPING' :
        yaml.isSeq(node) ? 'SEQUENCE' : 'SCALAR';
      const parentId = nodeIds.get(path.at(-1)) ?? null;
      const row = {id, parentId, kind, role: key, document: index, ...span(start, end)};
      nodes.push(row);
      nodeIds.set(node, id);

      if (node.anchor) {
        row.anchor = node.anchor;
        anchors.set(node.anchor, id);
      }
      if (!yaml.isAlias(node)) return;
      const target = anchors.get(node.source);
      if (target === undefined) {
        diagnostics.push({code: 'UNBOUND_ALIAS', ...span(start, end)});
        return;
      }
      references.push({kind: 'ANCHOR', name: node.source, from: id, to: target, ...span(start, end)});
    });
    if (budgetExceeded) return report('LIMIT');
  }
  return report(diagnostics.length ? 'INVALID' : 'ANALYZED');
}

const stageName = /^[a-z][a-z0-9_.-]*$/i;
const instructions = new Set([
  'ADD', 'ARG', 'CMD', 'COPY', 'ENTRYPOINT', 'ENV', 'EXPOSE', 'FROM', 'HEALTHCHECK', 'LABEL',
  'MAINTAINER', 'ONBUILD', 'RUN', 'SHELL', 'STOPSIGNAL', 'USER', 'VOLUME', 'WORKDIR',
]);

function dockerObservation(source, span) {
  const {DockerfileParser} = require('dockerfile-ast');
  const parsed = DockerfileParser.parse(source);
  const startOfLine = [0];
  for (let index = 0; index < source.length; index += 1) {
    if (source[index] === '\n') startOfLine.push(index + 1);
    if (source[index] === '\r' && source[index + 1] !== '\n') startOfLine.push(index + 1);
  }
  const range = ({start, end}) => span(startOfLine[start.line] + start.character, startOfLine[end.line] + end.character);
  const statements = parsed.getInstructions();
  if (statements.length > MAX_NODES) return {status: 'LIMIT', nodes: [], references: [], diagnostics: []};
  const diagnostics = [];
  const nodes = [];
  const references = [];
  const stages = [];
  const names = new Map();

  for (const instruction of statements) {
    const kind = instruction.getKeyword();
    const location = range(instruction.getRange());
    const row = {id: nodes.length, kind, stage: stages.at(-1)?.index ?? null, ...location};
    nodes.push(row);
    if (!instructions.has(kind)) {
      diagnostics.push({code: 'UNKNOWN_INSTRUCTION', ...range(instruction.getInstructionRange())});
      continue;
    }
    if (kind !== 'FROM') {
      if (!stages.length && kind !== 'ARG') diagnostics.push({code: 'INSTRUCTION_BEFORE_FROM', ...location});
      continue;
    }
    const image = instruction.getImage();
    const name = instruction.getBuildStage();
    const args = instruction.getArguments();
    if (!image || (args.length !== 1 && !(args.length === 3 && name && stageName.test(name)))) {
      diagnostics.push({code: 'INVALID_FROM', ...location});
      continue;
    }
    const index = stages.length;
    row.stage = index;
    row.name = name;
    stages.push({index, row, image, imageRange: range(instruction.getImageRange())});
    if (name) {
      const normalized = name.toLowerCase();
      if (names.has(normalized)) diagnostics.push({code: 'DUPLICATE_STAGE', ...range(instruction.getBuildStageRange())});
      else names.set(normalized, index);
    }
  }
  if (!stages.length) diagnostics.push({code: 'NO_BUILD_STAGE', ...span(0, 0)});

  function resolve(row, kind, name, range, indexAllowed) {
    const normalized = name.toLowerCase();
    const numeric = /^\d+$/.test(normalized);
    const namedStage = names.get(normalized);
    const target = indexAllowed && numeric ? Number(normalized)
      : kind === 'FROM' && namedStage >= row.stage ? undefined : namedStage;
    if (target === undefined) {
      const status = name.includes('$') ? 'DYNAMIC_REFERENCE' :
        normalized === 'scratch' && kind === 'FROM' ? 'EMPTY_BASE' : 'EXTERNAL_IMAGE_OR_CONTEXT';
      references.push({kind, name, from: row.stage, to: null, status, ...range});
    } else if (target >= stages.length) {
      diagnostics.push({code: 'UNKNOWN_STAGE_INDEX', ...range});
    } else {
      references.push({kind, name, from: row.stage, to: target, status: 'LOCAL_STAGE', ...range});
    }
  }

  for (const stage of stages) resolve(stage.row, 'FROM', stage.image, stage.imageRange, false);
  for (const [index, instruction] of statements.entries()) {
    const row = nodes[index];
    if (row.kind !== 'COPY' || row.stage === null) continue;
    const openingBracket = instruction.getOpeningBracket();
    const operands = openingBracket ? instruction.getJSONStrings() : instruction.getArguments();
    if (operands.length < 2 || (openingBracket && !instruction.getClosingBracket())) {
      diagnostics.push({code: 'INVALID_COPY_OPERANDS', startByte: row.startByte, endByte: row.endByte});
      continue;
    }
    const flags = instruction.getFlags().filter(flag => flag.getName() === 'from');
    if (!flags.length) continue;
    const flag = flags[0];
    const name = flag.getValue();
    if (flags.length !== 1 || !name || !flag.getValueRange()) {
      diagnostics.push({code: 'INVALID_COPY_FROM', ...range(flag.getRange())});
      continue;
    }
    resolve(row, 'COPY_FROM', name, range(flag.getValueRange()), true);
  }

  const graph = new Map(stages.map(stage => [stage.index, new Set()]));
  const local = references.filter(reference => reference.status === 'LOCAL_STAGE');
  for (const {from, to} of local) graph.get(from).add(to);
  for (const cycle of cyclicDependencyGroups(graph)) {
    const members = new Set(cycle);
    const reference = local.find(edge => members.has(edge.from) && members.has(edge.to));
    diagnostics.push({code: 'CYCLIC_STAGE_DEPENDENCY', startByte: reference.startByte, endByte: reference.endByte});
  }

  return {
    status: diagnostics.length ? 'INVALID' : 'ANALYZED',
    nodes: diagnostics.length ? [] : nodes,
    references: diagnostics.length ? [] : references,
    diagnostics: diagnostics.slice(0, MAX_DIAGNOSTICS),
    diagnosticsTruncated: diagnostics.length > MAX_DIAGNOSTICS,
  };
}

function validPath(path) {
  return typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
    !/[\\\x00-\x1f\x7f]/.test(path) && path.split('/').every(part => part && part !== '.' && part !== '..');
}

export function analyzeConfigurationSource(language, source, path) {
  if (!Object.hasOwn(profiles, language)) throw new TypeError('Unknown configuration language');
  if (!validPath(path)) throw new TypeError('Canonical relative configuration path required');
  if (typeof source !== 'string' || !source.isWellFormed() || Buffer.byteLength(source) > MAX_BYTES) {
    throw new TypeError('Bounded UTF-8 configuration text required');
  }
  const profile = profiles[language];
  const base = {
    schemaVersion: 1, language, sourcePath: path, sourceBytes: Buffer.byteLength(source),
    sourceSha256: digest(source),
    toolchain: profile.toolchain, dialect: profile.dialect, executed: false,
  };
  if (!profile.matches(path.split('/').at(-1))) {
    return {...base, status: 'UNSUPPORTED', nodes: [], references: [], diagnostics: []};
  }
  const span = byteOffsets(source);
  try {
    return {...base, ...(language === 'yaml' ? yamlObservation(source, span) : dockerObservation(source, span))};
  } catch (error) {
    if (!(error instanceof RangeError)) throw error;
    return {...base, status: 'LIMIT', nodes: [], references: [], diagnostics: []};
  }
}

const digest = value => createHash('sha256').update(value).digest('hex');
const sha = /^[a-f0-9]{64}$/;

export function configurationSampleAdapter(language) {
  if (!Object.hasOwn(profiles, language)) throw new TypeError('Unknown configuration language');
  const profile = profiles[language];
  return {
    id: `isolated-${language}-static-configuration`,
    language,
    mode: 'single-file-static-configuration',
    toolchain: profile.toolchain,
    passingStatuses: Object.freeze(['ANALYZED']),
    bind(sample) {
      const {source, path, revisionSha256} = sample ?? {};
      if (!validPath(path) || !profile.matches(path.split('/').at(-1)) ||
          typeof revisionSha256 !== 'string' || !sha.test(revisionSha256) ||
          !(source instanceof Uint8Array) || source.length > MAX_BYTES) {
        throw new TypeError('Immutable configuration sample required');
      }
      const bytes = Buffer.from(source);
      new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes);
      return {path, source: bytes, revisionSha256, sourceSha256: digest(bytes)};
    },
    canonicalize(report, bound) {
      if (!['ANALYZED', 'INVALID', 'UNSUPPORTED', 'LIMIT'].includes(report?.status) ||
          typeof report.structureSha256 !== 'string' || !sha.test(report.structureSha256)) return null;
      const canonical = {
        schemaVersion: 1, status: report.status, language, toolchain: profile.toolchain,
        sourcePath: bound.path, sourceSha256: bound.sourceSha256, revisionSha256: bound.revisionSha256,
        structureSha256: report.structureSha256, executed: false,
      };
      return JSON.stringify(report) === JSON.stringify(canonical) ? canonical : null;
    },
    async observe(bound) {
      const text = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bound.source);
      const report = analyzeConfigurationSource(language, text, bound.path);
      return {
        schemaVersion: 1, status: report.status, language, toolchain: profile.toolchain,
        sourcePath: bound.path, sourceSha256: report.sourceSha256, revisionSha256: bound.revisionSha256,
        structureSha256: digest(JSON.stringify(report)), executed: false,
      };
    },
  };
}

export function configurationLanguageCatalogProfiles() {
  return Object.fromEntries(Object.entries(profiles).map(([language, profile]) => {
    const limitations = [
      'Single file and bounded AST',
      'Configuration values and instructions are never executed',
      language === 'yaml'
        ? 'YAML 1.2 core anchors bind within one document. Alias expansion and merge keys are not evaluated.'
        : 'FROM and COPY --from stage references only. Images, build contexts and variables are not resolved.',
    ];
    return [language, {
      qualification: 'PARTIAL', runStatus: 'NOT_EXECUTED', scope: 'SINGLE_FILE', limitations,
      capabilities: ['AST_RANGES', 'DECLARATIONS', 'SYMBOLS'],
      profiles: [{
        id: profile.dialect, qualification: 'PARTIAL', platform: 'engineering',
        toolchains: [profile.toolchain], limitations,
        evidence: {
          independentQualification: 'NOT_QUALIFIED',
          fixtures: ['backend/test/configuration-frontends.test.js', 'backend/test/isolated-sample-assurance.test.js'],
        },
      }],
    }];
  }));
}
