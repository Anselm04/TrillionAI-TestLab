import {analyzeConfigurationSource} from './configuration-frontends.js';
import {analyzeWebSource} from './web-static-dependencies.js';

const languages = new Set(['html', 'css', 'yaml', 'dockerfile']);

function empty(language, status, message) {
  return {
    schemaVersion: 1, language, status, executed: false, semanticAnalysis: 'NOT_IMPLEMENTED',
    reachability: 'NOT_DECIDED', proof: 'NOT_A_PROOF',
    controlFlow: {status: 'NOT_RECORDED', successors: []},
    dataFlow: {status: 'NOT_RECORDED', reads: []},
    dependencies: {status: 'NOT_RECORDED', edges: []},
    diagnostics: message ? [{message}] : [],
  };
}

function containment(nodes) {
  return nodes.flatMap(node => node.parent === null || node.parent === undefined ? [] : [{
    from: node.parent, to: node.id, edge: 'CONTAINS',
  }]);
}

function webFlow(language, source, path) {
  const report = analyzeWebSource(path, source);
  if (report.status !== 'ANALYZED' || report.incomplete.length) {
    return empty(language, 'NOT_RECORDED', 'The web tree is incomplete');
  }
  return {
    ...empty(language, 'RECORDED'),
    controlFlow: {status: 'STRUCTURAL_CONTAINMENT', successors: containment(report.nodes)},
    dependencies: {status: 'NO_EXTERNAL_LOAD_IN_THIS_OBSERVATION', edges: []},
    diagnostics: [],
  };
}

function yamlFlow(source, path) {
  const report = analyzeConfigurationSource('yaml', source, path);
  if (report.status !== 'ANALYZED') return empty('yaml', 'NOT_RECORDED', report.diagnostics[0]?.code ?? 'YAML was not analyzed');
  const reads = report.references.map(reference => ({
    name: reference.name, from: reference.from, to: reference.to,
    status: reference.to === null ? 'UNBOUND_ALIAS' : 'ANCHOR_TARGET', resolution: 'NOT_DECIDED',
    startByte: reference.startByte, endByte: reference.endByte,
  }));
  return {
    ...empty('yaml', 'RECORDED'),
    controlFlow: {
      status: 'STRUCTURAL_CONTAINMENT',
      successors: report.nodes.flatMap(node => node.parentId === null ? [] : [{from: node.parentId, to: node.id, edge: 'CONTAINS'}]),
    },
    dataFlow: {status: 'ANCHOR_REFERENCES_ONLY', reads, reachingDefinitions: 'NOT_DECIDED'},
    dependencies: {status: 'NO_EXTERNAL_DEPENDENCY', edges: []},
    diagnostics: [],
  };
}

function dockerfileFlow(source, path) {
  const report = analyzeConfigurationSource('dockerfile', source, path);
  if (report.status !== 'ANALYZED') return empty('dockerfile', 'NOT_RECORDED', report.diagnostics[0]?.code ?? 'Dockerfile was not analyzed');
  const successors = [];
  for (let index = 1; index < report.nodes.length; index += 1) {
    const previous = report.nodes[index - 1];
    const current = report.nodes[index];
    if (previous.stage !== null && previous.stage === current.stage) {
      successors.push({from: previous.id, to: current.id, edge: 'NEXT'});
    }
  }
  const edges = report.references.map(reference => ({
    kind: reference.kind, name: reference.name, from: reference.from, to: reference.to, status: reference.status,
    followed: false, startByte: reference.startByte, endByte: reference.endByte,
  }));
  return {
    ...empty('dockerfile', 'RECORDED'),
    controlFlow: {status: 'INSTRUCTION_ORDER', successors},
    dependencies: {status: 'STAGE_REFERENCES_NOT_PULLED', edges},
    diagnostics: [],
  };
}

export function observeStaticStructure(language, source, path) {
  if (!languages.has(language)) throw new TypeError('Unsupported static structure language');
  if (language === 'html' || language === 'css') return webFlow(language, source, path);
  if (language === 'yaml') return yamlFlow(source, path);
  return dockerfileFlow(source, path);
}

function profile(id, fixture, limitations) {
  return {
    qualification: 'PARTIAL', scope: 'SINGLE_FILE', runStatus: 'NOT_EXECUTED', limitations,
    profiles: [{
      id, qualification: 'PARTIAL', platform: 'engineering', toolchains: ['TestLab static structure'],
      limitations, evidence: {independentQualification: 'NOT_QUALIFIED', fixtures: [fixture]},
    }],
  };
}

const fixture = 'backend/test/static-structure-flow.test.js';
const limit = 'Structural order is not execution, reachability, or semantic analysis. Catalog semanticAnalysis stays NOT_IMPLEMENTED.';

export function staticStructureCatalog() {
  return {
    html: {controlFlow: profile('html-structural-containment', fixture, [limit, 'HTML parent and child spans only. Scripts are not analyzed.'])},
    css: {controlFlow: profile('css-structural-containment', fixture, [limit, 'CSS tree containment only. The cascade is not evaluated.'])},
    yaml: {
      controlFlow: profile('yaml-structural-containment', fixture, [limit, 'YAML 1.2 core node containment. Alias expansion is not evaluated.']),
      dataFlow: profile('yaml-anchor-edges', fixture, [limit, 'An alias names an anchor in the same document or stays unbound.']),
      dependencies: profile('yaml-no-external-load', fixture, [limit, 'The core schema does not load another file.']),
    },
    dockerfile: {
      controlFlow: profile('dockerfile-instruction-successors', fixture, [limit, 'Instruction order inside one stage. RUN is not executed.']),
      dependencies: profile('dockerfile-stage-dependencies', fixture, [limit, 'FROM and COPY --from are recorded and not pulled.']),
    },
  };
}
