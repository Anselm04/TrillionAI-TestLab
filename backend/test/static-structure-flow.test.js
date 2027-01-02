import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
import {observeStaticStructure} from '../src/static-structure-flow.js';

test('static trees record containment and do not execute', () => {
  const html = observeStaticStructure('html', '<!doctype html><p>ok</p>\n', 'page.html');
  assert.equal(html.status, 'RECORDED');
  assert.equal(html.executed, false);
  assert.equal(html.reachability, 'NOT_DECIDED');
  assert.equal(html.controlFlow.successors.some(edge => edge.edge === 'CONTAINS'), true);
  const css = observeStaticStructure('css', 'p { color: #fff; }\n', 'site.css');
  assert.equal(css.status, 'RECORDED');
  assert.equal(css.executed, false);
  assert.equal(css.controlFlow.successors.some(edge => edge.edge === 'CONTAINS'), true);
});

test('YAML aliases stay inside the document and Docker stages are not pulled', () => {
  const yaml = observeStaticStructure('yaml', '%YAML 1.2\n---\nlimit: &base 1\nother: *base\n', 'config.yaml');
  assert.equal(yaml.status, 'RECORDED', yaml.diagnostics[0]?.message);
  assert.equal(yaml.executed, false);
  assert.equal(yaml.dataFlow.reachingDefinitions, 'NOT_DECIDED');
  assert.equal(yaml.dataFlow.reads.some(read => read.name === 'base' && read.status === 'ANCHOR_TARGET'), true);
  assert.equal(yaml.dependencies.status, 'NO_EXTERNAL_DEPENDENCY');
  const unbound = observeStaticStructure('yaml', '%YAML 1.2\n---\nother: *missing\n', 'broken.yaml');
  assert.equal(unbound.status, 'NOT_RECORDED');
  const docker = observeStaticStructure('dockerfile',
    'FROM scratch AS base\nFROM base AS build\nCOPY --from=base /a /b\n', 'Dockerfile');
  assert.equal(docker.status, 'RECORDED', docker.diagnostics[0]?.message);
  assert.equal(docker.executed, false);
  assert.equal(docker.controlFlow.successors.some(edge => edge.edge === 'NEXT'), true);
  assert.equal(docker.dependencies.edges.some(edge => edge.status === 'LOCAL_STAGE' && edge.followed === false), true);
  const external = observeStaticStructure('dockerfile', 'FROM alpine:3\n', 'Dockerfile');
  assert.equal(external.dependencies.edges[0].status, 'EXTERNAL_IMAGE_OR_CONTEXT');
  assert.equal(external.dependencies.edges[0].followed, false);
});

test('the catalog records the new static evidence without claiming execution', () => {
  const catalog = catalogLanguageCapabilities();
  const coverage = id => catalog.languages.find(language => language.id === id).coverage;
  assert.equal(coverage('html').syntacticControlFlow.profiles[0].id, 'html-structural-containment');
  assert.equal(coverage('css').syntacticControlFlow.profiles[0].id, 'css-structural-containment');
  assert.equal(coverage('yaml').syntacticDataFlow.profiles[0].id, 'yaml-anchor-edges');
  assert.equal(coverage('yaml').submittedDependencies.profiles[0].id, 'yaml-no-external-load');
  assert.equal(coverage('dockerfile').submittedDependencies.profiles[0].id, 'dockerfile-stage-dependencies');
  assert.equal(coverage('webassembly').submittedDependencies.profiles[0].id, 'webassembly-submitted-interfaces');
  for (const id of ['html', 'css', 'yaml', 'dockerfile', 'webassembly']) {
    const row = languageRequirementTrace({languageId: id}).languages[0].requirements.find(item => item.id === id === 'webassembly' ? 'LANG-08' : 'LANG-07');
    assert.equal(row.status, 'PARTIALLY_IMPLEMENTED', id);
    assert.equal(coverage(id).runStatus, 'NOT_EXECUTED');
  }
  const wasm = languageRequirementTrace({languageId: 'webassembly'}).languages[0].requirements.find(item => item.id === 'LANG-08');
  assert.equal(wasm.status, 'PARTIALLY_IMPLEMENTED');
  const yamlDeps = languageRequirementTrace({languageId: 'yaml'}).languages[0].requirements.find(item => item.id === 'LANG-08');
  assert.equal(yamlDeps.status, 'PARTIALLY_IMPLEMENTED');
});
