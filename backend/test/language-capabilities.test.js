import assert from 'node:assert/strict';
import { access } from 'node:fs/promises';
import { test } from 'node:test';
import { catalogLanguageCapabilities } from '../src/language-capabilities.js';
import { listLanguageCatalog } from '../src/language-intelligence.js';

test('language execution coverage is separate from source identification and run results', () => {
  const registry = catalogLanguageCapabilities();
  assert.equal(registry.coverageSchemaVersion, 1);
  assert.equal(registry.productionReady, false);
  assert.equal(registry.parsing, 'PARTIAL');
  assert.equal(registry.parsingScope, 'PYTHON_CPYTHON_3_12_8_GRAMMAR_FIXTURE_ONLY');
  assert.equal(registry.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.deepEqual(registry.unlistedLanguage, {
    qualification: 'UNSUPPORTED',
    runStatus: 'NOT_EXECUTED',
  });
  assert.deepEqual(
    registry.languages.map(({ coverage, ...language }) => language),
    listLanguageCatalog(),
  );

  for (const { id, coverage } of registry.languages) {
    assert.equal(coverage.runStatus, 'NOT_EXECUTED', id);
    if (id !== 'javascript' && id !== 'python') {
      assert.deepEqual(coverage, {
        qualification: 'UNSUPPORTED',
        runStatus: 'NOT_EXECUTED',
        executionProfiles: [],
        comprehensionProfiles: [],
      }, id);
    }
  }
  const javascript = registry.languages.find(language => language.id === 'javascript').coverage;
  assert.equal(javascript.qualification, 'PARTIAL');
  assert.deepEqual(javascript.executionProfiles.map(profile => profile.id), [
    'node.builtin-test', 'qemu-node',
  ]);
  assert.deepEqual(javascript.comprehensionProfiles, []);
  const python = registry.languages.find(language => language.id === 'python').coverage;
  assert.equal(python.qualification, 'PARTIAL');
  assert.deepEqual(python.executionProfiles, []);
  assert.deepEqual(python.comprehensionProfiles.map(profile => profile.id), [
    'cpython-peg-ast-3.12.8',
  ]);
  assert.equal(python.comprehensionProfiles[0].kind, 'GRAMMAR_BACKED_PARSE');
  assert.equal(python.comprehensionProfiles[0].qualification, 'FIXTURE_QUALIFIED');
  assert.ok(python.comprehensionProfiles[0].limitations.some(limit => limit.includes('not executed')));
});

test('qualified profile declarations have traceable fixtures and isolated response copies', async () => {
  const snapshot = () => catalogLanguageCapabilities().languages
    .find(language => language.id === 'javascript').coverage.executionProfiles;
  const profiles = snapshot();
  for (const profile of profiles) {
    assert.equal(profile.qualification, 'FIXTURE_QUALIFIED');
    assert.ok(profile.platform);
    assert.ok(profile.toolchains.length);
    assert.ok(profile.prerequisites.length);
    assert.ok(profile.limitations.length);
    assert.match(profile.evidence.revision, /^[0-9a-f]{40}$/);
    assert.match(profile.evidence.runId, /^[0-9]+$/);
    assert.ok(profile.evidence.job);
    assert.ok(profile.evidence.fixtures.length);
    for (const path of [profile.evidence.workflow, ...profile.evidence.fixtures]) {
      await access(new URL(`../../${path}`, import.meta.url));
    }
  }

  profiles[0].toolchains.length = 0;
  profiles[1].evidence.fixtures.length = 0;
  const fresh = snapshot();
  assert.ok(fresh[0].toolchains.length);
  assert.ok(fresh[1].evidence.fixtures.length);

  const python = catalogLanguageCapabilities().languages
    .find(language => language.id === 'python').coverage.comprehensionProfiles;
  for (const path of [python[0].evidence.workflow, ...python[0].evidence.fixtures]) {
    await access(new URL(`../../${path}`, import.meta.url));
  }
  python[0].limitations.length = 0;
  const reread = catalogLanguageCapabilities().languages
    .find(language => language.id === 'python').coverage.comprehensionProfiles;
  assert.ok(reread[0].limitations.length);
});
