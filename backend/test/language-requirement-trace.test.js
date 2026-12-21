import assert from 'node:assert/strict';
import test from 'node:test';
import {listLanguageCatalog} from '../src/language-intelligence.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';

test('every registered language traces all 50 authoritative requirements without claiming release', () => {
  const matrix = languageRequirementTrace();
  assert.deepEqual(matrix.languages.map(language => language.id), listLanguageCatalog().map(language => language.id));
  assert.equal(matrix.requirements.length, 50);
  assert.equal(matrix.requirements[0].id, 'LANG-01');
  assert.equal(matrix.requirements.at(-1).id, 'LANG-50');
  assert.equal(matrix.productionReady, false);
  for (const language of matrix.languages) {
    assert.deepEqual(language.requirements.map(requirement => requirement.id), matrix.requirements.map(requirement => requirement.id));
    assert.equal(language.customerRunStatus, 'NOT_EXECUTED');
    assert.ok(language.requirements.every(row => Array.isArray(row.evidence) && row.scope));
  }
});

test('fixture qualification stays evidence for a scoped observation', () => {
  const [python] = languageRequirementTrace({languageId: 'python'}).languages;
  const query = id => python.requirements.find(row => row.id === id);
  assert.equal(query('LANG-02').status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(query('LANG-02').evidence[0].qualification, 'FIXTURE_QUALIFIED');
  assert.equal(query('LANG-39').status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(query('LANG-39').evidence[0].evidence.runId, '50887674871');
  assert.equal(query('LANG-50').status, 'UNASSESSED');
});

test('missing registered parser and unreconciled evidence remain distinct', () => {
  const [dart] = languageRequirementTrace({languageId: 'dart'}).languages;
  assert.equal(dart.requirements[1].status, 'NOT_IMPLEMENTED');
  assert.equal(dart.requirements[2].status, 'UNASSESSED');
  assert.throws(() => languageRequirementTrace({languageId: 'unknown'}), /Unregistered language/);
  dart.requirements[1].scope = 'modified';
  assert.notEqual(languageRequirementTrace({languageId: 'dart'}).languages[0].requirements[1].scope, 'modified');
});
