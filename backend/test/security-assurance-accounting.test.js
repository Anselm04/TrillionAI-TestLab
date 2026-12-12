import test from 'node:test';
import assert from 'node:assert/strict';
import {assessSecurityAssurance as assess} from '../src/security-assurance-accounting.js';

const domains = ['ROTATION', 'SIGNATURE', 'SUPPLY_CHAIN', 'MEMORY_SAFETY', 'ISOLATED_SCENARIO'];
const cases = [
  ...domains.map(domain => ({id: domain.toLowerCase(), domain, expected: 'REJECT'})),
  {id: 'rotation-ok', domain: 'ROTATION', expected: 'ACCEPT'},
];
const observations = cases.map(item => ({id: item.id, actual: item.expected}));

test('records every security domain without a blanket safety claim', () => {
  const result = assess(cases, observations);
  assert.equal(result.status, 'SECURITY_ASSURANCE_RECORDED');
  assert.equal(result.blanketSafetyClaim, false);
  assert.equal(result.counts.correctAccept, 1);
  assert.equal(result.counts.correctReject, 5);
  assert.deepEqual(result.missingDomains, []);
  assert.equal(result.productionReady, false);
  assert.equal(result.deploymentAuthorized, false);
});

test('a false accept fails and an unexecuted control stays incomplete', () => {
  const wrong = observations.map(item => item.id === 'rotation-ok' ? {...item, actual: 'REJECT'} : item);
  assert.equal(assess(cases, wrong).status, 'SECURITY_ASSURANCE_FAILED');
  assert.equal(assess(cases, wrong).counts.falseReject, 1);
  const skipped = observations.map(item => item.id === 'signature' ? {...item, actual: 'NOT_EXECUTED'} : item);
  const incomplete = assess(cases, skipped);
  assert.equal(incomplete.status, 'SECURITY_ASSURANCE_INCOMPLETE');
  assert.equal(incomplete.counts.notExecuted, 1);
  assert.equal(incomplete.blanketSafetyClaim, false);
});

test('missing a domain or a control cannot be recorded', () => {
  const narrowed = cases.filter(item => item.domain !== 'MEMORY_SAFETY');
  const result = assess(narrowed, observations.filter(item => item.id !== 'memory_safety'));
  assert.equal(result.status, 'SECURITY_ASSURANCE_INCOMPLETE');
  assert.deepEqual(result.missingDomains, ['MEMORY_SAFETY']);
  const dropped = observations.filter(item => item.id !== 'signature');
  assert.equal(assess(cases, dropped).counts.missing, 1);
  assert.equal(assess(cases, dropped).status, 'SECURITY_ASSURANCE_INCOMPLETE');
});

test('rejects source text, one-sided controls and an invented pass', () => {
  assert.throws(() => assess(cases.map(item => ({...item, source: 'secret'})), observations));
  assert.throws(() => assess(cases, observations.map(item => ({...item, qualified: true}))));
  assert.throws(() => assess(cases.map(item => ({...item, expected: 'ACCEPT'})), observations.map(item => ({...item, actual: 'ACCEPT'}))));
  assert.throws(() => assess(cases, [{id: 'rotation-ok', actual: 'SAFE'}]));
});
