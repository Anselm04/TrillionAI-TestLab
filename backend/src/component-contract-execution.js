import {createHash} from 'node:crypto';
import {copyFile, mkdtemp, mkdir, readFile, rm, stat, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {assessComponentContract} from './component-contract-accounting.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const behavior = Buffer.from('component-behavior-v2');
const changed = Buffer.from('component-behavior-changed');
const expectedDigest = hash(behavior);
const expectedInterface = 'interface';
const componentByteBudget = 65536;
const contract = {id: 'ledger', toVersion: '2.0.0', expectedBehaviorDigest: expectedDigest};
const categories = ['recorded', 'substituted', 'missingProvenance', 'baselineMismatch', 'changed', 'notComposed', 'rollbackMissing', 'resourceNotCompared'];

async function isFile(path) {
  try {
    return (await stat(path)).isFile();
  } catch (error) {
    if (error?.code === 'ENOENT') return false;
    throw error;
  }
}

// Flags come from files written in this directory, not from a caller label.
async function writeSide(dir, spec, rollbackBytes = spec.bytes) {
  await mkdir(dir, {recursive: true, mode: 0o700});
  const componentPath = join(dir, spec.substituted ? 'other.bin' : 'component.bin');
  await writeFile(componentPath, spec.bytes);
  if (spec.composed) await writeFile(join(dir, 'interface.txt'), expectedInterface);
  await writeFile(join(dir, 'manifest.json'), JSON.stringify({version: spec.version}));
  const component = await readFile(componentPath);
  const behaviorDigest = hash(component);
  let provenance = 'MISSING';
  if (spec.substituted) provenance = 'SUBSTITUTED';
  else if (spec.provenance === 'pinned') {
    const line = `PINNED ${hash(spec.bytes)}\n`;
    await writeFile(join(dir, 'provenance.txt'), line);
    provenance = await readFile(join(dir, 'provenance.txt'), 'utf8') === `PINNED ${behaviorDigest}\n` ? 'PINNED' : 'MISSING';
  }
  const interfacePath = join(dir, 'interface.txt');
  const composed = await isFile(join(dir, 'component.bin')) && await isFile(interfacePath) &&
    await readFile(interfacePath, 'utf8') === expectedInterface;
  let rollbackDigest = null;
  if (spec.rollback) {
    const rollback = join(dir, 'rollback.bin');
    await writeFile(rollback, rollbackBytes);
    await copyFile(rollback, componentPath);
    const restored = await readFile(componentPath);
    await writeFile(componentPath, component);
    if (hash(await readFile(componentPath)) !== behaviorDigest) {
      throw Error('Component fixture could not reapply the candidate after rollback');
    }
    rollbackDigest = hash(restored);
  }
  const info = await stat(componentPath);
  const byteBudget = spec.byteBudget ?? componentByteBudget;
  const resourceCompared = info.isFile() && info.size === component.length &&
    info.size > 0 && info.size <= byteBudget;
  const rollbackAvailable = rollbackDigest !== null && rollbackDigest === hash(rollbackBytes);
  const manifest = JSON.parse(await readFile(join(dir, 'manifest.json'), 'utf8'));
  return {
    observation: {version: manifest.version, behaviorDigest, provenance, composed, resourceCompared, rollbackAvailable},
    evidence: {componentBytes: info.size, byteBudget, rollbackDigest},
  };
}

const plans = [
  ['recorded', 'recorded', {bytes: behavior, version: '2.0.0', composed: true, provenance: 'pinned', rollback: true, baselineBytes: behavior}],
  ['substituted', 'substituted', {bytes: behavior, version: '2.0.0', composed: true, provenance: 'pinned', rollback: true, substituted: true, baselineBytes: behavior}],
  ['missing-provenance', 'missingProvenance', {bytes: behavior, version: '2.0.0', composed: true, provenance: 'missing', rollback: true, baselineBytes: behavior}],
  ['baseline-mismatch', 'baselineMismatch', {bytes: behavior, version: '2.0.0', composed: true, provenance: 'pinned', rollback: true, baselineBytes: changed}],
  ['changed', 'changed', {bytes: changed, version: '2.0.0', composed: true, provenance: 'pinned', rollback: true, baselineBytes: behavior}],
  ['not-composed', 'notComposed', {bytes: behavior, version: '2.0.0', composed: false, provenance: 'pinned', rollback: true, baselineBytes: behavior}],
  ['rollback-missing', 'rollbackMissing', {bytes: behavior, version: '2.0.0', composed: true, provenance: 'pinned', rollback: false, baselineBytes: behavior}],
  ['resource-not-compared', 'resourceNotCompared', {bytes: behavior, version: '2.0.0', composed: true, provenance: 'pinned', rollback: true, byteBudget: 1, baselineBytes: behavior}],
];

// Local component bytes only. This is not a registry, upgrade, or product test.
export async function executeComponentContractControls() {
  const root = await mkdtemp(join(tmpdir(), 'testlab-component-'));
  try {
    const observations = [];
    const fixtureEvidence = [];
    for (const [id, , spec] of plans) {
      const base = join(root, id);
      const baseline = await writeSide(join(base, 'baseline'), {...spec, bytes: spec.baselineBytes, version: '1.0.0', substituted: false, byteBudget: componentByteBudget});
      const rollbackBytes = await readFile(join(base, 'baseline', 'component.bin'));
      const candidate = await writeSide(join(base, 'candidate'), spec, rollbackBytes);
      observations.push({id, contract, baseline: baseline.observation, candidate: candidate.observation});
      fixtureEvidence.push({id, baseline: baseline.evidence, candidate: candidate.evidence});
    }
    const cases = plans.map(([id, expected]) => ({id, expected}));
    const reports = observations.map(item => ({id: item.id, ...assessComponentContract(item.contract, item.baseline, item.candidate)}));
    return {
      schemaVersion: 1,
      scope: 'Local component files. Not an integrated product test or package registry.',
      cases, observations, reports, fixtureEvidence,
      componentControlsPassed: reports.every(report => report.category === cases.find(item => item.id === report.id).expected),
      integratedProduct: 'NOT_TESTED',
      productionReady: false,
      deploymentAuthorized: false,
    };
  } finally {
    await rm(root, {recursive: true, force: true});
  }
}

export function assessComponentExecutions(fixtures, observations) {
  if (!Array.isArray(fixtures) || fixtures.length !== categories.length || !Array.isArray(observations) || observations.length > fixtures.length) {
    throw new Error('Invalid component execution inputs');
  }
  const expected = new Map();
  for (const fixture of fixtures) {
    if (!fixture || typeof fixture.id !== 'string' || !/^[a-z][a-z-]{0,63}$/.test(fixture.id) || expected.has(fixture.id) || !categories.includes(fixture.expected)) {
      throw new Error('Invalid component fixture');
    }
    expected.set(fixture.id, fixture.expected);
  }
  if (expected.size !== categories.length || categories.some(category => ![...expected.values()].includes(category))) {
    throw new Error('Component fixtures must cover every local outcome');
  }
  const observed = new Map();
  for (const item of observations) {
    if (!item || !expected.has(item.id) || observed.has(item.id)) throw new Error('Invalid component observation');
    observed.set(item.id, assessComponentContract(item.contract, item.baseline, item.candidate));
  }
  const results = [];
  let missing = 0;
  let mismatch = 0;
  for (const [id, category] of expected) {
    const report = observed.get(id);
    if (!report) {
      missing += 1;
      results.push({id, expected: category, actual: 'MISSING', integratedProduct: 'NOT_TESTED'});
      continue;
    }
    if (report.category !== category || report.integratedProduct !== 'NOT_TESTED') mismatch += 1;
    results.push({id, expected: category, actual: report.category, status: report.status, integratedProduct: report.integratedProduct});
  }
  return {
    schemaVersion: 1,
    scope: 'Local component-file execution. Not an integrated product test.',
    status: missing ? 'COMPONENT_INCOMPLETE' : mismatch ? 'COMPONENT_MISMATCH' : 'COMPONENT_RECORDED',
    integratedProduct: 'NOT_TESTED',
    results,
    productionReady: false,
    deploymentAuthorized: false,
  };
}
