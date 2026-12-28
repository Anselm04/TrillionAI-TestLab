import {createHash} from 'node:crypto';
import {mkdtemp, mkdir, readFile, rm, stat, utimes, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {assessComplianceEvidence} from './compliance-evidence-accounting.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const revision = 'compliance-revision-1';
const windowMs = 24 * 60 * 60 * 1000;
const categories = ['recorded', 'documentOnly', 'missing', 'integrityFailure', 'incomplete'];

async function isFile(path) {
  try {
    return (await stat(path)).isFile();
  } catch (error) {
    if (error?.code === 'ENOENT') return false;
    throw error;
  }
}

async function observeControl(dir, spec) {
  await mkdir(dir, {recursive: true, mode: 0o700});
  const document = join(dir, 'document.md');
  const recordPath = join(dir, 'record.json');
  const exportPath = join(dir, 'export.json');
  if (spec.document) await writeFile(document, 'retention policy\n');
  let expectedDigest;
  if (spec.record) {
    const body = {id: spec.id, revision: spec.revision ?? revision};
    if (spec.complete !== false) body.scope = 'local-export';
    const enrolled = Buffer.from(JSON.stringify(body));
    expectedDigest = hash(enrolled);
    await writeFile(recordPath, enrolled);
    if (spec.export) await writeFile(exportPath, await readFile(recordPath));
    if (spec.corrupt) {
      // Identical edited copies still disagree with the enrolled record.
      const tampered = JSON.stringify({...body, scope: 'altered-export'});
      await writeFile(recordPath, tampered);
      await writeFile(exportPath, tampered);
    }
    if (spec.stale) {
      const old = new Date(Date.now() - 48 * 60 * 60 * 1000);
      await utimes(recordPath, old, old);
    }
  }
  const documentPresent = await isFile(document);
  if (!spec.test) {
    return {id: spec.id, documentPresent, independentlyTested: false, revisionBound: false, intact: false, fresh: false, complete: false, exportVerified: false};
  }
  const raw = await readFile(recordPath, 'utf8');
  const parsed = JSON.parse(raw);
  const complete = parsed.id === spec.id && parsed.revision === (spec.revision ?? revision) && parsed.scope === 'local-export';
  const revisionBound = parsed.revision === revision;
  const info = await stat(recordPath);
  const ageMs = Date.now() - Math.floor(info.mtimeMs);
  const fresh = Number.isFinite(ageMs) && ageMs >= 0 && ageMs <= windowMs;
  const exportPresent = await isFile(exportPath);
  const exportVerified = exportPresent && hash(await readFile(exportPath)) === expectedDigest;
  const intact = hash(Buffer.from(raw)) === expectedDigest && (!exportPresent || exportVerified);
  return {
    id: spec.id, documentPresent, independentlyTested: true, revisionBound, intact, fresh, complete, exportVerified,
  };
}

const plans = [
  ['recorded', 'recorded', {document: true, record: true, export: true, test: true}],
  ['document-only', 'documentOnly', {document: true, record: false, test: false}],
  ['missing', 'missing', {document: false, record: false, test: false}],
  ['integrity', 'integrityFailure', {document: true, record: true, export: true, corrupt: true, test: true}],
  ['stale', 'incomplete', {document: true, record: true, export: true, stale: true, test: true}],
  ['export-missing', 'incomplete', {document: true, record: true, export: false, test: true}],
  ['incomplete-record', 'incomplete', {document: true, record: true, export: true, complete: false, test: true}],
];

// Local files only. A document is not evidence that a control works.
export async function executeComplianceEvidenceControls() {
  const root = await mkdtemp(join(tmpdir(), 'testlab-compliance-'));
  try {
    const controls = [];
    for (const [id, , spec] of plans) controls.push(await observeControl(join(root, id), {...spec, id}));
    const assessment = assessComplianceEvidence(controls);
    const cases = plans.map(([id, expected]) => ({id, expected}));
    return {
      schemaVersion: 1,
      scope: 'Local compliance files. A document is not a tested control and this is not a certification.',
      cases,
      observations: controls,
      assessment,
      evidenceControlsPassed: controls.every(control => assessment.results.find(item => item.id === control.id).category === cases.find(item => item.id === control.id).expected),
      documentsAreNotControls: true,
      effectivenessClaim: false,
      productionReady: false,
      deploymentAuthorized: false,
    };
  } finally {
    await rm(root, {recursive: true, force: true});
  }
}

export function assessComplianceExecutions(fixtures, observations) {
  if (!Array.isArray(fixtures) || fixtures.length !== plans.length || !Array.isArray(observations) || observations.length > fixtures.length) {
    throw new Error('Invalid compliance execution inputs');
  }
  const expected = new Map();
  for (const fixture of fixtures) {
    if (!fixture || typeof fixture.id !== 'string' || !/^[a-z][a-z-]{0,63}$/.test(fixture.id) || expected.has(fixture.id) || !categories.includes(fixture.expected)) {
      throw new Error('Invalid compliance fixture');
    }
    expected.set(fixture.id, fixture.expected);
  }
  if ([...expected.values()].filter((value, index, all) => all.indexOf(value) === index).length !== categories.length || categories.some(category => ![...expected.values()].includes(category))) {
    throw new Error('Compliance fixtures must cover every local outcome');
  }
  const observed = new Map();
  for (const item of observations) {
    if (!item || !expected.has(item.id) || observed.has(item.id)) throw new Error('Invalid compliance observation');
    observed.set(item.id, item);
  }
  const assessment = observed.size ? assessComplianceEvidence([...observed.values()]) : null;
  const results = [];
  let missing = 0;
  let mismatch = 0;
  for (const [id, category] of expected) {
    const report = assessment?.results.find(item => item.id === id);
    if (!report) {
      missing += 1;
      results.push({id, expected: category, actual: 'MISSING'});
      continue;
    }
    if (report.category !== category) mismatch += 1;
    results.push({id, expected: category, actual: report.category});
  }
  return {
    schemaVersion: 1,
    scope: 'Local compliance-file execution. Documents are not controls.',
    status: missing ? 'EVIDENCE_INCOMPLETE' : mismatch ? 'EVIDENCE_MISMATCH' : 'EVIDENCE_RECORDED',
    documentsAreNotControls: true,
    effectivenessClaim: false,
    results,
    productionReady: false,
    deploymentAuthorized: false,
  };
}
