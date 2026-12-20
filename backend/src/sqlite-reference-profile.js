import {createHash} from 'node:crypto';
import {isAbsolute} from 'node:path';
import {readInactiveDatabase} from './interrupted-recovery.js';
import {compareReviewedFixtureRevisions} from './reviewed-fixture-comparison.js';

const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const identifier = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const sha = /^[a-f0-9]{64}$/;
const valid = (value, pattern) => typeof value === 'string' && pattern.test(value);
const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

function register(references) {
  if (!Array.isArray(references) || references.length < 1 || references.length > 30) {
    throw Error('Invalid SQLite reference registration');
  }
  const seen = new Set();
  return Array.from(references, reference => {
    const {checkId, table, column, parentTable, parentColumn, columns, parentColumns} = reference ?? {};
    if (!valid(checkId, id) || seen.has(checkId) ||
        ![table, parentTable].every(name => valid(name, identifier))) {
      throw Error('Invalid SQLite reference');
    }
    seen.add(checkId);
    if (columns === undefined && parentColumns === undefined) {
      if (![column, parentColumn].every(name => valid(name, identifier))) {
        throw Error('Invalid SQLite reference');
      }
      return {checkId, table, column, parentTable, parentColumn};
    }
    if (column !== undefined || parentColumn !== undefined ||
        !Array.isArray(columns) || !Array.isArray(parentColumns) ||
        columns.length < 2 || columns.length > 8 || parentColumns.length !== columns.length) {
      throw Error('Invalid composite SQLite reference');
    }
    const pairs = [Array.from(columns), Array.from(parentColumns)];
    for (const names of pairs) {
      if (!names.every(name => valid(name, identifier)) ||
          new Set(names.map(name => name.toLowerCase())).size !== names.length) {
        throw Error('Invalid composite SQLite reference columns');
      }
    }
    return {checkId, table, columns: pairs[0], parentTable, parentColumns: pairs[1]};
  });
}

function inspect(database, references) {
  const parent = database.prepare(`
    SELECT 1 FROM sqlite_schema AS schema, pragma_table_info(schema.name) AS columns
    WHERE schema.type = 'table' AND schema.name = ? COLLATE NOCASE AND columns.name = ? COLLATE NOCASE`);
  const declared = database.prepare(`
    SELECT id, seq, "from" AS child, "to" AS parent FROM pragma_foreign_key_list(?)
    WHERE "table" = ? COLLATE NOCASE ORDER BY id, seq`);
  const violation = database.prepare('SELECT 1 FROM pragma_foreign_key_check(?) WHERE fkid = ? LIMIT 1');
  return references.map(reference => {
    const {checkId, table, parentTable} = reference;
    const columns = reference.columns ?? [reference.column];
    const parentColumns = reference.parentColumns ?? [reference.parentColumn];
    const declarations = new Map();
    for (const row of declared.iterate(table, parentTable)) {
      if (!declarations.has(row.id)) declarations.set(row.id, []);
      declarations.get(row.id).push(row);
    }
    const keys = [...declarations].filter(([, rows]) =>
      rows.length === columns.length && rows.every((row, index) =>
        row.seq === index && valid(row.child, identifier) && valid(row.parent, identifier) &&
        row.child.toLowerCase() === columns[index].toLowerCase() &&
        row.parent.toLowerCase() === parentColumns[index].toLowerCase()));
    const issues = [];
    if (!keys.length) issues.push('REFERENCE_NOT_DECLARED');
    else if (parentColumns.some(column => !parent.get(parentTable, column))) issues.push('REFERENCE_TARGET_MISSING');
    else if (keys.some(([key]) => violation.get(table, key))) issues.push('REFERENCE_VIOLATION');
    return {checkId, issues};
  });
}

// Reads only operator-controlled, inactive SQLite fixture files. Submitted
// source does not supply SQL or the fixture path.
export function createSqliteReferenceProfile({
  profileId, environmentId, revisionSha256, fixtureSha256, workspaceRoot,
  references, openFixture, openReviewer, checkCapacity
} = {}) {
  if (![profileId, environmentId].every(value => valid(value, id)) ||
      ![revisionSha256, fixtureSha256].every(value => valid(value, sha)) ||
      typeof workspaceRoot !== 'string' || !isAbsolute(workspaceRoot) ||
      [openFixture, openReviewer, checkCapacity].some(value => typeof value !== 'function') ||
      openFixture === openReviewer) throw Error('Separate registered SQLite fixtures required');
  const registered = register(references);
  const contractSha256 = hash({kind: 'sqlite-references', version: 1, environmentId, references: registered});
  const definitionSha256 = hash({kind: 'sqlite-references', version: 1, profileId, environmentId,
    revisionSha256, fixtureSha256, references: registered});
  const bound = context => context?.profileId === profileId && valid(context.runId, id) &&
    context.revisionSha256 === revisionSha256 && context.definitionSha256 === definitionSha256;
  const status = report => report.findings.some(finding => finding.issues.length) ? 'FAILED' : 'PASSED';

  async function collect(context, halt, open) {
    const deadline = AbortSignal.timeout(10000);
    const signal = halt ? AbortSignal.any([halt, deadline]) : deadline;
    signal.throwIfAborted();
    if (await checkCapacity() !== true) throw Error('SQLite fixture capacity unavailable');
    signal.throwIfAborted();
    const fixture = await open({...context, environmentId, fixtureSha256}, signal);
    try {
      signal.throwIfAborted();
      if (fixture?.revisionSha256 !== revisionSha256 || fixture.fixtureSha256 !== fixtureSha256 ||
          fixture.environmentId !== environmentId || typeof fixture.close !== 'function') {
        throw Error('SQLite fixture binding mismatch');
      }
      const report = await readInactiveDatabase(fixture.path, workspaceRoot, (database, snapshotSha256) => ({
        fixtureSha256, snapshotSha256, findings: inspect(database, registered)
      }), {maxStoreBytes: 4 * 1024 * 1024});
      signal.throwIfAborted();
      return report;
    } finally {
      await fixture?.close?.();
    }
  }

  return Object.freeze({
    id: profileId, definitionSha256, contractSha256,
    async execute(context, signal) {
      if (!bound(context)) throw Error('Unregistered SQLite contract');
      const report = await collect(context, signal, openFixture);
      return {...context, testId: profileId, environmentId, status: status(report), report,
        evidenceId: hash({runId: context.runId, report})};
    },
    async verify(observation, context, signal) {
      try {
        if (!bound(observation) || !bound(context) || observation.runId !== context.runId ||
            observation.testId !== profileId || observation.environmentId !== environmentId ||
            observation.report?.fixtureSha256 !== fixtureSha256 || !valid(observation.report.snapshotSha256, sha) ||
            observation.status !== status(observation.report) ||
            observation.evidenceId !== hash({runId: context.runId, report: observation.report})) return false;
        const reviewed = await collect(context, signal, openReviewer);
        return hash(reviewed.findings) === hash(observation.report.findings);
      } catch {
        return false;
      }
    }
  });
}

export function compareReviewedSqliteRevisions(options) {
  return compareReviewedFixtureRevisions({...options, findings: report => report.findings});
}
