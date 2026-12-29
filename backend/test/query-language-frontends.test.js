import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {test} from 'node:test';
import {attestSample, reviewSample, verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {analyzeQuerySource, executeRegisteredQueryModel, querySampleObservation} from '../src/query-language-frontends.js';

const digest = value => createHash('sha256').update(value).digest('hex');

test('bounded SQL records a projection and does not open a database', () => {
  const source = 'SELECT name FROM people WHERE age > 17\n';
  const report = querySampleObservation('sql', source, 'adults.sql');
  assert.equal(report.status, 'PARSED');
  assert.equal(report.dialect, 'bounded-sql-subset-1');
  assert.equal(report.languageVersion, 'NOT_DETERMINED');
  assert.equal(report.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(report.executed, false);
  assert.equal(report.nativeExecution, 'NOT_PERFORMED');
  assert.equal(report.reachingDefinitions, 'NOT_DECIDED');
  assert.equal(report.controlFlow.status, 'NOT_APPLICABLE');
  assert.deepEqual(report.controlFlow.successors, []);
  assert.equal(report.dataFlow.status, 'NOT_DECIDED');
  assert.deepEqual(report.dataFlow.projections, ['name']);
  assert.equal(report.symbols.find(symbol => symbol.kind === 'TABLE').name, 'people');
  assert.equal(report.dependencies.status, 'NO_EXTERNAL_DEPENDENCY');
  assert.equal(JSON.stringify(querySampleObservation('sql', source, 'adults.sql')), JSON.stringify(report));
});

test('SQL writes, loads, qualified names and extra statements are not followed', () => {
  const attach = analyzeQuerySource('sql', 'ATTACH DATABASE \'x\' AS extra\n', 'bad.sql');
  assert.equal(attach.status, 'REJECTED');
  assert.equal(attach.dependencies.status, 'REJECTED_NOT_FOLLOWED');
  assert.equal(attach.executed, false);
  const qualified = analyzeQuerySource('sql', 'SELECT name FROM db.people\n', 'bad.sql');
  assert.equal(qualified.status, 'REJECTED');
  const second = analyzeQuerySource('sql', 'SELECT name FROM people; SELECT age FROM people\n', 'bad.sql');
  assert.equal(second.status, 'SYNTAX_ERROR');
  const call = analyzeQuerySource('sql', 'SELECT load_extension(name) FROM people\n', 'bad.sql');
  assert.equal(call.status, 'UNSUPPORTED');
  const join = analyzeQuerySource('sql', 'SELECT name FROM people JOIN other\n', 'bad.sql');
  assert.equal(join.status, 'UNSUPPORTED');
  assert.throws(() => analyzeQuerySource('sql', 'SELECT name FROM people\n', '../bad.sql'));
});

test('GraphQL selections stay structural and imports are not followed', () => {
  const source = 'query Person {\n  person(age: 18) {\n    name\n  }\n}\n';
  const report = querySampleObservation('graphql', source, 'person.graphql');
  assert.equal(report.status, 'PARSED');
  assert.equal(report.dialect, 'bounded-graphql-subset-1');
  assert.equal(report.controlFlow.status, 'NOT_APPLICABLE');
  assert.equal(report.dataFlow.status, 'NOT_DECIDED');
  assert.deepEqual(report.dataFlow.projections, ['person', 'person.name']);
  assert.equal(report.symbols.find(symbol => symbol.kind === 'OPERATION').name, 'Person');
  assert.equal(report.nativeExecution, 'NOT_PERFORMED');
  assert.equal(report.semanticAnalysis, 'NOT_IMPLEMENTED');
  const imported = analyzeQuerySource('graphql', '#import "./secret.graphql"\nquery { name }\n', 'bad.graphql');
  assert.equal(imported.status, 'REJECTED');
  assert.equal(imported.dependencies.status, 'REJECTED_NOT_FOLLOWED');
  const mutation = analyzeQuerySource('graphql', 'mutation { name }\n', 'bad.graphql');
  assert.equal(mutation.status, 'REJECTED');
  const variable = analyzeQuerySource('graphql', 'query { person(id: $id) { name } }\n', 'bad.graphql');
  assert.equal(variable.status, 'REJECTED');
  assert.equal(analyzeQuerySource('graphql', 'SELECT name FROM people\n', 'person.graphql').status, 'SYNTAX_ERROR');
});

test('registered SQL rows and GraphQL selections are modeled without customer execution', () => {
  for (const id of ['sql-adults', 'sql-none', 'graphql-person']) {
    const observed = executeRegisteredQueryModel(id);
    assert.equal(observed.status, 'OBSERVED', id);
    assert.equal(observed.matched, true, id);
    assert.equal(observed.nativeExecution, 'NOT_PERFORMED', id);
    assert.equal(observed.executedCustomerSource, false, id);
    assert.equal(observed.semanticAnalysis, 'NOT_IMPLEMENTED', id);
  }
  assert.deepEqual(executeRegisteredQueryModel('sql-adults').observed, [{name: 'ann'}]);
  assert.deepEqual(executeRegisteredQueryModel('sql-none').observed, []);
  assert.equal(executeRegisteredQueryModel('graphql-person').model, 'BOUNDED_SELECTION_NOT_RESOLVED');
  assert.equal(executeRegisteredQueryModel('sql-adults').model, 'BOUNDED_ROWS_NOT_A_DATABASE');
  assert.throws(() => executeRegisteredQueryModel('customer-query'));
});

test('catalog records partial query adapters without claiming execution or fixture qualification', () => {
  for (const id of ['sql', 'graphql']) {
    const coverage = catalogLanguageCapabilities().languages.find(language => language.id === id).coverage;
    assert.equal(coverage.qualification, 'PARTIAL', id);
    assert.equal(coverage.runStatus, 'NOT_EXECUTED', id);
    assert.deepEqual(coverage.executionProfiles, [], id);
    assert.equal(coverage.parsing.qualification, 'PARTIAL', id);
    assert.equal(coverage.syntacticControlFlow.qualification, 'PARTIAL', id);
    assert.equal(coverage.syntacticDataFlow.qualification, 'PARTIAL', id);
    assert.equal(coverage.submittedDependencies.qualification, 'PARTIAL', id);
    assert.equal(coverage.parsing.profiles[0].evidence.independentQualification, 'NOT_QUALIFIED', id);
    assert.equal(coverage.semanticAnalysis, undefined, id);
  }
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(catalogLanguageCapabilities().productionReady, false);
});

test('independent sample review reproduces the SQL report and rejects a changed rerun', async () => {
  const adapter = sampleAssuranceAdapter('sql-bounded-syntax');
  const source = Buffer.from('SELECT name FROM people WHERE age > 17\n');
  const sample = {path: 'adults.sql', revisionSha256: digest('query-sql-sample'), source};
  const bound = adapter.bind(sample);
  const report = adapter.canonicalize(await adapter.observe(bound), bound);
  assert.equal(report.status, 'PARSED');
  assert.equal(report.executed, false);
  assert.equal(report.controlFlow.status, 'NOT_APPLICABLE');
  const worker = generateKeyPairSync('ed25519');
  const reviewer = generateKeyPairSync('ed25519');
  const identities = {controllerUid: 1001, workerUid: 1002, reviewerUid: 1003};
  const expected = {
    runId: '33333333-3333-4333-8333-333333333333',
    profileId: adapter.id,
    definitionSha256: (await import('../src/isolated-sample-assurance.js')).sampleDefinition(adapter, sample).definitionSha256,
    revisionSha256: bound.revisionSha256,
  };
  const attestation = attestSample({
    adapter, sample: bound, report, expected, workerPrivateKey: worker.privateKey, workerUid: identities.workerUid,
  });
  const accepted = await reviewSample({
    adapter, sample: bound, report, attestation, expected,
    workerPublicKey: worker.publicKey, reviewerPrivateKey: reviewer.privateKey, identities,
    rerun: async () => adapter.observe(bound),
  });
  assert.equal(accepted.decision.body.decision, 'ACCEPTED');
  assert.equal(accepted.decision.body.certification, 'NOT_CERTIFICATION');
  assert.equal(accepted.decision.body.productionReady, false);
  assert.equal(accepted.decision.body.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(verifySampleDecision({
    decision: accepted.decision, independentReport: accepted.independentReport, attestation, report, expected,
    sample: bound, adapter, workerPublicKey: worker.publicKey, reviewerPublicKey: reviewer.publicKey, identities,
  }), true);
  const blocked = await reviewSample({
    adapter, sample: bound, report, attestation, expected,
    workerPublicKey: worker.publicKey, reviewerPrivateKey: reviewer.privateKey, identities,
    rerun: async () => ({...report, symbols: []}),
  });
  assert.equal(blocked.decision.body.decision, 'BLOCKED');
});

test('GraphQL field and operation ranges match native parser locations', async () => {
  const {parse} = await import('graphql');
  const source = '# fixture\nquery Find { item(sku: "x") { quantity sku } other(count: 2) }';
  const report = querySampleObservation('graphql', source, 'query.graphql');
  assert.equal(report.status, 'PARSED');
  assert.equal(report.sourceSha256, digest(source));
  const operation = parse(source).definitions[0];
  assert.deepEqual([report.nodes[0].startByte, report.nodes[0].endByte], [operation.loc.start, operation.loc.end]);
  const fields = [];
  function walk(selection) {
    for (const field of selection.selections) {
      fields.push([field.name.value, field.loc.start, field.loc.end]);
      if (field.selectionSet) walk(field.selectionSet);
    }
  }
  walk(operation.selectionSet);
  assert.deepEqual(report.symbols.filter(symbol => symbol.kind === 'FIELD')
    .map(symbol => [symbol.name, symbol.startByte, symbol.endByte]), fields);
  for (const faulty of ['query { item() }', 'query { item(sku: "x\ry") }', 'query { item {} }', 'query { item(sku: "x") { quantity }', 'query {}']) {
    assert.throws(() => parse(faulty));
    const rejected = querySampleObservation('graphql', faulty, 'query.graphql');
    assert.equal(rejected.status, 'SYNTAX_ERROR');
    assert.equal(rejected.sourceSha256, digest(faulty));
    assert.deepEqual(rejected.symbols, []);
    assert.deepEqual(rejected.nodes, []);
  }
});
