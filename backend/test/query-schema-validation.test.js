import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import test from 'node:test';
import {analyzeQueryAgainstSchema} from '../src/query-language-frontends.js';

const revisionSha256 = 'f'.repeat(64);
const sqlSchema = [{name: 'Items', columns: ['sku', 'quantity']}];
const graphqlSchema = `
  schema { query: Store }
  type Store { item(sku: ID!, count: Int): Item }
  type Item { sku: ID!, quantity: Int! }
`;

function sql(source, schema = sqlSchema) {
  return analyzeQueryAgainstSchema({language: 'sql', source, path: 'query.sql', schema, revisionSha256});
}

function graphql(source, schema = graphqlSchema) {
  return analyzeQueryAgainstSchema({language: 'graphql', source, path: 'query.graphql', schema, revisionSha256});
}

test('declared SQL column bindings and output order agree with independent SQLite preparation', () => {
  const database = new DatabaseSync(':memory:');
  try {
    database.exec('CREATE TABLE Items(sku TEXT, quantity INTEGER)');
    for (const source of ['select SKU as code, quantity from ITEMS where Quantity >= 2', 'select * from Items']) {
      const report = sql(source);
      assert.equal(report.revisionSha256, revisionSha256);
      assert.equal(report.executed, false);
      assert.equal(report.schemaValidation.status, 'VALIDATED');
      assert.deepEqual(report.schemaValidation.columns,
        database.prepare(source).columns().map(({name, column}) => ({name, sourceColumn: column})));
      assert.ok(report.schemaValidation.bindings.every(binding =>
        source.slice(binding.startByte, binding.endByte).trim().length > 0));
    }
    for (const [source, identifier, code] of [
      ['select sku from missing', 'missing', 'UNKNOWN_TABLE'],
      ['select price as cost from Items', 'price', 'UNKNOWN_COLUMN'],
      ['select sku from Items where reorder > 0', 'reorder', 'UNKNOWN_COLUMN'],
    ]) {
      assert.throws(() => database.prepare(source), /no such (table|column)/);
      const report = sql(source);
      assert.equal(report.status, 'PARSED');
      assert.equal(report.schemaValidation.status, 'INVALID_QUERY');
      assert.deepEqual(report.schemaValidation.columns, []);
      const [finding] = report.schemaValidation.diagnostics;
      assert.equal(finding.code, code);
      assert.equal(source.slice(finding.startByte, finding.endByte), identifier);
    }
  } finally {
    database.close();
  }
});

test('SQL duplicate declarations fail and schema changes invalidate earlier bindings', () => {
  assert.throws(() => sql('select sku from Items', [{name: 'Items', columns: ['sku', 'SKU']}]), /Invalid SQL column/);
  const before = sql('select quantity from Items');
  const after = sql('select quantity from Items', [{name: 'Items', columns: ['sku']}]);
  assert.notEqual(before.schemaValidation.schemaSha256, after.schemaValidation.schemaSha256);
  assert.equal(after.schemaValidation.status, 'INVALID_QUERY');
  assert.equal(sql('delete from Items').schemaValidation.status, 'QUERY_NOT_PARSED');
});

test('GraphQL validation records concrete field, argument and return types with byte spans', () => {
  const source = 'query Find { item(sku: "x", count: 2) { quantity sku } }';
  const report = graphql(source);
  assert.equal(report.status, 'PARSED');
  assert.equal(report.nativeExecution, 'NOT_PERFORMED');
  assert.equal(report.schemaValidation.status, 'VALIDATED');
  assert.deepEqual(report.schemaValidation.bindings.map(binding => [
    binding.kind, source.slice(binding.startByte, binding.endByte),
    binding.parentType ?? binding.field, binding.returnType ?? binding.inputType,
  ]), [
    ['FIELD', 'item', 'Store', 'Item'],
    ['ARGUMENT', 'sku', 'item', 'ID!'],
    ['ARGUMENT', 'count', 'item', 'Int'],
    ['FIELD', 'quantity', 'Item', 'Int!'],
    ['FIELD', 'sku', 'Item', 'ID!'],
  ]);
});

test('GraphQL rejects independently declared faulty queries and a changed schema', () => {
  for (const [source, message] of [
    ['query { item { sku } }', /required/],
    ['query { item(sku: "x", count: "two") { sku } }', /Int cannot represent/],
    ['query { item(sku: "x", count: 1, count: 2) { sku } }', /one argument/],
    ['query { item(sku: "x") { price } }', /Cannot query field/],
    ['query { item(sku: "x") }', /selection of subfields/],
    ['query { item(sku: "x") { quantity { units } } }', /must not have a selection/],
  ]) {
    const report = graphql(source);
    assert.equal(report.status, 'PARSED');
    assert.equal(report.schemaValidation.status, 'INVALID_QUERY');
    assert.deepEqual(report.schemaValidation.bindings, []);
    assert.match(report.schemaValidation.diagnostics[0].message, message);
    assert.ok(report.schemaValidation.diagnostics[0].endByte <= source.length);
  }
  const source = 'query { item(sku: "x") { quantity } }';
  const before = graphql(source);
  const after = graphql(source, graphqlSchema.replace('quantity: Int!', 'stock: Int!'));
  assert.notEqual(before.schemaValidation.schemaSha256, after.schemaValidation.schemaSha256);
  assert.equal(after.schemaValidation.status, 'INVALID_QUERY');
});

test('GraphQL fails closed on executable or invalid SDL, unsupported queries and resource limits', () => {
  const source = 'query { item(sku: "x") { quantity } }';
  assert.equal(graphql(source, graphqlSchema + source).schemaValidation.status, 'INVALID_SCHEMA');
  assert.equal(graphql(source, 'type Query { field: Missing }').schemaValidation.status, 'INVALID_SCHEMA');
  assert.equal(graphql(source, 'type Query { field: ' + '['.repeat(36) + 'Int' + ']'.repeat(36) + ' }')
    .schemaValidation.status, 'SCHEMA_LIMIT');
  assert.equal(graphql('query { ' + 'item { '.repeat(36) + 'sku ' + '}'.repeat(37)).schemaValidation.status, 'QUERY_NOT_PARSED');
  assert.equal(graphql('#import "elsewhere"\n' + source).schemaValidation.status, 'QUERY_NOT_PARSED');
  assert.throws(() => graphql(source, 'x'.repeat(33000)), /bounded ASCII/);
});
