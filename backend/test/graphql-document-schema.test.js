import test from 'node:test';
import assert from 'node:assert/strict';
import {buildSchema,parse,validate} from 'graphql';
import {analyzeQueryAgainstSchema} from '../src/query-language-frontends.js';
const schema='interface Node { id: ID! } type Person implements Node { id: ID!, name: String, friend: Person } type Query { node(id: ID!): Node, people(ids:[ID!]!): [Person!]! } type Mutation { change(id:ID!): Person }';
const query=(source,declared=schema,extra={})=>analyzeQueryAgainstSchema({language:'graphql',path:'doc.graphql',source,schema:declared,revisionSha256:'a'.repeat(64),profile:'graphql-document-v1',...extra});
test('native schema validation binds variables, nested fragment uses and type conditions without resolver execution',()=>{
 const source='query Q($id: ID!, $show: Boolean!, $ids: [ID!]!) { node(id:$id) { id ... on Person { ...P @include(if:$show) } } people(ids:$ids) { ...P } } fragment P on Person { name friend { id } }';
 const report=query(source);
 assert.deepEqual(validate(buildSchema(schema),parse(source)),[]);
 assert.equal(report.schemaValidation.status,'VALIDATED',JSON.stringify(report));assert.equal(report.executed,false);
 const b=report.schemaValidation.bindings;
 const matches=(kind,name)=>b.filter(x=>x.kind===kind&&x.name===name);
 assert.equal(matches('VARIABLE_DECLARATION','ids')[0].declaredType,'[ID!]!');
 assert.equal(matches('VARIABLE_REFERENCE','ids')[0].inputType,'[ID!]!');
 assert.equal(matches('VARIABLE_REFERENCE','show')[0].inputType,'Boolean!');
 assert.equal(matches('ARGUMENT','if')[0].directive,'include');
 assert.equal(matches('FRAGMENT_DECLARATION','P')[0].typeCondition,'Person');
 assert.equal(matches('FRAGMENT_REFERENCE','P').length,2);
 assert.ok(b.some(x=>x.kind==='INLINE_FRAGMENT_TYPE'&&x.typeCondition==='Person'));
 assert.ok(matches('FIELD','friend').some(x=>x.parentType==='Person'&&x.returnType==='Person'));
 for(const item of b)assert.equal(source.slice(item.startByte,item.endByte),item.name??item.typeCondition);
});
test('invalid variable types, missing vars, unknown or incompatible fragments and invalid directive arguments are refused',()=>{
 for(const source of [
  'query Q($id:Int!) { node(id:$id) { id } }',
  'query Q { node(id:$id) { id } }',
  'query Q { node(id:"x") { ...Missing } }',
  'query Q { node(id:"x") { ...Bad } } fragment Bad on Query { node(id:"x"){id} }',
  'query Q($id:ID!) { node(id:$id) { id @skip(if:"yes") } }',
  'query Q($unneeded:ID!){node(id:"x"){id}}',
 ]){
  assert.ok(validate(buildSchema(schema),parse(source)).length>0);
  const r=query(source);assert.equal(r.schemaValidation.status,'INVALID_QUERY',JSON.stringify(r));
  assert.deepEqual(r.schemaValidation.bindings,[]);
 }
 const source='query Q($id:ID!) { node(id:$id) { id } }';
 const good=query(source),changed=query(source,schema.replace('node(id: ID!)','node(id: Int!)'));
 assert.notEqual(good.schemaValidation.schemaSha256,changed.schemaValidation.schemaSha256);
 assert.equal(changed.schemaValidation.status,'INVALID_QUERY');
});
test('read-only opt-in rejects multi-operation, mutation, subscription, import, directive and introspection',()=>{
 for(const source of [
  'mutation M { change(id:"x"){id} }','subscription S { node(id:"x"){id} }',
  'query Q {node(id:"x"){id}} query R {node(id:"y"){id}}',
  '#import "outside.graphql"\nquery Q {node(id:"x"){id}}',
  'query Q {node(id:"x"){id @external}}','query Q {__schema {types{name}}}',
  'type X { name: String } query Q {node(id:"x"){id}}'
 ]){
  const r=query(source);assert.equal(r.schemaValidation.status,'QUERY_UNSUPPORTED',JSON.stringify(r));assert.equal(r.executed,false);
 }
 const legacy=query('query Q($id:ID!) {node(id:$id){id}}',schema,{profile:undefined});
 assert.equal(legacy.schemaValidation.status,'QUERY_NOT_PARSED');
});
test('fragment cycles, repeated-spread expansion, depth and token budgets fail before costly validation',()=>{
 const cycle=query('query Q {node(id:"x"){...A}} fragment A on Node {id ...B} fragment B on Node {...A}');
 assert.equal(cycle.schemaValidation.diagnostics[0].code,'FRAGMENT_CYCLE');
 const fragments=Array.from({length:14},(_,i)=>'fragment F'+i+' on Node {'+(i===13?'id':'...F'+(i+1)+' ...F'+(i+1))+'}').join('\n');
 const bomb=query('query Q {node(id:"x"){...F0}}\n'+fragments);
 assert.equal(bomb.schemaValidation.status,'QUERY_LIMIT');assert.equal(bomb.schemaValidation.diagnostics[0].code,'FRAGMENT_EXPANSION_LIMIT');
 const deep=query('query Q {node(id:"x"){... on Person {'+'friend {'.repeat(40)+'id'+'}'.repeat(42)+'}');
 assert.equal(deep.schemaValidation.diagnostics[0].code,'QUERY_DEPTH_LIMIT');
 const wide=query('query Q {node(id:"x"){'+Array(2050).fill('id').join(' ')+'}}');
 assert.equal(wide.schemaValidation.diagnostics[0].code,'QUERY_TOKEN_LIMIT');
});
