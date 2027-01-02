import assert from 'node:assert/strict';
import test from 'node:test';
import {DatabaseSync} from 'node:sqlite';
import {analyzeQueryAgainstSchema} from '../src/query-language-frontends.js';

const schema=[{name:'Users',columns:['id','name','manager_id']},{name:'Orders',columns:['id','user_id','amount']},{name:'Items',columns:['order_id','sku']}];
const query=(source,declared=schema,extra={})=>analyzeQueryAgainstSchema({language:'sql',source,path:'joined.sql',schema:declared,revisionSha256:'a'.repeat(64),profile:'joined-select-v1',...extra});
const sqlite=()=>{
 const db=new DatabaseSync(':memory:');
 for(const table of schema)db.exec('CREATE TABLE '+table.name+'('+table.columns.join(',')+')');
 return db;
};

test('joined column lineage agrees with real SQLite prepared statement origins, including self join',()=>{
 const db=sqlite();
 try{
  for(const source of [
   'SELECT u.name, o.id AS order_id, i.sku FROM Users AS u INNER JOIN Orders AS o ON u.id=o.user_id LEFT JOIN Items AS i ON o.id=i.order_id WHERE o.amount >= 1 AND i.sku != \'x\'',
   'SELECT manager.name AS boss, worker.name AS employee FROM Users AS worker JOIN Users AS manager ON worker.manager_id=manager.id',
   'SELECT name, amount FROM Users JOIN Orders ON Users.id=Orders.user_id',
   'SELECT u.name, Orders.amount FROM Users AS u LEFT JOIN Orders ON u.id=Orders.user_id;',
  ]){
   const report=query(source);assert.equal(report.status,'PARSED',JSON.stringify(report));
   assert.equal(report.executed,false);assert.equal(report.schemaValidation.status,'VALIDATED',JSON.stringify(report));
   const actual=db.prepare(source).columns().map(c=>({name:c.name,sourceTable:c.table,sourceColumn:c.column}));
   assert.deepEqual(report.schemaValidation.columns.map(({relation,...value})=>value),actual);
   for(const binding of report.schemaValidation.bindings){
    const token=source.slice(binding.startByte,binding.endByte);
    assert.ok(token.length);
    if(binding.kind==='COLUMN')assert.equal(token.toLowerCase(),binding.column.toLowerCase());
    if(binding.kind==='RELATION_REFERENCE')assert.equal(token.toLowerCase(),binding.relation.toLowerCase());
   }
  }
 }finally{db.close();}
});

test('ambiguous columns, undeclared fields and alias visibility agree with SQLite rejection',()=>{
 const db=sqlite();
 try{
  for(const [source,code,token] of [
   ['SELECT id FROM Users JOIN Orders ON Users.id=Orders.user_id','AMBIGUOUS_COLUMN','id'],
   ['SELECT u.missing FROM Users AS u JOIN Orders AS o ON u.id=o.user_id','UNKNOWN_COLUMN','missing'],
   ['SELECT Users.name FROM Users AS u JOIN Orders AS o ON u.id=o.user_id','UNKNOWN_RELATION','Users'],
   ['SELECT u.name FROM Users AS u JOIN Missing AS m ON u.id=m.user_id','UNKNOWN_TABLE','Missing'],
   ['SELECT u.name FROM Users AS u JOIN Orders AS o ON u.id=o.user_id WHERE o.missing=1','UNKNOWN_COLUMN','missing'],
  ]){
   assert.throws(()=>db.prepare(source));
   const report=query(source);assert.equal(report.schemaValidation.status,'INVALID_QUERY');
   const d=report.schemaValidation.diagnostics.find(d=>d.code===code);assert.ok(d,JSON.stringify(report));
   assert.equal(source.slice(d.startByte,d.endByte),token);
   assert.deepEqual(report.schemaValidation.columns,[]);
  }
 }finally{db.close();}
});
test('relation scope, source revision and schema drift are fail-closed',()=>{
 const invalid=[
  ['SELECT u.name FROM Users AS u JOIN Orders AS u ON u.id=u.user_id','DUPLICATE_RELATION'],
  ['SELECT u.name FROM Users AS u JOIN Orders AS o ON i.order_id=o.id JOIN Items AS i ON o.id=i.order_id','UNKNOWN_RELATION'],
  ['SELECT u.name FROM Users AS u JOIN Orders AS o ON u.id=u.manager_id','JOIN_RELATION_SCOPE'],
 ];
 for(const [source,code] of invalid){
  const report=query(source);assert.equal(report.schemaValidation.status,'INVALID_QUERY');
  assert.ok(report.schemaValidation.diagnostics.some(d=>d.code===code));
 }
 const source='SELECT u.name,o.amount FROM Users AS u JOIN Orders AS o ON u.id=o.user_id';
 const a=query(source),b=query(source,schema.map(t=>t.name==='Orders'?{...t,columns:['id','user_id']}:t));
 assert.equal(a.schemaValidation.status,'VALIDATED');assert.equal(b.schemaValidation.status,'INVALID_QUERY');
 assert.notEqual(a.schemaValidation.schemaSha256,b.schemaValidation.schemaSha256);
 assert.throws(()=>query(source,schema,{revisionSha256:'wrong'}));
 assert.throws(()=>query(source,[...schema,{name:'users',columns:['other']}]));
});
test('joined profile rejects writes, external qualification, subqueries, calls and over-budget input',()=>{
 for(const source of [
  'SELECT u.name FROM Users AS u JOIN Orders AS o ON u.id=o.user_id; DELETE FROM Users',
  'SELECT u.name FROM main.Users AS u JOIN Orders AS o ON u.id=o.user_id',
  'SELECT u.name FROM Users AS u JOIN (SELECT * FROM Orders) AS o ON u.id=o.user_id',
  'SELECT load_extension(\'x\') FROM Users AS u JOIN Orders AS o ON u.id=o.user_id',
  'SELECT u.name FROM Users AS u CROSS JOIN Orders AS o',
  'SELECT u.name FROM Users AS u JOIN Orders AS o ON u.id=o.user_id UNION SELECT name FROM Users',
  'SELECT '+Array(129).fill('u.name').join(',')+' FROM Users AS u JOIN Orders AS o ON u.id=o.user_id',
 ]){
  const report=query(source);assert.notEqual(report.status,'PARSED',source);assert.equal(report.schemaValidation.status,'QUERY_NOT_PARSED');assert.equal(report.executed,false);
 }
 const legacy=query('SELECT u.name FROM Users AS u JOIN Orders AS o ON u.id=o.user_id',schema,{profile:undefined});
 assert.notEqual(legacy.status,'PARSED');assert.equal(legacy.schemaValidation.status,'QUERY_NOT_PARSED');
});
