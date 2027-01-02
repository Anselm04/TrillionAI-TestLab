import assert from 'node:assert/strict';
import {test} from 'node:test';
import {readFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {parseRegisteredSolidityAst,registerSolidityAstToolchain,observeRegisteredSolidityAst} from '../src/solidity-ast-type-observation.js';

const revisionSha256='a'.repeat(64),wrong='b'.repeat(64);
const request={fixtureId:'uint256',revisionSha256,expectedToolchainSha256:wrong};
const raw=await readFile(new URL('./fixtures/solidity-ast/uint256.json',import.meta.url),'utf8');
const hash=value=>createHash('sha256').update(value).digest('hex');

test('captured pinned-solc AST resolves overload, parameter, local and returned identifiers',()=>{
 const report=parseRegisteredSolidityAst(raw,'uint256');
 const [uintPick,boolPick,caller]=report.functions;
 assert.equal(uintPick.name,'pick');
 assert.equal(uintPick.parameter.type,'uint256');
 assert.equal(boolPick.parameter.type,'bool');
 assert.notEqual(uintPick.declarationId,boolPick.declarationId);
 assert.equal(report.calls[0].targetDeclarationId,uintPick.declarationId);
 assert.equal(report.calls[0].argumentReference.declarationId,caller.parameter.declarationId);
 assert.equal(report.local.type,'uint256');
 assert.equal(report.returnReference.declarationId,report.local.declarationId);
 assert.equal(report.calls[0].resultType,'uint256');
 assert.equal(uintPick.bodyReference.declarationId,uintPick.parameter.declarationId);
 assert.equal(boolPick.bodyReference.declarationId,boolPick.parameter.declarationId);
 assert.ok(report.calls[0].startByte<report.calls[0].endByte);
});

test('compiler AST evidence fails closed for substituted targets, local and parameter IDs, type/range drift and malformed artifacts',()=>{
 const mutate=fn=>{
  const value=JSON.parse(raw);
  fn(value.sources['Fixture.sol'].AST.nodes[1].nodes,value);
  assert.throws(()=>parseRegisteredSolidityAst(JSON.stringify(value),'uint256'));
 };
 mutate(f=>{f[2].body.statements[0].initialValue.expression.referencedDeclaration=f[1].id;});
 mutate(f=>{f[2].body.statements[0].initialValue.arguments[0].referencedDeclaration=f[0].parameters.parameters[0].id;});
 mutate(f=>{f[2].body.statements[1].expression.referencedDeclaration=f[2].parameters.parameters[0].id;});
 mutate(f=>{f[2].body.statements[0].initialValue.typeDescriptions.typeIdentifier='t_bool';});
 mutate(f=>{f[2].body.statements[0].declarations[0].nameLocation='0:5:0';});
 mutate(f=>{f[1].id=f[0].id;});
 mutate((f,doc)=>{doc.sources['external.sol']={};});
 mutate((f,doc)=>{doc.version='0.8.29';});
 assert.throws(()=>parseRegisteredSolidityAst(raw,'bool'));
 assert.throws(()=>parseRegisteredSolidityAst(raw,'type-error'));
 assert.throws(()=>parseRegisteredSolidityAst('x'.repeat(65537),'uint256'));
});

test('Solidity type observer refuses caller source, command, path and unregistered fixture',async()=>{
 for(const extra of [{source:'contract Untrusted {}'},{binary:'/usr/bin/true'},{args:[]},{fixtureId:'constructor'},{revisionSha256:1}]){
  const r=await observeRegisteredSolidityAst({...request,...extra});assert.equal(r.reason,'UNREGISTERED_INPUT');assert.equal(r.executed,false);
 }
 assert.equal((await observeRegisteredSolidityAst({...request,signal:AbortSignal.abort()})).reason,'CANCELLED');
});

test('actual hash-pinned Solidity compiler attributes both overloads and rejects a bool-to-uint assignment', {skip:!process.env.TESTLAB_SOLC_BIN},async()=>{
 const pin=await registerSolidityAstToolchain();
 assert.equal(pin.binary.sha256,'f3e987dc6ecebd4bd350c48edcbc320b46cf9e3109bd3fc3d88f1acaf4c428f7');
 const enrolled={...request,expectedToolchainSha256:pin.toolchainSha256};
 const [a,b,c,d]=await Promise.all([
  observeRegisteredSolidityAst(enrolled),observeRegisteredSolidityAst(enrolled),
  observeRegisteredSolidityAst({...enrolled,fixtureId:'bool'}),observeRegisteredSolidityAst({...enrolled,fixtureId:'type-error'})
 ]);
 for(const r of [a,b,c]){assert.equal(r.status,'TYPES_OBSERVED',JSON.stringify(r));assert.equal(r.executed,false);assert.equal(r.realChainUsed,false);assert.equal(r.productionReady,false);}
 assert.deepEqual(a,b);
 assert.equal(a.artifactSha256,hash(raw));
 assert.equal(a.observation.calls[0].targetDeclarationId,a.observation.functions[0].declarationId);
 assert.equal(c.observation.calls[0].targetDeclarationId,c.observation.functions[1].declarationId);
 assert.equal(c.observation.calls[0].resultType,'bool');
 assert.notEqual(a.scope.sourceSha256,c.scope.sourceSha256);
 assert.equal(d.status,'COMPILER_TYPE_REJECTED',JSON.stringify(d));
 assert.equal(d.diagnostic,'BOOL_TO_UINT256');
 assert.equal((await observeRegisteredSolidityAst(request)).reason,'TOOLCHAIN_MISMATCH');
});
