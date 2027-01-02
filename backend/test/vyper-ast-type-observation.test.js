import assert from 'node:assert/strict';
import {test} from 'node:test';
import {readFile} from 'node:fs/promises';
import {parseRegisteredVyperAst,registerVyperAstToolchain,observeRegisteredVyperAst} from '../src/vyper-ast-type-observation.js';
const revisionSha256='a'.repeat(64),wrong='b'.repeat(64);
const request={fixtureId:'uint256',revisionSha256,expectedToolchainSha256:wrong};
const captured=await readFile(new URL('./fixtures/vyper-ast/uint256.json',import.meta.url),'utf8');

test('captured Vyper annotated AST resolves actual argument, function and local declaration pointers',()=>{
 const report=parseRegisteredVyperAst(captured,'uint256');
 const [pick,caller]=report.functions;
 assert.equal(pick.bodyReference.declarationId,pick.parameter.declarationId);
 assert.equal(report.calls[0].targetDeclarationId,pick.declarationId);
 assert.equal(report.calls[0].argumentReference.declarationId,caller.parameter.declarationId);
 assert.equal(report.localReference.declarationId,report.local.declarationId);
 assert.equal(report.returnReference.declarationId,report.local.declarationId);
 assert.equal(report.calls[0].resultType,'uint256');
 assert.ok(report.calls[0].selectorRange.startByte<report.calls[0].selectorRange.endByte);
});

test('Vyper annotated AST fails closed for mismatched pointers, types, source paths and duplicate AST IDs',()=>{
 const alter=fn=>{
  const doc=JSON.parse(captured);fn(doc.ast.body,doc);
  assert.throws(()=>parseRegisteredVyperAst(JSON.stringify(doc),'uint256'));
 };
 alter(f=>{f[1].body[0].value.func.type.type_decl_node.node_id=f[1].node_id;});
 alter(f=>{f[1].body[0].value.args[0].variable_reads[0].decl_node.node_id=f[0].args.args[0].node_id;});
 alter(f=>{f[1].body[1].value.variable_reads[0].decl_node.source_id=1;});
 alter(f=>{f[1].body[0].value.type.bits=64;});
 alter(f=>{f[1].body[0].value.func.src='0:9:0';});
 alter(f=>{f[1].node_id=f[0].node_id;});
 alter((f,d)=>{d.imports.push('external.vy');});
 alter((f,d)=>{d.ast.source_sha256sum='a'.repeat(64);});
 assert.throws(()=>parseRegisteredVyperAst(captured,'uint256',{expectedResolvedPath:'/not-the-artifact.vy'}));
 assert.throws(()=>parseRegisteredVyperAst(captured,'bool'));
 assert.throws(()=>parseRegisteredVyperAst(captured,'type-error'));
 assert.throws(()=>parseRegisteredVyperAst('x'.repeat(65537),'uint256'));
});
test('Vyper observer refuses caller source, interpreter override, command and unregistered inputs',async()=>{
 for(const extra of [{source:'untrusted'},{binary:'/usr/bin/true'},{args:[]},{fixtureId:'constructor'},{revisionSha256:1}]){
  const result=await observeRegisteredVyperAst({...request,...extra});
  assert.equal(result.reason,'UNREGISTERED_INPUT');assert.equal(result.executed,false);
 }
 assert.equal((await observeRegisteredVyperAst({...request,signal:AbortSignal.abort()})).reason,'CANCELLED');
});
test('actual Vyper 0.4.3 compiler attributes uint256 and bool self-calls and rejects incompatible bool argument',{skip:!process.env.TESTLAB_EVM_PYTHON},async()=>{
 const pin=await registerVyperAstToolchain();
 assert.equal(pin.version,'0.4.3+commit.bff19ea2');
 assert.match(pin.packageSha256,/^[a-f0-9]{64}$/);
 const enrolled={...request,expectedToolchainSha256:pin.toolchainSha256};
 const [a,b,c,d]=await Promise.all([observeRegisteredVyperAst(enrolled),observeRegisteredVyperAst(enrolled),observeRegisteredVyperAst({...enrolled,fixtureId:'bool'}),observeRegisteredVyperAst({...enrolled,fixtureId:'type-error'})]);
 for(const r of [a,b,c]){assert.equal(r.status,'TYPES_OBSERVED',JSON.stringify(r));assert.equal(r.executed,false);assert.equal(r.realChainUsed,false);assert.equal(r.productionReady,false);}
 // Native compiler ASTs contain different absolute disposable paths.
 // The normalized attributed evidence, rather than raw artifacts, must agree.
 assert.deepEqual(a.observation,b.observation);
 assert.equal(a.observationSha256,b.observationSha256);
 assert.deepEqual(a.observation,parseRegisteredVyperAst(captured,'uint256'));
 assert.equal(c.observation.calls[0].resultType,'bool');
 assert.notEqual(a.observationSha256,c.observationSha256);
 assert.equal(d.status,'COMPILER_TYPE_REJECTED',JSON.stringify(d));
 assert.equal(d.diagnostic,'BOOL_TO_UINT256');
 assert.equal((await observeRegisteredVyperAst(request)).reason,'TOOLCHAIN_MISMATCH');
});
