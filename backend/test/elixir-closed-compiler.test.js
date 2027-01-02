import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerElixirClosedToolchain,observeClosedElixirCompiler} from '../src/elixir-closed-compiler.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const enabled=process.env.TESTLAB_ELIXIR_BIN||process.env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('elixir');
const source=`defmodule Fixture do
  @spec add(integer(), integer()) :: integer()
  def add(a, b), do: a + b
  @spec probe(integer(), integer()) :: integer()
  def probe(a, b) do
    total = add(a, b)
    total + 1
  end
end
`;
const req=(source,pin)=>({source,path:'fixture.ex',sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('actual Elixir native quoted and backend AST binds scope, local and direct call',{skip:!enabled},async()=>{
 const pin=await registerElixirClosedToolchain(),r=await observeClosedElixirCompiler(req(source,pin));
 assert.equal(r.status,'BINDINGS_OBSERVED',JSON.stringify(r));assert.equal(r.invokedCustomerFunctions,false);
 const d=r.observation.declarations,refs=r.observation.references,as=d.filter(x=>x.name==='a');
 assert.equal(d.length,7);assert.equal(as.length,2);assert.notEqual(as[0].id,as[1].id);
 assert.deepEqual(refs.filter(x=>x.name==='a').map(x=>x.targetId),as.map(x=>x.id));
 assert.equal(refs.find(x=>x.kind==='CALL').targetId,d.find(x=>x.name==='add').id);
 for(const x of [...d,...refs,...r.observation.declaredSpecs])assert.equal(source.slice(x.range.startByte,x.range.endByte),x.name);
 assert.deepEqual(await observeClosedElixirCompiler(req(source,pin)),r);
});
test('actual Elixir compiler rejects undefined variable and refuses imports, macros and foreign calls',{skip:!enabled},async()=>{
 const pin=await registerElixirClosedToolchain(),r=await observeClosedElixirCompiler(req(source.replace('total + 1','missing + 1'),pin));
 assert.equal(r.status,'COMPILER_REJECTED',JSON.stringify(r));assert.equal(r.diagnostics[0].name,'missing');
 for(const s of [source.replace('total + 1','System.halt(1)'),source.replace('def add','defmacro add'),source.replace('defmodule Fixture do','defmodule Fixture do\n  import System')]){
  assert.equal((await observeClosedElixirCompiler(req(s,pin))).reason,'SOURCE_ADMISSION_REJECTED');
 }
});


test('native Elixir literal/scope evidence advances scoped types without general inference',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const e=row.evidence.find(p=>p.profileId==='submitted-elixir-native-compiler');
  assert.equal(Boolean(e),l.id==='elixir'&&['LANG-05','LANG-06','LANG-21'].includes(row.id));
  if(e){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(e.qualification,'PARTIAL');}
  if(l.id==='elixir'&&row.id==='LANG-05')assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
 }
});
test('native quoted and BEAM abstract code observe integer, float and boolean literals with native declared scalar specs',{skip:!enabled},async()=>{
 const pin=await registerElixirClosedToolchain(),s='defmodule Fixture do\n  @spec integerprobe() :: integer()\n  def integerprobe(), do: 7\n  @spec floatprobe() :: float()\n  def floatprobe(), do: 2.5\n  @spec boolprobe() :: boolean()\n  def boolprobe(), do: true\nend\n';
 const r=await observeClosedElixirCompiler(req(s,pin));assert.equal(r.status,'BINDINGS_OBSERVED',JSON.stringify(r));assert.equal(r.invokedCustomerFunctions,false);
 assert.deepEqual(r.observation.literalTypes.map(x=>x.nativeType),['integer','float','boolean']);
 assert.deepEqual(r.observation.declaredSpecs.map(x=>x.returnType),['integer','float','boolean']);
 for(const l of r.observation.literalTypes)assert.equal(s.slice(l.range.startByte,l.range.endByte),l.text);
 assert.deepEqual(await observeClosedElixirCompiler(req(s,pin)),r);
});
