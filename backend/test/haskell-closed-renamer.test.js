import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerHaskellClosedToolchain,observeClosedHaskellRenamer} from '../src/haskell-closed-renamer.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const enabled=process.env.TESTLAB_GHC_BIN||process.env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('haskell');
const source=`module Fixture where
add :: Int -> Int -> Int
add a b = a + b
probe :: Int -> Int -> Int
probe a b = let total = add a b in total + 1
`;
const req=(source,pin)=>({source,path:'Fixture.hs',sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('actual GHC renamer and typechecker bind same-named distinct scopes, local and direct call',{skip:!enabled},async()=>{
 const pin=await registerHaskellClosedToolchain(),r=await observeClosedHaskellRenamer(req(source,pin));
 assert.equal(r.status,'TYPED_BINDINGS_OBSERVED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);
 const d=r.observation.declarations,refs=r.observation.references,as=d.filter(x=>x.name==='a');
 assert.equal(d.length,7);assert.equal(as.length,2);assert.notEqual(as[0].id,as[1].id);
 assert.deepEqual(refs.filter(x=>x.name==='a').map(x=>x.targetId),as.map(x=>x.id));
 assert.equal(refs.find(x=>x.kind==='CALL').targetId,d.find(x=>x.name==='add').id);
 assert.deepEqual(d.filter(x=>x.kind==='FUNCTION').map(x=>x.nativeSignature),['Int -> Int -> Int','Int -> Int -> Int']);
 for(const x of [...d,...refs,...r.observation.signatureReferences])assert.equal(source.slice(x.range.startByte,x.range.endByte),x.name);
 assert.deepEqual(await observeClosedHaskellRenamer(req(source,pin)),r);
});
test('actual native GHC rejects incompatible scalar type and refuses unknown, recursive and foreign source',{skip:!enabled},async()=>{
 const pin=await registerHaskellClosedToolchain(),r=await observeClosedHaskellRenamer(req(source.replace('a + b','a + "bad"'),pin));
 assert.equal(r.status,'COMPILER_REJECTED',JSON.stringify(r));assert.ok(r.diagnostics.length);
 for(const s of [source.replace('add a b in','missing a b in'),source.replace('a + b','add a b'),source.replace('a + b','System.IO.readFile "bad"'),'import System.IO\n'+source]){
  assert.equal((await observeClosedHaskellRenamer(req(s,pin))).reason,'SOURCE_ADMISSION_REJECTED');
 }
});


test('actual GHC renamer advances only Haskell type, symbol and reporting evidence',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const e=row.evidence.find(p=>p.profileId==='submitted-haskell-native-renamer');
  assert.equal(Boolean(e),l.id==='haskell'&&['LANG-05','LANG-06','LANG-21'].includes(row.id));
  if(e){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(e.qualification,'PARTIAL');}
 }
});
