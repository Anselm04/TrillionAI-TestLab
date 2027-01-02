import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerCobolClosedToolchain,observeClosedCobolSymbols} from '../src/cobol-native-symbols.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const enabled=process.env.TESTLAB_COBOL_BIN||process.env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('cobol');
const source=`identification division.
program-id. fixture.
data division.
working-storage section.
01 input-value pic 9(4).
01 total-value pic 9(6).
01 flag-value pic x(1).
01 unused-value pic 9(2).
procedure division.
main-section.
    move 7 to input-value
    compute total-value = input-value + 1
    move 'Y' to flag-value
    stop run.
`;
const req=(source,pin)=>({path:'fixture.cob',source,sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('actual native GnuCOBOL listing attributes field categories/storage/picture and read/write references',{skip:!enabled},async()=>{
 const pin=await registerCobolClosedToolchain();
 const r=await observeClosedCobolSymbols(req(source,pin));
 assert.equal(r.status,'SYMBOLS_OBSERVED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);
 const byName=new Map(r.observation.symbols.map(s=>[s.name,s]));
 assert.equal(byName.get('input-value').category,'NUMERIC');assert.equal(byName.get('input-value').bytes,4);
 assert.equal(byName.get('total-value').picture,'9(6)');
 assert.equal(byName.get('flag-value').category,'ALPHANUMERIC');
 const computed=r.observation.references.find(x=>x.name==='total-value'&&x.role==='WRITE');
 assert.equal(computed.nativeRole,/ 3\.1\./.test(pin.version)?'UNSPECIFIED':'WRITE');
 assert.ok(byName.has('unused-value'));assert.ok(!r.observation.references.some(x=>x.name==='unused-value'));
 assert.ok(r.observation.references.some(x=>x.name==='input-value'&&x.role==='READ'&&x.range.line===source.split('\n').findIndex(l=>l.includes('compute total-value'))+1));
 assert.ok(r.observation.references.some(x=>x.name==='input-value'&&x.role==='WRITE'&&x.range.line===source.split('\n').findIndex(l=>l.includes('move 7 to input-value'))+1));
 for(const s of r.observation.symbols)assert.equal(source.slice(s.range.startByte,s.range.endByte),s.name);
 assert.deepEqual(await observeClosedCobolSymbols(req(source,pin)),r);
});
test('actual COBOL compiler rejects nonnumeric compute; unknown or outside mechanisms fail admission',{skip:!enabled},async()=>{
 const pin=await registerCobolClosedToolchain();
 const invalid=source.replace('compute total-value','compute flag-value');
 const r=await observeClosedCobolSymbols(req(invalid,pin));
 assert.equal(r.status,'COMPILER_REJECTED',JSON.stringify(r));assert.ok(r.diagnostics.some(d=>d.message.includes('not a numeric')));
 for(const s of [source.replace('procedure division.','copy "outside".\nprocedure division.'),source.replace('move 7 to input-value','call "outside"'),source.replace('total-value = input-value','total-value = missing')]){
  assert.equal((await observeClosedCobolSymbols(req(s,pin))).reason,'SOURCE_ADMISSION_REJECTED');
 }
 assert.equal((await observeClosedCobolSymbols({...req(source,pin),sourceSha256:'b'.repeat(64)})).reason,'INVALID_SOURCE_REQUEST');
});

test('native COBOL compiler categories and cross-reference evidence advances scoped COBOL semantic/type/symbol/reporting rows only',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const p=row.evidence.find(e=>e.profileId==='submitted-cobol-native-symbols');
  assert.equal(Boolean(p),l.id==='cobol'&&['LANG-05','LANG-06','LANG-21'].includes(row.id));
  if(p){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(p.qualification,'PARTIAL');}
 }
});
