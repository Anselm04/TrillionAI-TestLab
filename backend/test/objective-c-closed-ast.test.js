import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerObjectiveCClosedToolchain,observeClosedObjectiveCAst} from '../src/objective-c-closed-ast.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const enabled=process.env.TESTLAB_OBJC_CLANG_BIN||process.env.TESTLAB_SPECIALIZED_LANGUAGES?.split(',').includes('objective-c');
const source=`__attribute__((objc_root_class))
@interface Fixture
+ (int)add:(int)a with:(int)b;
@end
@implementation Fixture
+ (int)add:(int)a with:(int)b { return a + b; }
@end
int probe(int a, int b) { return [Fixture add:a with:b]; }
`;
const req=(source,pin)=>({source,path:'fixture.m',sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('actual native Objective-C compiler binds interface, implementation, scoped parameters and static selector',{skip:!enabled},async()=>{
 const pin=await registerObjectiveCClosedToolchain(),r=await observeClosedObjectiveCAst(req(source,pin));
 assert.equal(r.status,'TYPED_BINDINGS_OBSERVED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);
 const d=r.observation.declarations,refs=r.observation.references,m=r.observation.messages[0];
 assert.equal(d.length,11);assert.equal(refs.length,4);assert.equal(m.selector,'add:with:');assert.equal(m.className,'Fixture');
 assert.equal(d.find(x=>x.kind==='CLASS_IMPLEMENTATION').interfaceId,d.find(x=>x.kind==='CLASS_INTERFACE').id);
 assert.equal(m.staticMethodDeclarationId,d.find(x=>x.kind==='METHOD_DECLARATION').id);
 assert.deepEqual(m.argumentTypes,['int','int']);assert.equal(m.returnType,'int');
 const as=d.filter(x=>x.kind==='PARAMETER'&&x.name==='a');assert.equal(as.length,3);
 assert.deepEqual(refs.filter(x=>x.name==='a').map(x=>x.targetId),as.slice(1).map(x=>x.id));
 assert.deepEqual(await observeClosedObjectiveCAst(req(source,pin)),r);
});
test('actual Objective-C compiler rejects incompatible scalar return; foreign class/selector/includes refused',{skip:!enabled},async()=>{
 const pin=await registerObjectiveCClosedToolchain(),bad=source.replace('a + b','@"bad"');
 const r=await observeClosedObjectiveCAst(req(bad,pin));assert.equal(r.status,'COMPILER_REJECTED',JSON.stringify(r));assert.ok(r.diagnostics.length);
 for(const s of [source.replace('[Fixture add:','[Outside add:'),source.replace('a with:b]','a other:b]'),'#include <stdio.h>\n'+source]){
  assert.equal((await observeClosedObjectiveCAst(req(s,pin))).reason,'SOURCE_ADMISSION_REJECTED');
 }
});


test('native Objective-C AST only advances scoped Objective-C type, binding and reporting cells',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const e=row.evidence.find(p=>p.profileId==='submitted-objective-c-native-ast');
  assert.equal(Boolean(e),l.id==='objective-c'&&['LANG-05','LANG-06','LANG-21'].includes(row.id));
  if(e){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(e.qualification,'PARTIAL');}
 }
});
