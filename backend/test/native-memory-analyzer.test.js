import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerNativeMemoryAnalyzer,observeNativeMemoryAnalyzer} from '../src/native-memory-analyzer.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const revisionSha256='a'.repeat(64),sha=v=>createHash('sha256').update(v).digest('hex');
const tools=process.env.TESTLAB_SYSTEMS_COMPILERS==='1'||process.env.TESTLAB_NATIVE_MEMORY==='1';
const prefix=language=>language==='c'?'extern void *malloc(unsigned long);\nextern void free(void *);\n':'extern "C" void *malloc(unsigned long);\nextern "C" void free(void *);\n';
const allocation=language=>language==='c'?'malloc(sizeof(int))':'static_cast<int *>(malloc(sizeof(int)))';
const request=(language,source,pin)=>({language,path:language==='c'?'fixture.c':'fixture.cpp',source,sourceSha256:sha(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
for(const language of ['c','cpp']){
 test('actual GCC '+language+' analyzer traces allocation, use-after-free, double free, leak and null dereference with source coordinates',{skip:!tools},async()=>{
  const pin=await registerNativeMemoryAnalyzer({language});
  const alloc=allocation(language),source=prefix(language)+
    'int use(){int *p='+alloc+';if(!p)return 0;free(p);return *p;}\n'+
    'void twice(){int *p='+alloc+';if(!p)return;free(p);free(p);}\n'+
    'int leak(){int *p='+alloc+';if(!p)return 0;*p=7;return *p;}\n'+
    'int null_read(){int *p=0;return *p;}\n';
  const r=await observeNativeMemoryAnalyzer(request(language,source,pin));
  assert.equal(r.status,'FINDINGS_OBSERVED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);
  assert.deepEqual([...new Set(r.findings.map(f=>f.code))].sort(),['DOUBLE_FREE','MALLOC_LEAK','NULL_DEREFERENCE','USE_AFTER_FREE']);
  for(const f of r.findings){
   assert.ok(f.range.startByte>=0&&f.range.endByte<=Buffer.byteLength(source)&&f.range.startByte<f.range.endByte);
   assert.ok(f.events.length>=2);
   assert.ok(f.events.some(e=>e.range&&e.range.startByte<Buffer.byteLength(source)));
  }
  const u=r.findings.find(f=>f.code==='USE_AFTER_FREE');
  assert.ok(u.events.some(e=>e.description.includes('allocated')));
  assert.ok(u.events.some(e=>e.description.includes('freed')));
 });
 test('actual GCC '+language+' clean fixture is only no-findings; compiler rejection and admission controls stay distinct',{skip:!tools},async()=>{
  const pin=await registerNativeMemoryAnalyzer({language}),alloc=allocation(language);
  const clean=prefix(language)+'int ok(){int *p='+alloc+';if(!p)return 0;*p=7;int v=*p;free(p);return v;}';
  const r=await observeNativeMemoryAnalyzer(request(language,clean,pin));
  assert.equal(r.status,'NO_FINDINGS_OBSERVED',JSON.stringify(r));assert.equal(r.memorySafetyProved,false);
  const invalid=prefix(language)+'int bad(){return missing;}';
  assert.equal((await observeNativeMemoryAnalyzer(request(language,invalid,pin))).status,'COMPILER_REJECTED');
  const untrusted='#include "/etc/passwd"\nint x(){return 7;}';
  assert.equal((await observeNativeMemoryAnalyzer(request(language,untrusted,pin))).reason,'SOURCE_ADMISSION_REJECTED');
  assert.equal((await observeNativeMemoryAnalyzer({...request(language,clean,pin),sourceSha256:'b'.repeat(64)})).reason,'INVALID_SOURCE_REQUEST');
 });
}

test('native memory and vulnerability event paths advance only scoped C and C++ requirements',()=>{
 for(const language of languageRequirementTrace().languages)for(const row of language.requirements){
  const p=row.evidence.find(e=>e.profileId==='submitted-native-gcc-memory-analyzer');
  assert.equal(Boolean(p),['c','cpp'].includes(language.id)&&['LANG-10','LANG-13'].includes(row.id));
  if(p){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(p.qualification,'PARTIAL');}
 }
});
test('memory admission refuses unregistered calls or preprocessor source without compiler capability',async()=>{
 const pin={toolchainSha256:'b'.repeat(64)};
 for(const source of [prefix('c')+'int run(){return system(0);}',prefix('c')+'int run(){return __builtin_trap();}',prefix('c')+'#include <stdio.h>\nint run(){return 1;}']){
  const r=await observeNativeMemoryAnalyzer(request('c',source,pin));
  assert.equal(r.reason,'SOURCE_ADMISSION_REJECTED');assert.equal(r.executedCustomerSource,false);
 }
});

test('registered native analyzer adapter binds observations to exact source, revision and compiler; findings never pass',{skip:!tools},async()=>{
 for(const language of ['c','cpp']){
  const adapter=sampleAssuranceAdapter(language+'-native-memory-analyzer'),alloc=allocation(language);
  for(const [body,status] of [
   ['int ok(){int *p='+alloc+';if(!p)return 0;*p=7;int v=*p;free(p);return v;}','NO_FINDINGS_OBSERVED'],
   ['int bad(){int *p='+alloc+';if(!p)return 0;free(p);return *p;}','FINDINGS_OBSERVED'],
  ]){
   const text=prefix(language)+body,source=Buffer.from(text),path=language==='c'?'fixture.c':'fixture.cpp';
   const bound=adapter.bind({path,revisionSha256,source}),result=await adapter.observe(bound);
   assert.equal(result.status,status);
   assert.equal(result.memorySafetyProved,false);
   assert.deepEqual(adapter.canonicalize(result,bound),result);
   assert.equal(adapter.canonicalize({...result,sourceSha256:'b'.repeat(64)},bound),null);
   assert.equal(adapter.passingStatuses.includes(status),status==='NO_FINDINGS_OBSERVED');
  }
 }
});
