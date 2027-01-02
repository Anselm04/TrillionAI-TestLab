import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import test from 'node:test';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const digest=source=>createHash('sha256').update(source).digest('hex');
const binary=process.env.TESTLAB_GO_SYNTAX;
test('actual Go native worker distinguishes typed positive operations, errors and unresolved goroutine transfer',{skip:!binary},async()=>{
  const adapter=sampleAssuranceAdapter('go-typed-channel-concurrency',{binary});
  for(const [text,status] of [
    ['package fixture\nfunc worker(out chan<- int){out<-7;close(out)}\nfunc f(){c:=make(chan int,1);go worker(c);<-c}', 'OBSERVED'],
    ['package fixture\nfunc wrong(c <-chan int){c<-1}', 'TYPE_ERRORS'],
    ['package fixture\nfunc worker(){}\nfunc f(){x:=worker;go x()}', 'PARTIAL'],
  ]){
    const source=Buffer.from(text);
    const bound=adapter.bind({path:'fixture.go',revisionSha256:digest(text+'revision'),source});
    const result=await adapter.observe(bound);
    assert.equal(result.status,status);
    assert.equal(result.sourceSha256,digest(source));
    assert.deepEqual(adapter.canonicalize(result,bound),result);
    assert.equal(adapter.canonicalize({...result,sourceSha256:'b'.repeat(64)},bound),null);
    assert.equal(adapter.passingStatuses.includes(status),status==='OBSERVED');
  }
});
test('Go concurrency requirements record partial actual compiler evidence only for Go',()=>{
  for(const language of languageRequirementTrace().languages){
    const row=language.requirements.find(r=>r.id==='LANG-11');
    const p=row.evidence.find(e=>e.profileId==='submitted-go-typed-channel-concurrency');
    assert.equal(Boolean(p),language.id==='go');
    if(p){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(p.qualification,'PARTIAL');}
  }
});
