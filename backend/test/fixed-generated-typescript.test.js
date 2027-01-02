import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerGeneratedTypeScriptToolchain,observeFixedGeneratedTypeScript,decodeFixedSourceMap,validateGeneratedTypeScriptReport} from '../src/fixed-generated-typescript.js';
test('pinned TypeScript emits real source-map origins, leaves helper unmapped and preserves the declared behavior',async()=>{
 const tool=await registerGeneratedTypeScriptToolchain(),revisionSha256='a'.repeat(64),req={revisionSha256,expectedToolchainSha256:tool.toolchainSha256};
 const actual=await observeFixedGeneratedTypeScript(req);assert.equal(actual.status,'FIXED_GENERATED_TYPESCRIPT_MATCHED',JSON.stringify(actual));
 assert.deepEqual(actual.targets.map(t=>t.results),[[15,15,0,-6,21],[15,15,0,-6,21]]);
 assert.notEqual(actual.targets[0].artifactSha256,actual.targets[1].artifactSha256);
 assert.equal(actual.targets[0].origins.find(o=>o.id==='helper').classification,'UNMAPPED_GENERATED');
 for(const target of actual.targets)assert.deepEqual(target.origins.find(o=>o.id==='return').original,{line:3,column:2});
 assert.equal(validateGeneratedTypeScriptReport(actual,revisionSha256,tool.toolchainSha256),true);
 const changed=structuredClone(actual);changed.targets[0].origins[0].original.line=0;assert.equal(validateGeneratedTypeScriptReport(changed,revisionSha256,tool.toolchainSha256),false);
 assert.equal((await observeFixedGeneratedTypeScript({...req,expectedToolchainSha256:'b'.repeat(64)})).status,'BLOCKED');
});
test('bounded source-map decoder refuses malformed or external mappings and stale embedded source',()=>{
 const source='a\n',emitted='a\n',valid={version:3,file:'fixture.js',sourceRoot:'',sources:['fixture.ts'],names:[],mappings:'AAAA',sourcesContent:[source]};
 assert.deepEqual(decodeFixedSourceMap(valid,source,emitted),[{generated:{line:0,column:0},original:{line:0,column:0}}]);
 for(const invalid of [{...valid,sources:['../other.ts']},{...valid,sourcesContent:['b']},{...valid,mappings:'g'},{...valid,mappings:'AAAC'+'C'},{...valid,mappings:'AAAA,AAAA'},{...valid,mappings:'AAEA'},{...valid,mappings:'KAAA'}]){
  assert.throws(()=>decodeFixedSourceMap(invalid,source,emitted));
 }
});
