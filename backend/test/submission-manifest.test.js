import test from 'node:test';
import assert from 'node:assert/strict';
import {validateSubmissionManifest} from '../src/submission-manifest.js';
const file=(path,bytes=1)=>({path,bytes,sha256:'a'.repeat(64),type:'file'});
const validate=(entries,options={})=>validateSubmissionManifest({tenantId:'tenant-a',entries,...options});
test('submission identities are deterministic and tenant-scoped',()=>{
 const files=[file('src/a.js'),file('src/b.js')];
 const a=validate(files),b=validate([...files].reverse()),c=validate(files,{tenantId:'tenant-b'});
 assert.equal(a.revisionSha256,b.revisionSha256);
 assert.equal(a.submissionKey,b.submissionKey);
 assert.notEqual(a.submissionKey,c.submissionKey);
 assert.equal(a.totalBytes,2);
});
test('reject traversal, aliases, special types and conflicting trees',()=>{
 for(const path of ['../a','/etc/passwd','a/../b','a//b','a\\b','C:/a','a/CON.txt','a.','a ','a/\u0000','e\u0301.js','\ud800.js'])
  assert.throws(()=>validate([file(path)]),/Unsafe submission path/);
 for(const entries of [[file('a'),file('a/b')],[file('a/b'),file('a')],[file('A'),file('a')],[file('Src/a'),file('src/b')]])
  assert.throws(()=>validate(entries),/Conflicting submission path/);
 assert.throws(()=>validate([{...file('a'),type:'symlink'}]),/Unsupported/);
});
test('reject resource overruns before materialization',()=>{
 assert.throws(()=>validate([file('a'),file('b')],{maxFiles:1}),/admission/);
 assert.throws(()=>validate([file('a',2)],{maxFileBytes:1}),/Unsupported/);
 assert.throws(()=>validate([file('a',2),file('b',2)],{maxTotalBytes:3}),/byte budget/);
});
