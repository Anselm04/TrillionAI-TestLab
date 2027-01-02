import vm from 'node:vm';
import v8 from 'node:v8';
import {createHash} from 'node:crypto';
import {readFile,writeFile} from 'node:fs/promises';
const hash=x=>createHash('sha256').update(x).digest('hex');
const js='function transform(x) { return x * 3 + 2; }\n';
const emitted='"use strict";\nfunction transform(x) { return x * 3 + 2; }\n';
const args=process.argv.slice(2),tag=v8.cachedDataVersionTag();
if(args.length===1&&args[0]==='--pins'){
 console.log(JSON.stringify({node:process.version,v8:process.versions.v8,tag}));
}else{
 const [mode,sourcePath,cachePath,sourceSha,cacheSha]=args;
 if(!['create','review','reject-length'].includes(mode)||args.length!==(mode==='create'?4:5))throw Error('Invalid fixed cache request');
 const source=await readFile(sourcePath,'utf8');
 if(![js,emitted].includes(source)||hash(source)!==sourceSha)throw Error('Exact fixture source required');
 if(mode==='create'){
  const script=new vm.Script(source,{filename:'fixture.js'}),cache=script.createCachedData();
  if(cache.length<32||cache.length>32768)throw Error('Opaque cache budget');
  await writeFile(cachePath,cache,{mode:0o600,flag:'wx'});
  console.log(JSON.stringify({cacheSha256:hash(cache),bytes:cache.length,tag}));
 }else{
  const cache=await readFile(cachePath);
  if(cache.length<32||cache.length>32768||hash(cache)!==cacheSha)throw Error('Trusted cache digest mismatch');
  // Never execute the script. Load only the just-generated exact cache.
  // The deliberate length control remains repository-owned source.
  const script=new vm.Script(mode==='review'?source:source+' ',{filename:'fixture.js',cachedData:cache});
  console.log(JSON.stringify({cachedDataRejected:script.cachedDataRejected,tag,cacheSha256:hash(cache)}));
 }
}
