import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerCrossPlatformObjectToolchain,observeFixedCrossPlatformObject} from '../src/fixed-cross-platform-object.js';
import {inspectCrossPlatformObject} from '../src/cross-platform-object.js';
import {mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runBoundedProcess} from '../src/bounded-process.js';
const enabled=process.env.TESTLAB_OBJC_CLANG_BIN||process.env.TESTLAB_SPECIALIZED_LANGUAGES?.split(',').includes('objective-c');
for(const language of ['c','cpp'])test('actual '+language+' Clang emitted x64/ARM64 COFF and Mach-O objects preserve source-defined and relocation identities',{skip:!enabled,timeout:180000},async()=>{
 const tool=await registerCrossPlatformObjectToolchain({language}),req={language,revisionSha256:'a'.repeat(64),expectedToolchainSha256:tool.toolchainSha256};
 const report=await observeFixedCrossPlatformObject(req);assert.equal(report.status,'CROSS_PLATFORM_OBJECT_OBSERVED',JSON.stringify(report));assert.equal(report.executed,false);assert.equal(report.physicalTargetQualified,false);
 assert.deepEqual(report.targets.map(t=>[t.format,t.externalSymbol,t.relocation.type]),[['COFF_AMD64_OBJECT','testlab_dependency',4],['COFF_ARM64_OBJECT','testlab_dependency',3],['MACH_O_X86_64_OBJECT','_testlab_dependency',2],['MACH_O_ARM64_OBJECT','_testlab_dependency',2]]);
 assert.deepEqual(report.targets.map(t=>t.definedSymbols),[['testlab_probe','testlab_call'],['testlab_probe','testlab_call'],['_testlab_probe','_testlab_call'],['_testlab_probe','_testlab_call']]);
 assert.deepEqual(await observeFixedCrossPlatformObject(req),report);
 assert.equal((await observeFixedCrossPlatformObject({...req,expectedToolchainSha256:'b'.repeat(64)})).status,'BLOCKED');
});
test('cross-platform object inspector refuses truncated, invalid headers and malformed native relocation targets',{skip:!enabled,timeout:120000},async t=>{
 const tool=await registerCrossPlatformObjectToolchain({language:'c'}),cwd=await mkdtemp(join(tmpdir(),'testlab-object-malformed-'));t.after(()=>rm(cwd,{recursive:true,force:true}));
 await writeFile(join(cwd,'fixture.c'),'extern int external(int); int probe(int x){return external(x);}',{mode:0o600});
 const result=await runBoundedProcess({binary:'/usr/bin/env',args:[...(tool.compiler.library?['LD_LIBRARY_PATH='+tool.compiler.library]:[]),tool.compiler.compiler.path,'--driver-mode=cl','--target=x86_64-pc-windows-msvc','/Brepro','/c','/GS-','/Od','/Zl','fixture.c','/Fofixture.obj'],cwd,timeoutMs:30000});
 assert.equal(result.status,'COMMAND_SUCCEEDED',result.output);
 const bytes=await readFile(join(cwd,'fixture.obj')),report=inspectCrossPlatformObject(bytes);assert.equal(report.format,'COFF_AMD64_OBJECT');
 assert.throws(()=>inspectCrossPlatformObject(bytes.subarray(0,20)));const corrupt=Buffer.from(bytes);corrupt.writeUInt32LE(0xffffffff,8);assert.throws(()=>inspectCrossPlatformObject(corrupt));
 const relocated=Buffer.from(bytes),pointer=relocated.readUInt32LE(20+24);assert.ok(pointer>0);relocated.writeUInt32LE(0xffffffff,pointer+4);assert.throws(()=>inspectCrossPlatformObject(relocated));
});

test('actual Mach-O object rejects malformed native load-command and symbol-table ranges',{skip:!enabled,timeout:120000},async t=>{
 const tool=await registerCrossPlatformObjectToolchain({language:'c'}),cwd=await mkdtemp(join(tmpdir(),'testlab-mach-malformed-'));t.after(()=>rm(cwd,{recursive:true,force:true}));
 await writeFile(join(cwd,'fixture.c'),'extern int external(int); int probe(int x){return external(x);}',{mode:0o600});
 const r=await runBoundedProcess({binary:'/usr/bin/env',args:[...(tool.compiler.library?['LD_LIBRARY_PATH='+tool.compiler.library]:[]),tool.compiler.compiler.path,'--target=arm64-apple-darwin','-ffreestanding','-fno-stack-protector','-O0','-g0','-c','fixture.c','-o','fixture.o'],cwd,timeoutMs:30000});
 assert.equal(r.status,'COMMAND_SUCCEEDED',r.output);const bytes=await readFile(join(cwd,'fixture.o'));assert.equal(inspectCrossPlatformObject(bytes).format,'MACH_O_ARM64_OBJECT');
 assert.throws(()=>inspectCrossPlatformObject(bytes.subarray(0,32)));
 const corrupted=Buffer.from(bytes);corrupted.writeUInt32LE(0xffffffff,36);assert.throws(()=>inspectCrossPlatformObject(corrupted));
 let pos=32;for(let i=0;i<bytes.readUInt32LE(16);i++){if(bytes.readUInt32LE(pos)===2)break;pos+=bytes.readUInt32LE(pos+4);}
 assert.equal(bytes.readUInt32LE(pos),2);const symbol=Buffer.from(bytes);symbol.writeUInt32LE(1,pos+8);assert.throws(()=>inspectCrossPlatformObject(symbol));
});
