import {test} from 'node:test';
import assert from 'node:assert/strict';
import {parseNativeCompilerLoadedClosure,registerNativeCompilerLoadedClosure} from '../src/native-compiler-loaded-closure.js';
const sample=' linux-vdso.so.1 (0x0000abc)\n libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x123)\n /lib64/ld-linux-x86-64.so.2 (0x456)\n';
test('loaded closure parser omits random addresses, retains kernel boundary and rejects unresolved or escaped libraries',()=>{
 assert.deepEqual(parseNativeCompilerLoadedClosure(sample),parseNativeCompilerLoadedClosure(sample.replaceAll('0x123','0xabcd')));
 for(const invalid of [sample.replace('/lib/x86_64-linux-gnu/libc.so.6','not found'),sample.replace('/lib/x86_64-linux-gnu/libc.so.6','/tmp/libc.so.6'),sample.replace('/lib/x86_64-linux-gnu/libc.so.6','/lib/../tmp/libc.so.6'),sample+' libc.so.6 => /lib/libc.so.6 (0x123)\n','statically linked'])assert.throws(()=>parseNativeCompilerLoadedClosure(invalid));
});
for(const language of ['c','cpp'])test('actual '+language+' compiler driver frontend and assembler dynamic library closure is independently repinned',{skip:!(process.env.TESTLAB_C_BINDINGS_NATIVE||process.env.TESTLAB_SYSTEMS_COMPILERS),timeout:120000},async()=>{
 const a=await registerNativeCompilerLoadedClosure({language}),b=await registerNativeCompilerLoadedClosure({language});assert.deepEqual(a,b);
 assert.deepEqual(a.components.map(c=>c.role),['driver','frontend','assembler']);assert.ok(a.components.every(c=>c.libraries.some(x=>x.name==='libc.so.6')&&c.kernelVdso));
 assert.equal(a.kernelPinned,false);assert.equal(a.completeToolchainTrust,false);assert.equal(a.productionReady,false);
});
