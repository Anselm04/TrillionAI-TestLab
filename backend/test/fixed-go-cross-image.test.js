import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerGoCrossImageToolchain,observeFixedGoCrossImage,validateFixedGoCrossImageReport} from '../src/fixed-go-cross-image.js';
import {inspectCrossPlatformImage} from '../src/cross-platform-image.js';
test('actual pure Go cross-compiled Windows PE32+ and Apple Mach-O executable headers identify entry files without running them',{skip:!process.env.TESTLAB_GO_DEPENDENCY_BIN,timeout:360000},async()=>{
 const tool=await registerGoCrossImageToolchain(),req={revisionSha256:'a'.repeat(64),expectedToolchainSha256:tool.toolchainSha256};
 const a=await observeFixedGoCrossImage(req);assert.equal(a.status,'FIXED_GO_CROSS_IMAGES_OBSERVED',JSON.stringify(a));
 assert.deepEqual(a.images.map(x=>[x.os,x.arch,x.format,x.entrySection]),[['windows','amd64','PE32_PLUS','.text'],['windows','arm64','PE32_PLUS','.text'],['darwin','amd64','MACH_O_64_EXECUTABLE','__text'],['darwin','arm64','MACH_O_64_EXECUTABLE','__text']]);
 assert.equal(a.executed,false);assert.equal(a.physicalTargetQualified,false);assert.ok(a.images.every(x=>x.entryFileOffset>0&&x.signatureVerified===false));
 assert.equal(validateFixedGoCrossImageReport(a,req.revisionSha256,req.expectedToolchainSha256),true);
 for(const tamper of [x=>x.images[0].entrySection='.data',x=>x.images[1].signatureVerified=true,x=>x.scope.revisionSha256='b'.repeat(64),x=>x.images.reverse(),x=>x.executed=true]){
  const changed=structuredClone(a);tamper(changed);assert.equal(validateFixedGoCrossImageReport(changed,req.revisionSha256,req.expectedToolchainSha256),false);
 }
 const b=await observeFixedGoCrossImage(req);assert.deepEqual(a,b);
});
test('executable image inspector rejects malformed PE and Mach-O headers before reading declared offsets',()=>{
 const pe=Buffer.alloc(64);pe.writeUInt16LE(0x5a4d);pe.writeUInt32LE(0xffffffff,0x3c);assert.throws(()=>inspectCrossPlatformImage(pe));
 const mach=Buffer.alloc(64);mach.writeUInt32LE(0xfeedfacf);mach.writeUInt32LE(0x0100000c,4);mach.writeUInt32LE(2,12);mach.writeUInt32LE(1,16);mach.writeUInt32LE(0xffffffff,20);
 assert.throws(()=>inspectCrossPlatformImage(mach));assert.throws(()=>inspectCrossPlatformImage(Buffer.alloc(20)));
});
