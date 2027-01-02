import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname,isAbsolute,join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
import {registerNativeInterfaceToolchain} from './native-object-replay.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=(reason,executionAttempted=false)=>({status:'BLOCKED',reason,executed:false,executionAttempted,...flags});
const ids=new Set(['compatible','signature-drift','missing-export','wrong-oracle']);
const keys=new Set(['fixtureId','revisionSha256','expectedToolchainSha256','signal']);
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Enrolled absolute artifact required');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>512*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256').update('');let size=0;
 for await(const bytes of createReadStream(resolved)){size+=bytes.length;if(size>512*1024*1024)throw Error('Artifact budget');h.update(bytes);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
function run(binary,args,cwd,signal){return runBoundedProcess({binary:'/usr/bin/env',args:['HOME='+cwd,binary,...args],cwd,timeoutMs:30000,outputLimit:65536,signal});}
export async function registerNativeJniToolchain({signal}={}){
 if(process.platform!=='linux'||process.arch!=='x64'||signal?.aborted)throw Error('JNI native toolchain unavailable');
 const native=await registerNativeInterfaceToolchain({signal}),java=await pin(process.env.TESTLAB_JAVA_BIN??'/usr/bin/java'),root=dirname(dirname(java.path));
 if(!java.path.endsWith('/bin/java')||native.target!=='x86_64-linux-gnu')throw Error('JNI target mismatch');
 const javac=await pin(join(root,'bin/javac')),nm=await pin('/usr/bin/nm');
 const headers=await Promise.all([join(root,'include/jni.h'),join(root,'include/linux/jni_md.h')].map(pin));
 const runtime=await Promise.all([join(root,'lib/modules'),join(root,'lib/server/libjvm.so')].map(pin));
 const cwd=await mkdtemp(join(tmpdir(),'testlab-jni-enroll-'));
 try{
  const j=await run(java.path,['--version'],cwd,signal),c=await run(javac.path,['-version'],cwd,signal);
  if(!good(j)||!good(c)||!/^javac (?:17|21|25)\./.test(c.output))throw Error('Native JDK version');
  const identity={schemaVersion:1,native,java,javac,nm,root,headers,runtime,javaVersion:j.output.split('\n')[0],compilerVersion:c.output.trim()};
  return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
 }finally{await rm(cwd,{recursive:true,force:true});}
}
const javaSource=`public final class Fixture {
 private static native long apply(int left, long right);
 public static void main(String[] args) {
  System.load(new java.io.File("fixture.so").getAbsolutePath());
  System.out.println("RESULT:" + apply(11, 7L));
 }
}
`;
function cSource(id){return `#include "Fixture.h"
JNIEXPORT jlong JNICALL Java_Fixture_${id==='missing-export'?'other':'apply'}(JNIEnv *env, jclass klass, jint left, ${id==='signature-drift'?'jint':'jlong'} right) {
 (void)env; (void)klass;
 return (jlong)left + (jlong)right + 3;
}
`;}
const shaFile=async path=>(await pin(path)).sha256;
export async function observeNativeJniAbi(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||!ids.has(input.fixtureId)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {fixtureId,revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerNativeJniToolchain({signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const c=cSource(fixtureId),cwd=await mkdtemp(join(tmpdir(),'testlab-jni-')),compiler=tool.native.compilers.find(p=>p.language==='c').components.find(p=>p.role==='driver');
 const javacArgs=['-h','.','-d','.','Fixture.java'],includes=['-I'+join(tool.root,'include'),'-I'+join(tool.root,'include/linux')];
 const ccArgs=['-shared','-fPIC','-nostdlib','-fno-stack-protector','-fno-ident','-Wall','-Wextra','-Werror','-Wl,--build-id=none','-Wl,-z,noexecstack','-Wl,--no-undefined',...includes,'-o','fixture.so','fixture.c'];
 const scope={fixtureId,revisionSha256,sourceSha256:hash(JSON.stringify([javaSource,c])),toolchainSha256:expectedToolchainSha256,
  configurationSha256:hash(JSON.stringify({javacArgs,ccArgs,invocation:['-cp','.','Fixture']}))};
 let executionAttempted=false;
 try{
  await writeFile(join(cwd,'Fixture.java'),javaSource,{mode:0o600,flag:'wx'});await writeFile(join(cwd,'fixture.c'),c,{mode:0o600,flag:'wx'});
  if(!good(await run(tool.javac.path,javacArgs,cwd,signal)))return blocked('JAVA_HEADER_UNCONFIRMED');
  const header=(await readFile(join(cwd,'Fixture.h'),'utf8')),headerSha256=hash(header),classSha256=await shaFile(join(cwd,'Fixture.class'));
  if(!header.includes('Signature: (IJ)J')||!/JNIEXPORT jlong JNICALL Java_Fixture_apply\s*\(JNIEnv \*, jclass, jint, jlong\);/.test(header))return blocked('JNI_HEADER_MISMATCH');
  // Pin actual native preprocessor dependency closure, including system
  // headers used by the JDK and the generated JNI header.
  const deps=await run(compiler.path,['-M',...includes,'fixture.c'],cwd,signal);
  if(!good(deps))return blocked('JNI_DEPENDENCY_UNCONFIRMED');
  const list=deps.output.replace(/\\\r?\n/g,' ').trim().replace(/^fixture\.o:\s*/,'').split(/\s+/);
  if(list.length<3||list.length>128||new Set(list).size!==list.length||!list.includes('Fixture.h'))return blocked('JNI_DEPENDENCY_INVENTORY');
  const dependencyManifest=[];
  for(const name of list){
   if(name==='fixture.c'||name==='Fixture.h')dependencyManifest.push({name,sha256:hash(name==='fixture.c'?c:header)});
   else if(isAbsolute(name))dependencyManifest.push({name,sha256:await shaFile(name)});
   else return blocked('JNI_DEPENDENCY_PATH');
  }
  const unchanged=async()=>hash(await readFile(join(cwd,'Fixture.java')))===hash(javaSource)&&hash(await readFile(join(cwd,'fixture.c')))===hash(c)&&
   await shaFile(join(cwd,'Fixture.h'))===headerSha256&&await shaFile(join(cwd,'Fixture.class'))===classSha256&&
   (await registerNativeJniToolchain({signal})).toolchainSha256===expectedToolchainSha256&&
   (await Promise.all(dependencyManifest.filter(d=>isAbsolute(d.name)).map(async d=>await shaFile(d.name)===d.sha256))).every(Boolean);
  const binding={scope,headerSha256,classSha256,dependencyManifestSha256:hash(JSON.stringify(dependencyManifest)),jniDescriptor:'(IJ)J'};
  const compiled=await run(compiler.path,ccArgs,cwd,signal);
  if(fixtureId==='signature-drift'){
   if(compiled.status!=='COMMAND_FAILED'||compiled.exitCode!==1||!compiled.terminationConfirmed||compiled.outputTruncated||
    !/conflicting types for.*Java_Fixture_apply/.test(compiled.output)||!await unchanged())return blocked('JNI_SIGNATURE_REJECTION_UNCONFIRMED');
   return {status:'JNI_SIGNATURE_REJECTED',...binding,executionAttempted:false,executed:false,...flags};
  }
  if(!good(compiled))return blocked('JNI_NATIVE_LINK_UNCONFIRMED');
  const librarySha256=await shaFile(join(cwd,'fixture.so'));
  const exports=await run(tool.nm.path,['-D','--defined-only','fixture.so'],cwd,signal);
  if(!good(exports))return blocked('JNI_EXPORT_UNCONFIRMED');
  const names=exports.output.trim().split('\n').map(x=>x.trim().split(/\s+/).at(-1)).sort();
  if(JSON.stringify(names)!==JSON.stringify([fixtureId==='missing-export'?'Java_Fixture_other':'Java_Fixture_apply']))return blocked('JNI_EXPORT_MISMATCH');
  if(fixtureId==='missing-export'){
   if(!await unchanged())return blocked('EVIDENCE_CHANGED');
   return {status:'JNI_MISSING_EXPORT',...binding,librarySha256,exports:names,executionAttempted:false,executed:false,...flags};
  }
  executionAttempted=true;
  const result=await run(tool.java.path,['-cp','.','Fixture'],cwd,signal);
  if(!good(result)||!await unchanged()||await shaFile(join(cwd,'fixture.so'))!==librarySha256)return blocked('JNI_RUNTIME_UNCONFIRMED',true);
  const m=/^RESULT:(\d+)\s*$/.exec(result.output);if(!m)return blocked('JNI_RUNTIME_OUTPUT',true);
  const value=Number(m[1]),expected=fixtureId==='wrong-oracle'?22:21;
  return {status:value===expected?'JNI_FIXTURE_MATCHED':'JNI_FIXTURE_MISMATCHED',...binding,librarySha256,exports:names,executionAttempted:true,executed:true,expected,value,...flags,
   limitations:['Fixed trusted Java int/long JNI descriptor, generated native header, C compiler/linker and JVM invocation only','No arbitrary Java/JNI customer code, universal ABI guarantee or production readiness']};
 }catch{return blocked('JNI_OBSERVATION_UNCONFIRMED',executionAttempted);}finally{await rm(cwd,{recursive:true,force:true});}
}

// Trusted fixed JNI handle lifecycle. The simulated resource is a native
// counter/lease, never a real external file, device or service.
const resourceIds=new Set(['cleanup','exception-cleanup','leaked-handle','stale-handle','wrong-oracle']);
const jniResourceC=`#include "Fixture.h"
static unsigned generation,active,opened,closed,denied;
JNIEXPORT jint JNICALL Java_Fixture_acquire(JNIEnv *e,jclass c) {
 (void)e;(void)c;
 if(active){denied++;return 0;}active=1;opened++;return (jint)++generation;
}
JNIEXPORT jint JNICALL Java_Fixture_read(JNIEnv *e,jclass c,jint h) {
 (void)e;(void)c;
 if(!active||(unsigned)h!=generation){denied++;return -1;}return 42;
}
JNIEXPORT jint JNICALL Java_Fixture_release(JNIEnv *e,jclass c,jint h) {
 (void)e;(void)c;
 if(!active||(unsigned)h!=generation){denied++;return -1;}active=0;closed++;return 0;
}
JNIEXPORT jint JNICALL Java_Fixture_stats(JNIEnv *e,jclass c,jint i) {
 (void)e;(void)c;
 switch(i){case 0:return (jint)active;case 1:return (jint)opened;case 2:return (jint)closed;case 3:return (jint)denied;default:return 0;}
}
`;
function javaResourceSource(id){
 const head=`import java.util.ArrayList;
public final class Fixture {
 private static native int acquire();
 private static native int read(int h);
 private static native int release(int h);
 private static native int stats(int i);
 public static void main(String[] args) {
 System.load(new java.io.File("fixture.so").getAbsolutePath());
 ArrayList<Integer> values=new ArrayList<>();int caught=0;
`;
 const body=id==='stale-handle'?` int a=acquire();values.add(read(a));values.add(release(a));int b=acquire();values.add(read(a));values.add(release(a));values.add(read(b));values.add(release(b));
`:id==='leaked-handle'?` int h=acquire();values.add(read(h));
`:id==='exception-cleanup'?` int h=acquire();try{try{values.add(read(h));throw new IllegalStateException("fixture");}finally{values.add(release(h));}}catch(IllegalStateException e){caught=1;}
`:` int h=acquire();try{values.add(read(h));}finally{values.add(release(h));}
`;
 return head+body+` System.out.println("VALUES:"+String.join(",",values.stream().map(Object::toString).toList()));
 System.out.println("STATS:"+stats(0)+","+stats(1)+","+stats(2)+","+stats(3));
 System.out.println("CAUGHT:"+caught);
 }
}
`;
}
const resourceOracle=id=>id==='stale-handle'?{values:[42,0,-1,-1,42,0],stats:[0,2,2,2],caught:0}:
 id==='leaked-handle'?{values:[42],stats:[1,1,0,0],caught:0}:{values:[id==='wrong-oracle'?43:42,0],stats:[0,1,1,0],caught:id==='exception-cleanup'?1:0};
function parseResource(output){
 const rows=output.trim().split('\n'),v=/^VALUES:(-?\d+(?:,-?\d+){0,5})$/.exec(rows[0]),s=/^STATS:(\d,\d,\d,\d)$/.exec(rows[1]),c=/^CAUGHT:([01])$/.exec(rows[2]);
 if(rows.length!==3||!v||!s||!c)throw Error('Native JNI resource output shape');
 return {values:v[1].split(',').map(Number),stats:s[1].split(',').map(Number),caught:Number(c[1])};
}
export async function observeNativeJniResources(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||!resourceIds.has(input.fixtureId)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {fixtureId,revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerNativeJniToolchain({signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const java=javaResourceSource(fixtureId),cwd=await mkdtemp(join(tmpdir(),'testlab-jni-resource-')),compiler=tool.native.compilers.find(p=>p.language==='c').components.find(p=>p.role==='driver');
 const javacArgs=['-h','.','-d','.','Fixture.java'],includes=['-I'+join(tool.root,'include'),'-I'+join(tool.root,'include/linux')];
 const ccArgs=['-shared','-fPIC','-nostdlib','-fno-stack-protector','-fno-ident','-Wall','-Wextra','-Werror','-Wl,--build-id=none','-Wl,-z,noexecstack','-Wl,--no-undefined',...includes,'-o','fixture.so','fixture.c'];
 const oracle=resourceOracle(fixtureId),scope={fixtureId,revisionSha256,sourceSha256:hash(JSON.stringify([java,jniResourceC])),toolchainSha256:expectedToolchainSha256,
  configurationSha256:hash(JSON.stringify({javacArgs,ccArgs,invocation:['-cp','.','Fixture']})),oracleSha256:hash(JSON.stringify(oracle))};
 let executionAttempted=false;
 try{
  await writeFile(join(cwd,'Fixture.java'),java,{mode:0o600,flag:'wx'});await writeFile(join(cwd,'fixture.c'),jniResourceC,{mode:0o600,flag:'wx'});
  if(!good(await run(tool.javac.path,javacArgs,cwd,signal)))return blocked('JAVA_HEADER_UNCONFIRMED');
  const header=await readFile(join(cwd,'Fixture.h'),'utf8'),headerSha256=hash(header),classSha256=await shaFile(join(cwd,'Fixture.class'));
  const descriptors=[['acquire','()I','JNIEnv \\*, jclass'],...['read','release','stats'].map(x=>[x,'(I)I','JNIEnv \\*, jclass, jint'])];
  if(descriptors.some(([name,sig,args])=>!header.includes('Method:    '+name+'\n')||!header.includes('Signature: '+sig)||!new RegExp('JNIEXPORT jint JNICALL Java_Fixture_'+name+'\\s*\\('+args+'\\);').test(header)))return blocked('JNI_HEADER_MISMATCH');
  const deps=await run(compiler.path,['-M',...includes,'fixture.c'],cwd,signal);
  if(!good(deps))return blocked('JNI_DEPENDENCY_UNCONFIRMED');
  const list=deps.output.replace(/\\\r?\n/g,' ').trim().replace(/^fixture\.o:\s*/,'').split(/\s+/);
  if(list.length<3||list.length>128||new Set(list).size!==list.length||!list.includes('Fixture.h'))return blocked('JNI_DEPENDENCY_INVENTORY');
  const depManifest=[];
  for(const name of list){
   if(name==='fixture.c'||name==='Fixture.h')depManifest.push({name,sha256:hash(name==='fixture.c'?jniResourceC:header)});
   else if(isAbsolute(name))depManifest.push({name,sha256:await shaFile(name)});
   else return blocked('JNI_DEPENDENCY_PATH');
  }
  if(!good(await run(compiler.path,ccArgs,cwd,signal)))return blocked('JNI_NATIVE_LINK_UNCONFIRMED');
  const librarySha256=await shaFile(join(cwd,'fixture.so')),exports=await run(tool.nm.path,['-D','--defined-only','fixture.so'],cwd,signal);
  if(!good(exports)||JSON.stringify(exports.output.trim().split('\n').map(l=>l.trim().split(/\s+/).at(-1)).sort())!==JSON.stringify(['Java_Fixture_acquire','Java_Fixture_read','Java_Fixture_release','Java_Fixture_stats']))return blocked('JNI_EXPORT_MISMATCH');
  executionAttempted=true;const result=await run(tool.java.path,['-cp','.','Fixture'],cwd,signal);
  if(!good(result)||hash(await readFile(join(cwd,'Fixture.java')))!==hash(java)||hash(await readFile(join(cwd,'fixture.c')))!==hash(jniResourceC)||
    await shaFile(join(cwd,'Fixture.h'))!==headerSha256||await shaFile(join(cwd,'Fixture.class'))!==classSha256||await shaFile(join(cwd,'fixture.so'))!==librarySha256||
    (await registerNativeJniToolchain({signal})).toolchainSha256!==expectedToolchainSha256||
    !(await Promise.all(depManifest.filter(d=>isAbsolute(d.name)).map(async d=>await shaFile(d.name)===d.sha256))).every(Boolean))return blocked('JNI_RUNTIME_UNCONFIRMED',true);
  const observation=parseResource(result.output),matched=hash(JSON.stringify(observation))===scope.oracleSha256;
  return {status:!matched?'RESOURCE_FIXTURE_MISMATCHED':fixtureId==='leaked-handle'?'RESOURCE_LEAK_OBSERVED':fixtureId==='stale-handle'?'RESOURCE_STALE_ACCESS_REJECTED':'RESOURCE_CLEANUP_MATCHED',
   scope,oracle,observation,observationSha256:hash(JSON.stringify(observation)),classSha256,headerSha256,dependencyManifestSha256:hash(JSON.stringify(depManifest)),librarySha256,executionAttempted:true,executed:true,...flags,
   limitations:['Fixed synthetic native JNI handle counter and real Java try/finally, exception cleanup and stale handle rejection only','No actual OS resource leak, arbitrary customer execution, or universal resource lifetime guarantee']};
 }catch{return blocked('RESOURCE_OBSERVATION_UNCONFIRMED',executionAttempted);}finally{await rm(cwd,{recursive:true,force:true});}
}
