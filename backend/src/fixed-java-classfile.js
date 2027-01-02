import {createHash} from 'node:crypto';
import {lstat,mkdtemp,mkdir,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {dirname,isAbsolute,join} from 'node:path';
import {tmpdir} from 'node:os';
import {registerJavaClosedToolchain} from './java-closed-semantics.js';
import {inspectJavaClassfile} from './java-classfile.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=b=>createHash('sha256').update(b).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,verification:'JVM_TYPE_VERIFIER_NOT_PERFORMED'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
export const FIXED_JAVA_CLASSFILE_SOURCE=`final class Fixture {
 static int branch(int x){return x>0?x+1:x-1;}
 static int dense(int x){switch(x){case 1:return 10;case 2:return 20;case 3:return 30;default:return 0;}}
 static int sparse(int x){switch(x){case -10:return 1;case 100:return 2;case 1000:return 3;default:return 0;}}
 static int call(int x){return branch(x);}
 static int div(int x){try{return 8/x;}catch(ArithmeticException e){return 0;}}
}
`;
const names=['<init>','branch','dense','sparse','call','div'];
const opcodes={aload_0:0x2a,invokespecial:0xb7,return:0xb1,iload_0:0x1a,ifle:0x9e,iconst_1:0x04,iadd:0x60,goto:0xa7,isub:0x64,ireturn:0xac,tableswitch:0xaa,bipush:0x10,iconst_0:0x03,lookupswitch:0xab,iconst_2:0x05,iconst_3:0x06,invokestatic:0xb8,idiv:0x6c,astore_1:0x4c};
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
async function readArtifact(path,budget){
 const before=await lstat(path);if(!before.isFile()||before.size<1||before.size>budget)throw Error('Artifact budget');
 const bytes=await readFile(path),after=await lstat(path);
 if(bytes.length!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return bytes;
}
export async function registerFixedJavaClassfileToolchain({signal,javaPath}={}){
 const jdk=await registerJavaClosedToolchain({signal,javaPath}),path=await realpath(join(dirname(jdk.components.launcher.path),'javap'));
 if(path!==join(dirname(jdk.components.launcher.path),'javap'))throw Error('Unexpected javap path');
 const javap={path,sha256:hash(await readArtifact(path,4*1024*1024))};
 const identity={jdk,javap,sourceSha256:hash(FIXED_JAVA_CLASSFILE_SOURCE),flags:['-proc:none','-g:source,lines','--release','21','-classpath','empty','-sourcepath','empty'],oracle:'javap-c-l-s-p-v1'};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
// Independent native disassembly projection. The fixed fixture uses only
// this closed opcode set. Unknown output is never a positive match.
export function projectFixedJavap(output){
 if(typeof output!=='string'||output.length>65536||!output.startsWith('Compiled from "Fixture.java"\nfinal class Fixture {'))throw Error('Unexpected disassembly');
 const methods=[];let current=null,switchPc=null,exception=false;
 for(const line of output.split('\n')){
  let m;
  if((m=/^  (?:static int (branch|dense|sparse|call|div)\(int\)|Fixture\(\));$/.exec(line))){
   current={name:m[1]??'<init>',descriptor:null,instructions:[],branches:[],exceptions:[],lines:[]};methods.push(current);switchPc=null;exception=false;continue;}
  if(!current)continue;
  if((m=/^    descriptor: (\S+)$/.exec(line))){if(current.descriptor)throw Error('Duplicate descriptor');current.descriptor=m[1];continue;}
  if((m=/^\s+(\d+):\s+([a-z][a-z0-9_]*)(?:\s+(.*))?$/.exec(line))){
   const pc=Number(m[1]),opcode=opcodes[m[2]];if(opcode===undefined)throw Error('Unexpected opcode');
   current.instructions.push({pc,opcode});
   if(['ifle','goto'].includes(m[2])){if(!/^\d+$/.test(m[3]??''))throw Error('Invalid branch');current.branches.push({from:pc,to:Number(m[3])});}
   if(['tableswitch','lookupswitch'].includes(m[2]))switchPc=pc;continue;}
  if(switchPc!==null&&(m=/^\s+(?:-?\d+|default):\s+(\d+)$/.exec(line))){current.branches.push({from:switchPc,to:Number(m[1])});continue;}
  if(switchPc!==null&&line.trim()==='}'){switchPc=null;continue;}
  if(line.trim()==='Exception table:'){exception=true;continue;}
  if(line.trim()==='LineNumberTable:'){exception=false;continue;}
  if(exception&&(m=/^\s+(\d+)\s+(\d+)\s+(\d+)\s+Class (\S+)$/.exec(line))){current.exceptions.push({start:Number(m[1]),end:Number(m[2]),handler:Number(m[3]),catchClass:m[4]});continue;}
  if((m=/^\s+line (\d+): (\d+)$/.exec(line))){current.lines.push({pc:Number(m[2]),line:Number(m[1])});continue;}
  if(!['','Code:','from    to  target type','}'].includes(line.trim()))throw Error('Unknown disassembly line');
 }
 if(switchPc!==null||JSON.stringify(methods.map(m=>m.name))!==JSON.stringify(names)||methods.some(m=>!m.descriptor||!m.instructions.length||!m.lines.length))throw Error('Incomplete disassembly');
 return methods;
}
const order=(a,b)=>a.from-b.from||a.to-b.to;
function projection(report){return report.methods.map(m=>({name:m.name,descriptor:m.descriptor,instructions:m.code.instructions.map(({pc,opcode})=>({pc,opcode})),branches:m.code.branches.sort(order),exceptions:m.code.exceptions,lines:m.code.lines}));}
async function compile(tool,dir,signal){
 const file=join(dir,'Fixture.java'),empty=join(dir,'empty'),artifact=join(dir,'Fixture.class');
 await mkdir(empty,{mode:0o700});await writeFile(file,FIXED_JAVA_CLASSFILE_SOURCE,{mode:0o600,flag:'wx'});
 const r=await runBoundedProcess({binary:tool.jdk.components.javac.path,args:['-proc:none','-g:source,lines','--release','21','-classpath',empty,'-sourcepath',empty,'-d',dir,file],cwd:dir,timeoutMs:30000,outputLimit:32000,signal});
 if(!good(r))throw Error('Compile unconfirmed');
 const bytes=await readArtifact(artifact,4*1024*1024),report=inspectJavaClassfile(bytes);
 const native=await runBoundedProcess({binary:tool.javap.path,args:['-c','-l','-s','-p',artifact],cwd:dir,timeoutMs:15000,outputLimit:65536,signal});
 if(!good(native))throw Error('Disassembly unconfirmed');
 const observed=projectFixedJavap(native.output).map(m=>({...m,branches:m.branches.sort(order)}));
 const structural=projection(report);
 if(JSON.stringify(observed)!==JSON.stringify(structural)||report.sourceFile!=='Fixture.java'||report.className!=='Fixture'||report.version.major!==65||report.methods.find(m=>m.name==='call')?.code.invocations[0]?.name!=='branch')throw Error('Projection mismatch');
 if(hash(await readArtifact(artifact,4*1024*1024))!==report.artifactSha256||hash(await readArtifact(file,32768))!==tool.sourceSha256)throw Error('Artifact changed');
 return {report,projectionSha256:hash(JSON.stringify(observed))};
}
export async function observeFixedJavaClassfile(input={},options={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return blocked('INVALID_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerFixedJavaClassfileToolchain({...options,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-java-classfile-'));
 try{
  const a=join(cwd,'first'),b=join(cwd,'second');await mkdir(a,{mode:0o700});await mkdir(b,{mode:0o700});
  const first=await compile(tool,a,signal),second=await compile(tool,b,signal);
  if(signal?.aborted||JSON.stringify(first)!==JSON.stringify(second)||(await registerFixedJavaClassfileToolchain({...options,signal})).toolchainSha256!==expectedToolchainSha256)return blocked('REPRODUCTION_UNCONFIRMED');
  return {status:'FIXED_JAVA_CLASSFILE_PROVENANCE_MATCHED',scope:{revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256},...first,reproducedArtifactSha256:second.report.artifactSha256,...flags};
 }catch{return blocked('CLASSFILE_PROVENANCE_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}

export function createFixedJavaClassfileSampleAdapter(options={}){
 if(Object.keys(options).sort().join(',')!=='binary,expectedToolchainSha256'||typeof options.binary!=='string'||!isAbsolute(options.binary)||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned Java classfile toolchain required');
 const {binary,expectedToolchainSha256}=options;
 const bind=sample=>{
  if(sample?.path!=='Fixture.java'||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||!Buffer.from(sample.source).equals(Buffer.from(FIXED_JAVA_CLASSFILE_SOURCE)))throw Error('Exact fixed Java fixture required');
  return {path:sample.path,source:Buffer.from(sample.source),sourceSha256:hash(sample.source),revisionSha256:sample.revisionSha256};
 };
 const evidence=(bound,status,artifactSha256,projectionSha256,reportSha256)=>({schemaVersion:1,status,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,artifactSha256,projectionSha256,reportSha256,...flags});
 return {id:'isolated-fixed-java-classfile-provenance',language:'java',mode:'fixed-classfile-provenance',toolchain:'java-classfile:'+expectedToolchainSha256,passingStatuses:Object.freeze(['CLASSFILE_PROVENANCE_MATCHED']),bind,
  canonicalize(report,bound){
   if(!report||!['CLASSFILE_PROVENANCE_MATCHED','BLOCKED'].includes(report.status))return null;
   const digests=[report.artifactSha256,report.projectionSha256,report.reportSha256];
   if(report.status==='BLOCKED'?digests.some(x=>x!==null):digests.some(x=>typeof x!=='string'||!sha.test(x)))return null;
   const canonical=evidence(bound,report.status,...digests);return JSON.stringify(report)===JSON.stringify(canonical)?canonical:null;
  },
  async observe(bound){
   const r=await observeFixedJavaClassfile({revisionSha256:bound.revisionSha256,expectedToolchainSha256},{javaPath:binary});
   if(r.status!=='FIXED_JAVA_CLASSFILE_PROVENANCE_MATCHED')return evidence(bound,'BLOCKED',null,null,null);
   if(r.scope.sourceSha256!==bound.sourceSha256||r.scope.revisionSha256!==bound.revisionSha256||r.scope.toolchainSha256!==expectedToolchainSha256||r.report.artifactSha256!==r.reproducedArtifactSha256)throw Error('Unbound classfile observation');
   return evidence(bound,'CLASSFILE_PROVENANCE_MATCHED',r.report.artifactSha256,r.projectionSha256,hash(JSON.stringify(r.report)));
  }
 };
}
