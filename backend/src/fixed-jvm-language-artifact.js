import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,readFile,readdir,realpath,mkdtemp,mkdir,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname,join,isAbsolute,delimiter} from 'node:path';
import {registerKotlinClosedToolchain} from './kotlin-closed-ir.js';
import {registerScalaCompilerToolchain} from './scala-compiler-toolchain.js';
import {inspectJavaClassfile} from './java-classfile.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,verification:'JVM_TYPE_VERIFIER_NOT_PERFORMED'};
const block=reason=>({status:'BLOCKED',reason,...flags});
const good=x=>x.status==='COMMAND_SUCCEEDED'&&x.exitCode===0&&x.terminationConfirmed&&!x.outputTruncated;
const fixtures={
 kotlin:{path:'Fixture.kt',metadata:'META-INF/main.kotlin_module',source:`package fixture
class Fixture {
 fun branch(x: Int): Int = if (x > 0) x + 1 else x - 1
 fun call(x: Int): Int = branch(x) * 2
}
`},
 scala:{path:'Fixture.scala',metadata:'fixture/Fixture.tasty',source:`package fixture
class Fixture {
 def branch(x: Int): Int = if (x > 0) x + 1 else x - 1
 def call(x: Int): Int = branch(x) * 2
}
`}
};
export const fixedJvmLanguageFixtures=Object.freeze(Object.fromEntries(Object.entries(fixtures).map(([k,v])=>[k,Object.freeze({...v})])));
const names=['<init>','branch','call'],opcodes={aload_0:0x2a,invokespecial:0xb7,return:0xb1,iload_1:0x1b,ifle:0x9e,iconst_1:0x04,iadd:0x60,goto:0xa7,isub:0x64,ireturn:0xac,invokevirtual:0xb6,iconst_2:0x05,imul:0x68,iconst_0:0x03,if_icmple:0xa4};
async function pin(path){
 const resolved=await realpath(path),before=await lstat(resolved);if(!before.isFile()||before.size<1||before.size>128*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let count=0;for await(const b of createReadStream(resolved)){count+=b.length;if(count>128*1024*1024)throw Error('Artifact budget');h.update(b);}
 const after=await lstat(resolved);if(count!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
export async function registerFixedJvmLanguageArtifactToolchain({language,signal,kotlinPath,javaPath,scalaDistribution}={}){
 if(!Object.hasOwn(fixtures,language))throw Error('Unregistered JVM language fixture');
 const native=language==='kotlin'?await registerKotlinClosedToolchain({signal,kotlinPath,javaPath}):await registerScalaCompilerToolchain({signal,javaPath,distribution:scalaDistribution});
 const javap=await pin(join(dirname(native.java.path),'javap'));if(javap.path!==join(dirname(native.java.path),'javap'))throw Error('Unexpected javap path');
 const v=await runBoundedProcess({binary:javap.path,args:['-version'],signal,timeoutMs:5000,outputLimit:4000});if(!good(v)||!/^21(?:\.|$)/.test(v.output.trim()))throw Error('JDK21 disassembler required');
 const f=fixtures[language],identity={language,native,javap,javapVersion:v.output.trim(),sourceSha256:hash(f.source),configuration:language==='kotlin'?'KOTLIN_2221_JVM17_FIXED':'SCALA_338_RELEASE17_FIXED_RELATIVE_SOURCE_ROOT'};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
function projectNative(output,fixture){
 if(typeof output!=='string'||output.length>65536||!output.startsWith('Compiled from "'+fixture.path+'"\n'))throw Error('Source file missing');
 const methods=[];let current=null,local=false;
 for(const row of output.split('\n')){
  let m;
  if((m=/^  public (?:final )?(?:(fixture\.Fixture)\(\)|int (branch|call)\(int\));$/.exec(row))){
   current={name:m[1]?'<init>':m[2],descriptor:null,instructions:[],branches:[],lines:[]};methods.push(current);local=false;continue;
  }
  if(!current)continue;
  if((m=/^    descriptor: (\S+)$/.exec(row))){if(current.descriptor)throw Error('Duplicate descriptor');current.descriptor=m[1];continue;}
  if(row.trim()==='LocalVariableTable:'){local=true;continue;}
  if(local&&(/^\s*Start\s+Length\s+Slot\s+Name\s+Signature$/.test(row)||/^\s*\d+\s+\d+\s+\d+\s+[A-Za-z]+\s+\S+$/.test(row)))continue;
  if((m=/^\s+(\d+):\s+([a-z][a-z0-9_]*)(?:\s+(.*))?$/.exec(row))){
   const pc=Number(m[1]),opcode=opcodes[m[2]];if(opcode===undefined)throw Error('Unexpected opcode');current.instructions.push({pc,opcode});
   if(['ifle','if_icmple','goto'].includes(m[2])){if(!/^\d+$/.test(m[3]??''))throw Error('Invalid branch');current.branches.push({from:pc,to:Number(m[3])});}
   continue;
  }
  if((m=/^\s+line (\d+): (\d+)$/.exec(row))){current.lines.push({pc:Number(m[2]),line:Number(m[1])});continue;}
  if(!['','Code:','LineNumberTable:','}'].includes(row.trim()))throw Error('Unknown disassembly line');
 }
 if(JSON.stringify(methods.map(x=>x.name))!==JSON.stringify(names)||methods.some((m,i)=>m.descriptor!==(i?'(I)I':'()V')||!m.instructions.length||m.lines.length!==1||m.lines[0].line!==i+2||m.lines[0].pc!==0)||!methods[1].branches.length)throw Error('Incomplete fixed class projection');
 return methods;
}
export function inspectFixedJvmLanguageClassfile(bytes,language){
 if(!Object.hasOwn(fixtures,language))throw Error('Unregistered JVM fixture');
 const r=inspectJavaClassfile(bytes),f=fixtures[language];
 if(r.className!=='fixture/Fixture'||r.version.major!==61||r.sourceFile!==f.path||JSON.stringify(r.methods.map(m=>m.name))!==JSON.stringify(names)||r.methods.some((m,i)=>m.descriptor!==(i?'(I)I':'()V')||!m.code||m.code.instructions.length>128||m.code.exceptions.length!==0||m.code.lines.length!==1||m.code.lines[0].line!==i+2)||r.methods[2].code.invocations.length!==1||r.methods[2].code.invocations[0].owner!=='fixture/Fixture'||r.methods[2].code.invocations[0].name!=='branch')throw Error('Fixed JVM source/classfile scope mismatch');
 return r;
}
async function artifacts(root){
 const files=[];async function walk(dir,prefix=''){
  for(const e of (await readdir(dir,{withFileTypes:true})).sort((a,b)=>a.name.localeCompare(b.name))){
   const p=join(dir,e.name),relative=prefix+e.name;
   if(e.isDirectory())await walk(p,relative+'/');
   else if(e.isFile()){const st=await lstat(p);if(st.nlink!==1||st.size<1||st.size>4*1024*1024||files.length>=8)throw Error('Artifact budget');files.push({path:relative,bytes:st.size,sha256:(await pin(p)).sha256});}
   else throw Error('Unexpected output artifact');
  }
 }
 await walk(root);return files.sort((a,b)=>a.path.localeCompare(b.path));
}
async function compile(tool,cwd,signal){
 const {language,native}=tool,fixture=fixtures[language],source=join(cwd,fixture.path),out=join(cwd,'out');
 await writeFile(source,fixture.source,{mode:0o600,flag:'wx'});await mkdir(out,{mode:0o700});
 const args=language==='kotlin'?['-Xmx256m','-XX:ActiveProcessorCount=2','-cp',native.compiler.path,'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler','-kotlin-home',native.kotlinRoot,'-no-stdlib','-no-reflect','-classpath',native.stdlib.path,'-jvm-target','17','-d','out',fixture.path]:[...native.compiler,'-classpath',native.runtimes.join(delimiter),'-release:17','-sourceroot',cwd,'-d','out',fixture.path];
 const compiled=await runBoundedProcess({binary:native.java.path,args,cwd,signal,timeoutMs:60000,outputLimit:65536});if(!good(compiled))throw Error('Fixed native compiler unconfirmed');
 const inventory=await artifacts(out),expected=['fixture/Fixture.class',fixture.metadata].sort((a,b)=>a.localeCompare(b));
 if(JSON.stringify(inventory.map(x=>x.path))!==JSON.stringify(expected))throw Error('Output manifest mismatch');
 const classfile=join(out,'fixture','Fixture.class'),r=inspectFixedJvmLanguageClassfile(await readFile(classfile),language);
 const nativeReport=await runBoundedProcess({binary:tool.javap.path,args:['-c','-l','-s','-p',classfile],cwd,signal,timeoutMs:15000,outputLimit:65536});if(!good(nativeReport))throw Error('Native disassembly unconfirmed');
 const observed=projectNative(nativeReport.output,fixture),projection=r.methods.map(m=>({name:m.name,descriptor:m.descriptor,instructions:m.code.instructions.map(({pc,opcode})=>({pc,opcode})),branches:m.code.branches,lines:m.code.lines}));
 if(JSON.stringify(observed)!==JSON.stringify(projection)||inventory.find(x=>x.path==='fixture/Fixture.class').sha256!==r.artifactSha256||JSON.stringify(await artifacts(out))!==JSON.stringify(inventory)||hash(await readFile(source))!==tool.sourceSha256)throw Error('Artifact projection mismatch');
 return {classfile:r,artifacts:inventory,projection,projectionSha256:hash(JSON.stringify(projection))};
}
export async function observeFixedJvmLanguageArtifact(input={},options={}){
 if(!input||Object.keys(input).some(k=>!['language','revisionSha256','expectedToolchainSha256','signal'].includes(k))||!Object.hasOwn(fixtures,input.language)||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return block('INVALID_REQUEST');
 const {language,revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerFixedJvmLanguageArtifactToolchain({language,...options,signal});}catch{return block('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('TOOLCHAIN_MISMATCH');
 const root=await mkdtemp(join(tmpdir(),'testlab-jvm-artifact-'));
 try{
  const a=join(root,'first'),b=join(root,'second');await mkdir(a,{mode:0o700});await mkdir(b,{mode:0o700});
  const first=await compile(tool,a,signal),second=await compile(tool,b,signal);
  if(JSON.stringify(first)!==JSON.stringify(second)||(await registerFixedJvmLanguageArtifactToolchain({language,...options,signal})).toolchainSha256!==expectedToolchainSha256||signal?.aborted)return block('REPRODUCTION_UNCONFIRMED');
  return {status:'FIXED_JVM_ARTIFACT_PROVENANCE_MATCHED',language,revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,...first,reproducedArtifactSha256:second.classfile.artifactSha256,metadataInterpretation:'OPAQUE_DIGEST_ONLY',...flags};
 }catch{return block('JVM_ARTIFACT_PROVENANCE_UNCONFIRMED');}finally{await rm(root,{recursive:true,force:true});}
}
export function createFixedJvmLanguageArtifactSampleAdapter(options={}){
 if(Object.keys(options).sort().join(',')!=='compilerPath,expectedToolchainSha256,javaPath,language'||!Object.hasOwn(fixtures,options.language)||typeof options.compilerPath!=='string'||!isAbsolute(options.compilerPath)||typeof options.javaPath!=='string'||!isAbsolute(options.javaPath)||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned JVM language artifact toolchain required');
 const {language,compilerPath,javaPath,expectedToolchainSha256}=options,fixture=fixtures[language];
 const args=language==='kotlin'?{kotlinPath:compilerPath,javaPath}:{scalaDistribution:compilerPath,javaPath};
 const bind=sample=>{
  if(sample?.path!==fixture.path||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||!Buffer.from(sample.source).equals(Buffer.from(fixture.source)))throw Error('Exact fixed JVM language fixture required');
  return {path:sample.path,source:Buffer.from(sample.source),sourceSha256:hash(sample.source),revisionSha256:sample.revisionSha256};
 };
 const evidence=(bound,status,artifactSha256,metadataSha256,projectionSha256)=>({schemaVersion:1,status,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,artifactSha256,metadataSha256,projectionSha256,metadataInterpretation:'OPAQUE_DIGEST_ONLY',...flags});
 return {id:'isolated-fixed-jvm-'+language+'-artifact',language,mode:'fixed-jvm-language-artifact',toolchain:'jvm-artifact:'+expectedToolchainSha256,passingStatuses:Object.freeze(['JVM_ARTIFACT_PROVENANCE_MATCHED']),bind,
  canonicalize(report,bound){if(!report||!['JVM_ARTIFACT_PROVENANCE_MATCHED','BLOCKED'].includes(report.status))return null;const d=[report.artifactSha256,report.metadataSha256,report.projectionSha256];if(report.status==='BLOCKED'?d.some(x=>x!==null):d.some(x=>typeof x!=='string'||!sha.test(x)))return null;const r=evidence(bound,report.status,...d);return JSON.stringify(r)===JSON.stringify(report)?r:null;},
  async observe(bound){const r=await observeFixedJvmLanguageArtifact({language,revisionSha256:bound.revisionSha256,expectedToolchainSha256},args);if(r.status!=='FIXED_JVM_ARTIFACT_PROVENANCE_MATCHED')return evidence(bound,'BLOCKED',null,null,null);if(r.sourceSha256!==bound.sourceSha256||r.revisionSha256!==bound.revisionSha256||r.toolchainSha256!==expectedToolchainSha256||r.classfile.artifactSha256!==r.reproducedArtifactSha256)throw Error('Unbound JVM artifact observation');const meta=r.artifacts.find(a=>a.path===fixture.metadata);return evidence(bound,'JVM_ARTIFACT_PROVENANCE_MATCHED',r.classfile.artifactSha256,meta.sha256,r.projectionSha256);}
 };
}
