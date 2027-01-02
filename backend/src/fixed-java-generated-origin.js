import {createHash} from 'node:crypto';
import {lstat,readFile,realpath,mkdtemp,mkdir,rm,writeFile} from 'node:fs/promises';
import {dirname,isAbsolute,join} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {registerJavaClosedToolchain} from './java-closed-semantics.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const helper=fileURLToPath(new URL('../tools/JavaFixedGeneratedOrigin.java',import.meta.url));
export const FIXED_JAVA_GENERATED_SOURCE='public final class Fixture { static long transform(long x) { return (x + 2L) * 3L; } }\n';
const origin=FIXED_JAVA_GENERATED_SOURCE.indexOf('2L'),replacement='generatedOffset()',replaced=FIXED_JAVA_GENERATED_SOURCE.slice(0,origin)+replacement+FIXED_JAVA_GENERATED_SOURCE.slice(origin+2),helperStart=replaced.lastIndexOf('}'),helperText='static long generatedOffset(){return 2L;}',emitted=replaced.slice(0,helperStart)+helperText+' '+replaced.slice(helperStart);
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
async function pin(path,max=2*1024*1024){
 const resolved=await realpath(path),before=await lstat(resolved,{bigint:true});
 if(!before.isFile()||before.size<1n||before.size>BigInt(max))throw Error('Artifact budget');
 const bytes=await readFile(resolved),after=await lstat(resolved,{bigint:true});
 if(BigInt(bytes.length)!==before.size||['dev','ino','size','mtimeNs','ctimeNs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:hash(bytes)};
}
export async function registerFixedJavaGeneratedToolchain({signal,javaPath}={}){
 const native=await registerJavaClosedToolchain({signal,javaPath}),worker=await pin(helper),javap=await pin(join(dirname(native.components.launcher.path),'javap'));
 const body={native,worker,javap,sourceSha256:hash(FIXED_JAVA_GENERATED_SOURCE),configurationSha256:hash('JAVAC17_CLOSED_GENERATED_AST_AND_DIRECT_CALL_PROVENANCE_NO_FIXTURE_EXECUTION')};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
export function validFixedJavaGeneratedProjection(v){
 return v&&Object.keys(v).sort().join(',')==='generatedCallSpan,generatedHelperSpan,generatedSha256,helperBinding,mutationSpan,nativeType,originalSpan'&&
 same(v.originalSpan,[origin,origin+2])&&same(v.generatedCallSpan,[origin,origin+replacement.length])&&same(v.generatedHelperSpan,[helperStart,helperStart+helperText.length])&&same(v.mutationSpan,[origin+1,origin+3])&&v.generatedSha256===hash(emitted)&&v.nativeType==='long'&&v.helperBinding==='generatedOffset';
}
async function runOne(tool,cwd,signal){
 const src=join(cwd,'src'),gen=join(cwd,'generated'),classes=join(cwd,'classes');for(const p of [src,gen,classes])await mkdir(p,{mode:0o700});
 const original=join(src,'Fixture.java'),output=join(gen,'Fixture.java'),artifact=join(classes,'Fixture.class');
 await writeFile(original,FIXED_JAVA_GENERATED_SOURCE,{mode:0o600,flag:'wx'});
 const r=await runBoundedProcess({binary:tool.native.components.launcher.path,args:['-Xmx128m','-XX:ActiveProcessorCount=2',tool.worker.path,original,output],cwd,signal,timeoutMs:30000,outputLimit:16384});
 if(!good(r)||hash(await readFile(original))!==tool.sourceSha256)throw Error('Native generation unconfirmed');
 const projection=JSON.parse(r.output),generated=await pin(output,32768);
 if(!validFixedJavaGeneratedProjection(projection)||generated.sha256!==projection.generatedSha256||await readFile(output,'utf8')!==emitted)throw Error('Generated origin mismatch');
 const c=await runBoundedProcess({binary:tool.native.components.javac.path,args:['-proc:none','--release','17','-g:none','-d',classes,output],cwd,signal,timeoutMs:30000,outputLimit:16384});
 if(!good(c))throw Error('Generated class compile failed');
 const classPin=await pin(artifact),bytes=await readFile(artifact);
 if(bytes.length<8||bytes.readUInt32BE(0)!==0xcafebabe||bytes.readUInt16BE(6)!==61||hash(bytes)!==classPin.sha256)throw Error('JVM target mismatch');
 const j=await runBoundedProcess({binary:tool.javap.path,args:['-classpath',classes,'-p','-c','Fixture'],cwd,signal,timeoutMs:10000,outputLimit:16384});
 if(!good(j)||j.output.split('\n').filter(x=>/^\s*\d+:\s+invokestatic\s+#\d+\s+\/\/ Method generatedOffset:\(\)J\s*$/.test(x)).length!==1||!j.output.includes('static long generatedOffset();'))throw Error('Generated native call not confirmed');
 if((await pin(artifact)).sha256!==classPin.sha256||(await pin(output,32768)).sha256!==generated.sha256||hash(await readFile(original))!==tool.sourceSha256)throw Error('Evidence changed');
 return {projection,artifactSha256:classPin.sha256,disassemblySha256:hash(j.output)};
}
export async function observeFixedJavaGenerated(input={},options={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return blocked('INVALID_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerFixedJavaGeneratedToolchain({...options,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const root=await mkdtemp(join(tmpdir(),'testlab-java-generated-'));
 try{
  const a=join(root,'first'),b=join(root,'second');await mkdir(a,{mode:0o700});await mkdir(b,{mode:0o700});
  const first=await runOne(tool,a,signal),second=await runOne(tool,b,signal);
  if(!same(first,second)||(await registerFixedJavaGeneratedToolchain({...options,signal})).toolchainSha256!==expectedToolchainSha256||signal?.aborted)return blocked('REPRODUCTION_UNCONFIRMED');
  return {status:'JAVA_GENERATED_ORIGIN_MATCHED',revisionSha256,sourceSha256:tool.sourceSha256,toolchainSha256:expectedToolchainSha256,...first,projectionSha256:hash(JSON.stringify(first.projection)),...flags};
 }catch{return blocked('GENERATED_ORIGIN_UNCONFIRMED');}finally{await rm(root,{recursive:true,force:true});}
}
export function createFixedJavaGeneratedSampleAdapter(options={}){
 if(Object.keys(options).sort().join(',')!=='binary,expectedToolchainSha256'||typeof options.binary!=='string'||!isAbsolute(options.binary)||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned Java generated source toolchain required');
 const {binary,expectedToolchainSha256}=options;
 const bind=sample=>{
  if(sample?.path!=='Fixture.java'||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||!Buffer.from(sample.source).equals(Buffer.from(FIXED_JAVA_GENERATED_SOURCE)))throw Error('Exact generated Java fixture required');
  return {path:sample.path,source:Buffer.from(sample.source),sourceSha256:hash(sample.source),revisionSha256:sample.revisionSha256};
 };
 const evidence=(bound,status,projectionSha256,artifactSha256,disassemblySha256)=>({schemaVersion:1,status,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,projectionSha256,artifactSha256,disassemblySha256,...flags});
 return {id:'isolated-fixed-java-generated-origin',language:'java',mode:'fixed-generated-ast-origin',toolchain:'java-generated:'+expectedToolchainSha256,passingStatuses:Object.freeze(['JAVA_GENERATED_ORIGIN_MATCHED']),bind,
  canonicalize(report,bound){if(!report||!['JAVA_GENERATED_ORIGIN_MATCHED','BLOCKED'].includes(report.status))return null;const d=[report.projectionSha256,report.artifactSha256,report.disassemblySha256];if(report.status==='BLOCKED'?d.some(x=>x!==null):d.some(x=>typeof x!=='string'||!sha.test(x)))return null;const canonical=evidence(bound,report.status,...d);return same(canonical,report)?canonical:null;},
  async observe(bound){const r=await observeFixedJavaGenerated({revisionSha256:bound.revisionSha256,expectedToolchainSha256},{javaPath:binary});if(r.status!=='JAVA_GENERATED_ORIGIN_MATCHED')return evidence(bound,'BLOCKED',null,null,null);if(r.sourceSha256!==bound.sourceSha256||r.revisionSha256!==bound.revisionSha256||r.toolchainSha256!==expectedToolchainSha256)throw Error('Unbound generated Java observation');return evidence(bound,r.status,r.projectionSha256,r.artifactSha256,r.disassemblySha256);}
 };
}
