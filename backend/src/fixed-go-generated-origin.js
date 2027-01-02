import {createHash} from 'node:crypto';
import {lstat,readFile,mkdtemp,mkdir,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,isAbsolute} from 'node:path';
import {fileURLToPath} from 'node:url';
import {registerGoCrossImageToolchain} from './fixed-go-cross-image.js';
import {runBoundedProcess} from './bounded-process.js';
const sha=/^[a-f0-9]{64}$/,hash=x=>createHash('sha256').update(x).digest('hex');
const helper=fileURLToPath(new URL('../tools/go-fixed-generated-origin.go',import.meta.url));
export const FIXED_GO_GENERATED_SOURCE='package fixture\nfunc transform(x int64) int64 { return (x + 2) * 3 }\n';
const moduleText='module testlab.local/fixed-go-origin\n\ngo 1.27.5\n';
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
export async function registerFixedGoGeneratedToolchain({signal,goPath}={}){
 const native=await registerGoCrossImageToolchain({signal,goPath}),content=await readFile(helper);
 if(content.length>32768)throw Error('Fixed helper budget');
 const body={native,helperSha256:hash(content),sourceSha256:hash(FIXED_GO_GENERATED_SOURCE),configurationSha256:hash(JSON.stringify([moduleText,'FIXED_GO_AST_GENERATION_NATIVE_TYPES_OBJECT_NOT_EXECUTED','trimpath','no-build-id']))};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const origin=FIXED_GO_GENERATED_SOURCE.indexOf('2'),replacement='generatedOffset()',emitted=FIXED_GO_GENERATED_SOURCE.slice(0,origin)+replacement+FIXED_GO_GENERATED_SOURCE.slice(origin+1)+'func generatedOffset() int64 { return 2 }\n';
const helperStart=emitted.indexOf('func generatedOffset');
const range=(startByte,endByte)=>({startByte,endByte});
export function validFixedGoGeneratedProjection(v){
 return v&&Object.keys(v).sort().join(',')==='generatedCallSpan,generatedHelperSpan,generatedSha256,helperBinding,mutationSpan,nativeType,originalSpan'&&
 same(v.originalSpan,range(origin,origin+1))&&same(v.generatedCallSpan,range(origin,origin+replacement.length))&&same(v.generatedHelperSpan,range(helperStart,emitted.length-1))&&same(v.mutationSpan,range(origin+1,origin+2))&&
 v.generatedSha256===hash(emitted)&&v.nativeType==='int64'&&v.helperBinding==='generatedOffset';
}
async function artifact(path,max){
 const a=await lstat(path,{bigint:true});if(!a.isFile()||a.nlink!==1n||a.size<1n||a.size>BigInt(max))throw Error('Artifact budget');
 const bytes=await readFile(path),b=await lstat(path,{bigint:true});
 if(BigInt(bytes.length)!==a.size||['dev','ino','size','mtimeNs','ctimeNs'].some(k=>a[k]!==b[k]))throw Error('Artifact changed');return {bytes,sha256:hash(bytes)};
}
async function runOne(tool,cwd,signal){
 const file=join(cwd,'fixture.go'),output=join(cwd,'generated.go'),module=join(cwd,'go.mod'),trusted=join(cwd,'helper.go'),bin=join(cwd,'generator'),obj=join(cwd,'generated.o'),cache=join(cwd,'cache');
 const helperSource=await readFile(helper);if(hash(helperSource)!==tool.helperSha256)throw Error('Helper changed');
 await mkdir(cache,{mode:0o700});await writeFile(file,FIXED_GO_GENERATED_SOURCE,{flag:'wx',mode:0o600});await writeFile(module,moduleText,{flag:'wx',mode:0o600});await writeFile(trusted,helperSource,{flag:'wx',mode:0o600});
 const env=['GO111MODULE=on','GOWORK=off','GOTOOLCHAIN=local','GOENV=off','GOFLAGS=','GOPROXY=off','GOSUMDB=off','CGO_ENABLED=0','GOCACHE='+cache];
 const b=await runBoundedProcess({binary:'/usr/bin/env',args:[...env,tool.native.go.binary.path,'build','-trimpath','-buildvcs=false','-ldflags=-buildid=','-o',bin,'helper.go'],cwd,signal,timeoutMs:120000,outputLimit:16384});
 if(!good(b))throw Error('Trusted helper build failed');
 const helperArtifact=await artifact(bin,32*1024*1024);
 const r=await runBoundedProcess({binary:bin,args:[file,output],cwd,signal,timeoutMs:10000,outputLimit:16384});
 if(!good(r))throw Error('Trusted generation failed');
 const projection=JSON.parse(r.output),generated=await artifact(output,32768);
 if(!validFixedGoGeneratedProjection(projection)||generated.sha256!==projection.generatedSha256||generated.bytes.toString('utf8')!==emitted)throw Error('Generated origin mismatch');
 const nativeCompile=tool.native.components[0].path;
 const c=await runBoundedProcess({binary:nativeCompile,args:['-trimpath',cwd+'=>/testlab/fixed','-p','fixture','-o',obj,'generated.go'],cwd,signal,timeoutMs:30000,outputLimit:16384});
 if(!good(c))throw Error('Generated source compile failed');
 const compiled=await artifact(obj,1024*1024);
 if(!compiled.bytes.toString('ascii',0,96).startsWith('!<arch>\n')||!compiled.bytes.includes(Buffer.from('go object linux amd64 go1.27.5')))throw Error('Native generated object target mismatch');
 if(hash(await readFile(file))!==tool.sourceSha256||hash(await readFile(module))!==hash(moduleText)||hash(await readFile(trusted))!==tool.helperSha256||(await artifact(bin,32*1024*1024)).sha256!==helperArtifact.sha256||(await artifact(output,32768)).sha256!==generated.sha256)throw Error('Evidence changed');
 return {projection,helperArtifactSha256:helperArtifact.sha256,generatedArtifactSha256:compiled.sha256};
}
export async function observeFixedGoGenerated(input={},options={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return blocked('INVALID_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerFixedGoGeneratedToolchain({...options,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const root=await mkdtemp(join(tmpdir(),'testlab-go-generated-'));
 try{
  const a=join(root,'first'),b=join(root,'second');await mkdir(a,{mode:0o700});await mkdir(b,{mode:0o700});
  const first=await runOne(tool,a,signal),second=await runOne(tool,b,signal);
  if(!same(first,second)||(await registerFixedGoGeneratedToolchain({...options,signal})).toolchainSha256!==expectedToolchainSha256||signal?.aborted)return blocked('REPRODUCTION_UNCONFIRMED');
  return {status:'GO_GENERATED_ORIGIN_MATCHED',revisionSha256,sourceSha256:tool.sourceSha256,toolchainSha256:expectedToolchainSha256,...first,projectionSha256:hash(JSON.stringify(first.projection)),...flags};
 }catch{return blocked('GENERATED_ORIGIN_UNCONFIRMED');}finally{await rm(root,{recursive:true,force:true});}
}
export function createFixedGoGeneratedSampleAdapter(options={}){
 if(Object.keys(options).sort().join(',')!=='binary,expectedToolchainSha256'||typeof options.binary!=='string'||!isAbsolute(options.binary)||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned Go generation toolchain required');
 const {binary,expectedToolchainSha256}=options;
 const bind=sample=>{
  if(sample?.path!=='fixture.go'||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||!Buffer.from(sample.source).equals(Buffer.from(FIXED_GO_GENERATED_SOURCE)))throw Error('Exact generated Go fixture required');
  return {path:sample.path,source:Buffer.from(sample.source),sourceSha256:hash(sample.source),revisionSha256:sample.revisionSha256};
 };
 const evidence=(bound,status,projectionSha256,artifactSha256)=>({schemaVersion:1,status,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,projectionSha256,artifactSha256,...flags});
 return {id:'isolated-fixed-go-generated-origin',language:'go',mode:'fixed-generated-ast-origin',toolchain:'go-generated:'+expectedToolchainSha256,passingStatuses:Object.freeze(['GO_GENERATED_ORIGIN_MATCHED']),bind,
  canonicalize(report,bound){if(!report||!['GO_GENERATED_ORIGIN_MATCHED','BLOCKED'].includes(report.status))return null;const d=[report.projectionSha256,report.artifactSha256];if(report.status==='BLOCKED'?d.some(x=>x!==null):d.some(x=>typeof x!=='string'||!sha.test(x)))return null;const r=evidence(bound,report.status,...d);return same(r,report)?r:null;},
  async observe(bound){const r=await observeFixedGoGenerated({revisionSha256:bound.revisionSha256,expectedToolchainSha256},{goPath:binary});if(r.status!=='GO_GENERATED_ORIGIN_MATCHED')return evidence(bound,'BLOCKED',null,null);if(r.sourceSha256!==bound.sourceSha256||r.revisionSha256!==bound.revisionSha256||r.toolchainSha256!==expectedToolchainSha256)throw Error('Unbound Go generated observation');return evidence(bound,r.status,r.projectionSha256,r.generatedArtifactSha256);}
 };
}
