import {createHash} from 'node:crypto';
import {lstat,mkdtemp,rm,mkdir,writeFile,readFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerJavaClosedToolchain} from './java-closed-semantics.js';
import {fixedNativeTranslationOracle} from './fixed-native-translation-validation.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_COMPILER_CORRECTNESS_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const variants=['interpreter','jit','mutant'];
function source(mutant){return `public final class Fixture {
 static int transform(int x,int y){
  int v=(x*17+y*13)^((x+y)<<3);
  if((x+y)%2==0)v+=x*3;else v+=y*5;
  for(int i=0;i<4;i++)v=(v+((x+y+i)&15))*3;
  ${mutant?'if(x==7&&y==11)v+=1;':''}
  return v;
 }
 public static void main(String[] args){
  for(int x=0;x<16;x++)for(int y=0;y<16;y++)System.out.printf("TRACE:%d,%d,%d%n",x,y,transform(x,y));
 }
}
`;}
const domain=fixedNativeTranslationOracle(),oracleSha256=hash(JSON.stringify(domain)),sourceSha256=hash(JSON.stringify([source(false),source(true)]));
const compileArgs=['-g:none','-d','.','Fixture.java'];
const modeArgs=id=>[id==='interpreter'?'-Xint':'-Xcomp','-Xmx128m','-XX:ActiveProcessorCount=2',...(id==='interpreter'?[]:['-XX:CompileCommand=quiet','-XX:CompileCommand=compileonly,Fixture::transform']),'-Xlog:jit+compilation=debug:file=jit.log:tags,level','-classpath','.','Fixture'];
const configurationSha256=hash(JSON.stringify({compileArgs,interpreter:modeArgs('interpreter'),jit:modeArgs('jit'),oracleSha256}));
export async function registerJavaJitTranslationToolchain({signal}={}){
 const native=await registerJavaClosedToolchain({signal}),body={native,sourceSha256,configurationSha256};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
async function file(path,max){
 const a=await lstat(path,{bigint:true});if(!a.isFile()||a.nlink!==1n||a.size>BigInt(max))throw Error('Artifact budget');
 const data=await readFile(path),b=await lstat(path,{bigint:true});
 if(BigInt(data.length)!==a.size||['dev','ino','size','mtimeNs','ctimeNs'].some(k=>a[k]!==b[k]))throw Error('Artifact changed');
 return data;
}
function rows(output){
 const lines=output.trim().split('\n');if(lines.length!==domain.length)throw Error('Finite domain mismatch');
 return lines.map((line,i)=>{
  const m=/^TRACE:(\d{1,2}),(\d{1,2}),(\d{1,10})$/.exec(line),d=domain[i];
  if(!m||Number(m[1])!==d.x||Number(m[2])!==d.y)throw Error('Finite domain row mismatch');
  return {...d,actual:Number(m[3])};
 });
}
function expect(id){return domain.map(r=>({...r,actual:r.expected+(id==='mutant'&&r.x===7&&r.y===11?1:0)}));}
function summary(id,observed,artifactSha256,compiledBytecodeBytes){
 const mismatches=observed.filter(r=>r.actual!==r.expected);
 return {id,artifactSha256,jitLevel4Confirmed:compiledBytecodeBytes!==null,compiledBytecodeBytes,observationsSha256:hash(JSON.stringify(observed)),mismatchCount:mismatches.length,firstMismatch:mismatches[0]??null};
}
async function runOne(tool,id,cwd,signal){
 const path=join(cwd,'Fixture.java'),output=join(cwd,'Fixture.class'),log=join(cwd,'jit.log'),fixture=source(id==='mutant');
 await writeFile(path,fixture,{mode:0o600,flag:'wx'});
 const c=await runBoundedProcess({binary:tool.native.components.javac.path,args:compileArgs,cwd,signal,timeoutMs:30000,outputLimit:16384});
 if(!good(c))throw Error('Javac compile failed');
 const artifact=await file(output,1024*1024);if(artifact.length<10||artifact.readUInt32BE(0)!==0xcafebabe||artifact.readUInt16BE(6)!==65)throw Error('JDK21 classfile expected');
 const r=await runBoundedProcess({binary:tool.native.components.launcher.path,args:modeArgs(id),cwd,signal,timeoutMs:30000,outputLimit:32768});
 if(!good(r))throw Error('JVM runtime failed');
 const diagnostics=(await file(log,128*1024)).toString('utf8'),observed=rows(r.output);
 const compiled=diagnostics.split('\n').map(l=>/^\[debug\]\[jit,compilation\]\s+\d+\s+b\s+4\s+Fixture::transform \((\d+) bytes\)\s*$/.exec(l)).filter(Boolean);
 if(id==='interpreter'?(compiled.length!==0||diagnostics.includes('Fixture::transform')):compiled.length!==1)throw Error('Expected optimizer mode not confirmed');
 const bytecodeBytes=compiled.length?Number(compiled[0][1]):null;
 if(bytecodeBytes!==null&&(!Number.isSafeInteger(bytecodeBytes)||bytecodeBytes<1||bytecodeBytes>4096))throw Error('Invalid compile evidence');
 if(hash(await file(output,1024*1024))!==hash(artifact)||hash(await file(path,32768))!==hash(fixture))throw Error('Evidence changed');
 return summary(id,observed,hash(artifact),bytecodeBytes);
}
export async function observeJavaJitTranslation(input={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return blocked('INVALID_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerJavaJitTranslationToolchain({signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const root=await mkdtemp(join(tmpdir(),'testlab-java-jit-'));
 try{
  const records=[];
  for(const id of variants){const cwd=join(root,id);await mkdir(cwd,{mode:0o700});records.push(await runOne(tool,id,cwd,signal));}
  if(records[0].artifactSha256!==records[1].artifactSha256||records[2].artifactSha256===records[1].artifactSha256||records.some((r,i)=>r.observationsSha256!==hash(JSON.stringify(expect(variants[i]))))||(await registerJavaJitTranslationToolchain({signal})).toolchainSha256!==expectedToolchainSha256||signal?.aborted)return blocked('JIT_CONTROLS_UNCONFIRMED');
  return {status:'FIXED_JAVA_JIT_MATCHED',language:'java',scope:{fixtureId:'fixed-java-jit-translation',revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256,configurationSha256},inputCount:256,oracleSha256,variants:records,...flags};
 }catch{return blocked('JIT_OBSERVATION_UNCONFIRMED');}finally{await rm(root,{recursive:true,force:true});}
}
export function validateJavaJitTranslationReport(r,revisionSha256,toolchainSha256){
 if(!r||r.status!=='FIXED_JAVA_JIT_MATCHED'||r.language!=='java'||r.scope?.fixtureId!=='fixed-java-jit-translation'||r.scope.revisionSha256!==revisionSha256||r.scope.toolchainSha256!==toolchainSha256||r.scope.sourceSha256!==sourceSha256||r.scope.configurationSha256!==configurationSha256||r.inputCount!==256||r.oracleSha256!==oracleSha256||!Array.isArray(r.variants)||r.variants.length!==3||Object.entries(flags).some(([k,v])=>r[k]!==v))return false;
 return r.variants[0].artifactSha256===r.variants[1].artifactSha256&&r.variants[2].artifactSha256!==r.variants[1].artifactSha256&&r.variants.every((v,i)=>sha.test(v.artifactSha256??'')&&(i===0?v.compiledBytecodeBytes===null:Number.isSafeInteger(v.compiledBytecodeBytes)&&v.compiledBytecodeBytes>0&&v.compiledBytecodeBytes<4096)&&JSON.stringify(v)===JSON.stringify(summary(variants[i],expect(variants[i]),v.artifactSha256,v.compiledBytecodeBytes)));
}
