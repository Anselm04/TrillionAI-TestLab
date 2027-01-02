import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {mkdtemp,readFile,realpath,rm,stat,writeFile} from 'node:fs/promises';
import {dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {tmpdir} from 'node:os';
import {runBoundedProcess} from './bounded-process.js';
const hash=value=>createHash('sha256').update(value).digest('hex');
const sha=/^[a-f0-9]{64}$/;
const helper=fileURLToPath(new URL('../tools/JavaBindingProbe.java',import.meta.url));
const fixture=(type,argument='input')=>'class Fixture {\n static int choose(int value){return value+1;}\n static long choose(long value){return value+2;}\n static '+type+' run('+type+' input){'+type+' selected=choose('+argument+');return selected;}\n}\n';
const fixtures=Object.freeze({'overload-int':fixture('int'),'overload-long':fixture('long'),'invalid-type':fixture('int','"invalid"')});
const keys=new Set(['fixtureId','revisionSha256','expectedToolchainSha256','signal','binary']);
const completed=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const blocked=(reason,invoked=false)=>({status:'BLOCKED',reason,compilerInvoked:invoked,executed:false,productionReady:false,deploymentAuthorized:false});
async function digestFile(path,limit=512*1024*1024){
 const before=await stat(path);
 if(!before.isFile()||before.size<1||before.size>limit)throw Error('Invalid enrolled toolchain artifact');
 const h=createHash('sha256');let size=0;
 for await(const bytes of createReadStream(path)){size+=bytes.length;if(size>limit)throw Error('Artifact limit');h.update(bytes);}
 const after=await stat(path);
 if(size!==before.size||after.ino!==before.ino||after.size!==before.size||after.mtimeMs!==before.mtimeMs||after.ctimeMs!==before.ctimeMs)throw Error('Artifact changed');
 return h.digest('hex');
}
/** Observe operator-installed Java launcher, module image and JVM, plus the
 * trusted source launcher helper. This is a local pin, not independent custody.
 */
export async function registerJavaBindingToolchain({binary='/usr/bin/java',signal}={}){
 if(typeof binary!=='string'||!binary.startsWith('/')||binary.includes('\0')||binary.split('/').includes('..'))throw Error('Invalid Java launcher');
 const launcher=await realpath(binary);
 if(!(launcher.startsWith('/usr/lib/jvm/')||launcher.startsWith('/opt/hostedtoolcache/Java_'))||!launcher.endsWith('/bin/java'))throw Error('Unregistered Java launcher');
 const root=dirname(dirname(launcher));
 const components=[{role:'launcher',path:launcher},{role:'modules',path:join(root,'lib','modules')},{role:'jvm',path:join(root,'lib','server','libjvm.so')},{role:'probe',path:helper}];
 for(const entry of components)entry.sha256=await digestFile(entry.path);
 const version=await runBoundedProcess({binary:launcher,args:['--version'],timeoutMs:5000,outputLimit:4000,signal});
 if(!completed(version))throw Error('Java version unavailable');
 const enrollment={schemaVersion:1,version:version.output.split('\n')[0],components};
 return {...enrollment,toolchainSha256:hash(JSON.stringify(enrollment))};
}
function parseBindings(output,source){
 const lines=output.trimEnd().split('\n');
 if(lines.shift()!=='BINDINGS'||!lines.length||lines.length>128)throw Error('Invalid binding inventory');
 const methods=[],variables=[],calls=[];
 const number=text=>{if(!/^(0|[1-9][0-9]{0,4})$/.test(text))throw Error('Invalid source position');return Number(text);};
 const name=text=>{if(!/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(text))throw Error('Invalid identifier');return text;};
 const type=text=>{if(!/^(int|long)$/.test(text))throw Error('Unsupported scalar type');return text;};
 const signature=text=>{if(!/^\((?:int|long)\)(?:int|long)$/.test(text))throw Error('Unsupported method signature');return text;};
 for(const line of lines){
  const [kind,a,b,...rest]=line.split('\t'),startByte=number(a),endByte=number(b);
  if(startByte>=endByte||endByte>source.length)throw Error('Invalid source range');
  if(kind==='METHOD'&&rest.length===2)methods.push({startByte,endByte,name:name(rest[0]),signature:signature(rest[1])});
  else if(kind==='VARIABLE'&&rest.length===4&&['PARAMETER','LOCAL_VARIABLE'].includes(rest[1]))variables.push({startByte,endByte,methodStartByte:number(rest[0]),kind:rest[1],name:name(rest[2]),type:type(rest[3])});
  else if(kind==='CALL'&&rest.length===5)calls.push({startByte,endByte,callerStartByte:number(rest[0]),targetStartByte:number(rest[1]),name:name(rest[2]),signature:signature(rest[3]),resultType:type(rest[4])});
  else throw Error('Unsupported binding record');
 }
 const byStart=new Map(methods.map(m=>[m.startByte,m]));
 if(methods.length!==3||byStart.size!==methods.length||calls.length!==1||variables.length!==4)throw Error('Unexpected fixture inventory');
 const contained=(entry,owner)=>owner&&entry.startByte>=owner.startByte&&entry.endByte<=owner.endByte;
 for(const v of variables)if(!contained(v,byStart.get(v.methodStartByte))||!source.slice(v.startByte,v.endByte).includes(v.name))throw Error('Unbound variable');
 for(const c of calls){
  const target=byStart.get(c.targetStartByte);
  if(!contained(c,byStart.get(c.callerStartByte))||!target||target.name!==c.name||target.signature!==c.signature||c.signature.split(')')[1]!==c.resultType||!source.slice(c.startByte,c.endByte).startsWith(c.name+'('))throw Error('Unbound invocation');
 }
 const order=(a,b)=>a.startByte-b.startByte;
 return {methods:methods.sort(order),variables:variables.sort(order),calls:calls.sort(order)};
}
export async function observeRegisteredJavaBindings(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||!Object.hasOwn(fixtures,input.fixtureId)||
  typeof input.revisionSha256!=='string'||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.revisionSha256)||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {fixtureId,revisionSha256,expectedToolchainSha256,signal,binary}=input;
 if(signal?.aborted)return blocked('CANCELLED');
 let enrolled;try{enrolled=await registerJavaBindingToolchain({binary,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(enrolled.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 if(signal?.aborted)return blocked('CANCELLED');
 const source=fixtures[fixtureId],probe=await readFile(helper);
 if(hash(probe)!==enrolled.components.find(c=>c.role==='probe').sha256)return blocked('PROBE_CHANGED');
 const args=['-Xmx128m','-XX:ActiveProcessorCount=2','JavaBindingProbe.java','Fixture.java'];
 const scope={revisionSha256,sourceSha256:hash(source),toolchainSha256:enrolled.toolchainSha256,configurationSha256:hash(JSON.stringify({args,sourceLevel:17,processors:false,generate:false}))};
 const directory=await mkdtemp(join(tmpdir(),'testlab-java-bindings-'));let invoked=false;
 try{
  await writeFile(join(directory,'JavaBindingProbe.java'),probe,{mode:0o600,flag:'wx'});
  await writeFile(join(directory,'Fixture.java'),source,{mode:0o600,flag:'wx'});
  if(signal?.aborted)return blocked('CANCELLED');
  invoked=true;
  const r=await runBoundedProcess({binary:enrolled.components[0].path,args,cwd:directory,timeoutMs:20000,outputLimit:16000,signal});
  if(!completed(r))return blocked('COMPILER_OBSERVATION_UNCONFIRMED',true);
  if(signal?.aborted)return blocked('CANCELLED',true);
  if(await digestFile(join(directory,'Fixture.java'),65536)!==scope.sourceSha256||
     await digestFile(join(directory,'JavaBindingProbe.java'),65536)!==hash(probe))return blocked('SOURCE_OR_PROBE_CHANGED',true);
  if((await registerJavaBindingToolchain({binary,signal})).toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_CHANGED',true);
  if(r.output.trim()==='REJECTED')return {status:'COMPILER_REJECTED',scope,compilerInvoked:true,executed:false,productionReady:false,deploymentAuthorized:false};
  const bindings=parseBindings(r.output,source);
  return {status:'BINDINGS_OBSERVED',fixtureId,scope,bindings,bindingsSha256:hash(JSON.stringify(bindings)),compilerInvoked:true,executed:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF',limitations:['Registered ASCII static scalar fixture only','Declaration and invocation spans, not universal Java binding or runtime dispatch','Local Java toolchain and probe pins, not independent host custody']};
 }catch{return blocked('BINDING_EVIDENCE_UNCONFIRMED',invoked);}
 finally{await rm(directory,{recursive:true,force:true});}
}
