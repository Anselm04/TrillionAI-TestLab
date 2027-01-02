import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,readdir,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname,isAbsolute,join} from 'node:path';
import {createRequire} from 'node:module';
import {observeFixedProtobufFieldFlow} from './protobuf-wire-dataflow.js';
import {runBoundedProcess} from './bounded-process.js';
const require=createRequire(import.meta.url),protobuf=require('protobufjs');
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const flags={executedCustomerSource:false,externalServiceCalled:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,executed:false,...flags});
const fixtures={
 compatible:{value:{id:7,name:'ann',active:true,tags:['x','y'],delta:7},wire:'08071203616e6e18012201782201792807'},
 alternate:{value:{id:300,name:'bob',active:true,tags:['z'],delta:11},wire:'08ac021203626f62180122017a280b'},
 'schema-drift':{value:{id:7,name:'ann',active:true,tags:['x','y'],delta:7},wire:'08071203616e6e18012201782201792807'},
 'wrong-oracle':{value:{id:7,name:'ann',active:true,tags:['x','y'],delta:7},wire:'08071203616e6e18012201782201792808'},
 'invalid-wire':{wire:'80'},
};
const schema=type=>`syntax = "proto3";
package lab;
option java_outer_classname = "AccountWire";
message Account { uint32 id = 1; string name = 2; bool active = 3; repeated string tags = 4; ${type} delta = 5; }
`;
async function pin(path,max=512*1024*1024,allowEmpty=false){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Unregistered artifact');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<(allowEmpty?0:1)||before.size>max)throw Error('Artifact budget');
 let size=0;const h=createHash('sha256');for await(const bytes of createReadStream(resolved)){size+=bytes.length;if(size>max)throw Error('Artifact budget');h.update(bytes);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
function run(binary,args,cwd,signal){
 const lib=process.env.TESTLAB_PROTO_NATIVE_LIB_DIR;
 if(lib!==undefined&&(!isAbsolute(lib)||lib.includes(':')))throw Error('Registered protobuf library directory required');
 return runBoundedProcess({binary:'/usr/bin/env',args:['HOME='+cwd,...(lib?['LD_LIBRARY_PATH='+lib]:[]),binary,...args],cwd,signal,timeoutMs:60000,outputLimit:65536});
}
async function packageTree(root){
 const paths=[];async function walk(path){for(const e of await readdir(path,{withFileTypes:true})){
  if(e.name==='__pycache__')continue;const f=join(path,e.name);
  if(e.isDirectory())await walk(f);else if(e.isFile()&&e.name.endsWith('.py'))paths.push(f);
 }};
 await walk(root);if(!paths.length||paths.length>256)throw Error('Protobuf Python package budget');
 return Promise.all(paths.sort().map(p=>pin(p,2*1024*1024,true)));
}
export async function registerProtobufCrossRuntimeToolchain({signal}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Native protobuf toolchain required');
 const protoc=await pin(process.env.TESTLAB_PROTOC_BIN??'/usr/bin/protoc'),python=await pin(process.env.TESTLAB_PROTO_PYTHON_BIN??'/usr/bin/python3'),
 java=await pin(process.env.TESTLAB_JAVA_BIN??'/usr/bin/java'),jdk=dirname(dirname(java.path)),javac=await pin(join(jdk,'bin/javac')),
 jar=await pin(process.env.TESTLAB_PROTO_JAVA_JAR??'/usr/share/java/protobuf.jar');
 const pyRoot=process.env.TESTLAB_PROTO_PYTHON_DIR??'/usr/lib/python3/dist-packages';
 if(!isAbsolute(pyRoot))throw Error('Python runtime package directory');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-proto-cross-enroll-'));
 try{
  const q=await run(protoc.path,['--version'],cwd,signal),j=await run(javac.path,['-version'],cwd,signal);
  const py=await run(python.path,['-I','-S','-B','-c','import sys;sys.path.insert(0,sys.argv[1]);import google.protobuf as p;from google.protobuf.internal import api_implementation as a;print(sys.version.split()[0]);print(p.__version__);print(p.__file__);print(a.Type());print(getattr(a._c_module,"__file__","none"))',pyRoot],cwd,signal);
  if(!good(q)||!/^libprotoc 3\.21\.\d+/.test(q.output)||!good(j)||!/^javac (17|21|25)\./.test(j.output)||!good(py))throw Error('Native protobuf tools unavailable');
  const [pyVersion,version,pyFile,backend,extension]=py.output.trim().split('\n');
  if(!/^4\.21\.\d+$/.test(version)||!isAbsolute(pyFile)||!['python','cpp','upb'].includes(backend))throw Error('Unregistered Python protobuf runtime');
  const packages=await packageTree(dirname(pyFile)),components=[await pin(join(jdk,'lib/modules')),await pin(join(jdk,'lib/server/libjvm.so'))];
  if(extension!=='none'){const ext=await pin(extension);components.push(ext);}
  for(const binary of [protoc,...(extension!=='none'?[components.at(-1)]:[])]){
   const linked=await run('/usr/bin/ldd',[binary.path],cwd,signal);if(!good(linked)||linked.output.includes('not found'))throw Error('Protobuf linked closure unavailable');
   for(const line of linked.output.split('\n')){const m=/(?:=>\s*)?(\/[^\s]+)\s+\(0x[0-9a-f]+\)/i.exec(line);if(m){const item=await pin(m[1]);if(!components.some(p=>p.path===item.path))components.push(item);}}
  }
  if(require('protobufjs/package.json').version!=='8.8.1')throw Error('Node protobufjs mismatch');
  const node={version:process.version,entry:await pin(require.resolve('protobufjs')),lockSha256:hash(await readFile(new URL('../package-lock.json',import.meta.url)))};
  const body={schemaVersion:1,protoc,python,java,javac,jar,pyRoot,pyVersion,pythonProtobufVersion:version,pythonBackend:backend,protocVersion:q.output.trim(),javaVersion:j.output.trim(),packages,components,node,libraryDir:process.env.TESTLAB_PROTO_NATIVE_LIB_DIR??null};
  return {...body,toolchainSha256:hash(JSON.stringify(body))};
 }finally{await rm(cwd,{recursive:true,force:true});}
}
const pyWorker=`import sys,os
sys.path.insert(0,sys.argv[1]);sys.path.insert(0,os.getcwd())
import fixture_pb2
from google.protobuf.message import DecodeError
def decode(path):
    m=fixture_pb2.Account()
    m.ParseFromString(open(path,'rb').read())
    return f"{m.id}|{m.name}|{int(m.active)}|{','.join(m.tags)}|{m.delta}"
if sys.argv[2]=='invalid-wire':
    try: decode('node.wire');print('MALFORMED_ACCEPTED')
    except DecodeError: print('MALFORMED_REJECTED')
else:
    print('NODE:'+decode('node.wire'))
    print('ORACLE:'+decode('oracle.wire'))
    if sys.argv[2]=='alternate': m=fixture_pb2.Account(id=300,name='bob',active=True,tags=['z'],delta=11)
    else: m=fixture_pb2.Account(id=7,name='ann',active=True,tags=['x','y'],delta=7)
    open('python.wire','wb').write(m.SerializeToString(deterministic=True))
    if os.path.isfile('java.wire'): print('JAVA:'+decode('java.wire'))
`;
const javaWorker=`import java.nio.file.*;
import lab.AccountWire;
import com.google.protobuf.InvalidProtocolBufferException;
public final class Fixture {
 static String decode(String path) throws Exception {
  var m=AccountWire.Account.parseFrom(Files.readAllBytes(Path.of(path)));
  return m.getId()+"|"+m.getName()+"|"+(m.getActive()?1:0)+"|"+String.join(",",m.getTagsList())+"|"+m.getDelta();
 }
 public static void main(String[] args)throws Exception{
  if(args[0].equals("invalid-wire")){
   try{decode("node.wire");System.out.println("MALFORMED_ACCEPTED");}catch(InvalidProtocolBufferException e){System.out.println("MALFORMED_REJECTED");}
   return;
  }
  System.out.println("NODE:"+decode("node.wire"));
  System.out.println("ORACLE:"+decode("oracle.wire"));
  System.out.println("PYTHON:"+decode("python.wire"));
  var b=AccountWire.Account.newBuilder();
  if(args[0].equals("alternate"))b.setId(300).setName("bob").setActive(true).addTags("z").setDelta(11);
  else b.setId(7).setName("ann").setActive(true).addTags("x").addTags("y").setDelta(7);
  Files.write(Path.of("java.wire"),b.build().toByteArray());
 }
}
`;
const canonical=value=>({id:value.id,name:value.name,active:value.active,tags:value.tags,delta:value.delta});
const textValue=value=>[value.id,value.name,value.active?1:0,value.tags.join(','),value.delta].join('|');
function readOutput(output,prefixes){
 const rows=output.trim().split('\n'),result={};if(rows.length!==prefixes.length)throw Error('Wire observation count');
 for(const [i,prefix] of prefixes.entries()){const row=rows[i],m=new RegExp('^'+prefix+':(\\d+\\|[A-Za-z]+\\|[01]\\|[A-Za-z,]+\\|-?\\d+)$').exec(row);if(!m)throw Error('Wire output shape');result[prefix]=m[1];}
 return result;
}
export async function observeProtobufCrossRuntime(input={}){
 if(!input||Object.keys(input).some(k=>!['fixtureId','revisionSha256','expectedToolchainSha256','signal'].includes(k))||!Object.hasOwn(fixtures,input.fixtureId)||
 typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {fixtureId,revisionSha256,expectedToolchainSha256,signal}=input,f=fixtures[fixtureId];let tool;
 try{tool=await registerProtobufCrossRuntimeToolchain({signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const nativeSchema=schema(fixtureId==='schema-drift'?'sint32':'int32'),nodeSchema=schema('int32'),cwd=await mkdtemp(join(tmpdir(),'testlab-proto-cross-'));
 const protoArgs=['--proto_path=.','--python_out=.','--java_out=.','fixture.proto'],javacArgs=['-cp',tool.jar.path,'-d','.','lab/AccountWire.java','Fixture.java'];
 const javaArgs=['-cp','.:'+tool.jar.path,'Fixture',fixtureId],pyArgs=['-I','-S','-B','fixture.py',tool.pyRoot,fixtureId];
 const scope={fixtureId,revisionSha256,sourceSha256:hash(JSON.stringify([nodeSchema,nativeSchema,pyWorker,javaWorker])),toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify({protoArgs,javacArgs,javaArgs,pyArgs})),oracleSha256:hash(JSON.stringify(f))};
 try{
  await writeFile(join(cwd,'fixture.proto'),nativeSchema,{mode:0o600,flag:'wx'});await writeFile(join(cwd,'fixture.py'),pyWorker,{mode:0o600,flag:'wx'});await writeFile(join(cwd,'Fixture.java'),javaWorker,{mode:0o600,flag:'wx'});
  if(!good(await run(tool.protoc.path,protoArgs,cwd,signal)))return blocked('PROTOC_GENERATION_UNCONFIRMED');
  const generated=await Promise.all(['fixture_pb2.py','lab/AccountWire.java'].map(async p=>({path:p,sha256:await digestFile(join(cwd,p))})));
  if(!good(await run(tool.javac.path,javacArgs,cwd,signal)))return blocked('JAVA_GENERATED_COMPILE_UNCONFIRMED');
  const type=protobuf.parse(nodeSchema,{keepCase:true}).root.lookupType('lab.Account');
  const decode=bytes=>canonical(type.toObject(type.decode(bytes),{defaults:true,arrays:true}));
  const encode=value=>Buffer.from(type.encode(type.create(value)).finish());
  const wire=fixtureId==='invalid-wire'?Buffer.from(f.wire,'hex'):encode(f.value);
  await writeFile(join(cwd,'node.wire'),wire,{mode:0o600,flag:'wx'});await writeFile(join(cwd,'oracle.wire'),Buffer.from(f.wire,'hex'),{mode:0o600,flag:'wx'});
  const p1=await run(tool.python.path,pyArgs,cwd,signal),j=await run(tool.java.path,javaArgs,cwd,signal);
  if(!good(p1)||!good(j)||signal?.aborted)return blocked('NATIVE_WIRE_UNCONFIRMED');
  const unchanged=async()=>hash(await readFile(join(cwd,'fixture.proto')))===hash(nativeSchema)&&hash(await readFile(join(cwd,'fixture.py')))===hash(pyWorker)&&hash(await readFile(join(cwd,'Fixture.java')))===hash(javaWorker)&&
   (await Promise.all(generated.map(async p=>await digestFile(join(cwd,p.path))===p.sha256))).every(Boolean)&&(await registerProtobufCrossRuntimeToolchain({signal})).toolchainSha256===expectedToolchainSha256;
  if(fixtureId==='invalid-wire'){
   let nodeRejected=false;try{decode(wire);}catch{nodeRejected=true;}
   if(!await unchanged())return blocked('EVIDENCE_CHANGED');
   const observation={nodeRejected,pythonRejected:p1.output.trim()==='MALFORMED_REJECTED',javaRejected:j.output.trim()==='MALFORMED_REJECTED',fieldFlowRejected:observeFixedProtobufFieldFlow(wire).status==='FIELD_FLOW_REJECTED'};
   return {status:Object.values(observation).every(Boolean)?'MALFORMED_WIRE_REJECTED':'MALFORMED_WIRE_ACCEPTED',scope,generated,observation,executed:true,...flags};
  }
  const pythonWire=await readFile(join(cwd,'python.wire')),javaWire=await readFile(join(cwd,'java.wire'));
  const p2=await run(tool.python.path,pyArgs,cwd,signal);
  if(!good(p2)||!await unchanged()||hash(pythonWire)!==hash(await readFile(join(cwd,'python.wire'))))return blocked('EVIDENCE_CHANGED');
  const python=readOutput(p2.output,['NODE','ORACLE','JAVA']),first=readOutput(p1.output,['NODE','ORACLE']),java=readOutput(j.output,['NODE','ORACLE','PYTHON']);
  if(python.NODE!==first.NODE||python.ORACLE!==first.ORACLE)return blocked('PYTHON_REPLAY_MISMATCH');
  const fieldFlows={node:observeFixedProtobufFieldFlow(wire),python:observeFixedProtobufFieldFlow(pythonWire),java:observeFixedProtobufFieldFlow(javaWire),oracle:observeFixedProtobufFieldFlow(Buffer.from(f.wire,'hex'))};
  if(Object.values(fieldFlows).some(v=>v.status!=='FIELD_FLOW_OBSERVED'))return blocked('FIELD_FLOW_UNCONFIRMED');
  const observed={node:decode(wire),nodeFromPython:decode(pythonWire),nodeFromJava:decode(javaWire),python,java,fieldFlows};
  const expected=textValue(f.value),matched=[wire,pythonWire,javaWire].every(b=>b.toString('hex')===f.wire)&&
   [observed.node,observed.nodeFromPython,observed.nodeFromJava].every(v=>JSON.stringify(v)===JSON.stringify(f.value))&&
   [...Object.values(python),...Object.values(java)].every(v=>v===expected)&&[fieldFlows.node,fieldFlows.python,fieldFlows.java].every(flow=>JSON.stringify(flow)===JSON.stringify(fieldFlows.oracle));
  return {status:matched?'CROSS_RUNTIME_WIRE_MATCHED':'CROSS_RUNTIME_WIRE_MISMATCH',scope,generated,observation:observed,
   wires:{node:hash(wire),python:hash(pythonWire),java:hash(javaWire),oracle:hash(Buffer.from(f.wire,'hex'))},executed:true,...flags,
   limitations:['Fixed native protoc-generated Python/Java implementations and protobufjs cross-encoding/decoding; known independent byte/value oracle','No arbitrary submitted service, all schema evolution, unknown-field policy, network call or production guarantee']};
 }catch{return blocked('WIRE_OBSERVATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
async function digestFile(path){const bytes=await readFile(path);if(bytes.length<1||bytes.length>2*1024*1024)throw Error('Generated source budget');return hash(bytes);}
