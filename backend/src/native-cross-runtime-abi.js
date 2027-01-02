import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,readdir,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname,isAbsolute,join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
import {registerNativeInterfaceToolchain} from './native-object-replay.js';
import {registerCSharpSemanticToolchain} from './csharp-closed-semantics.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=(reason,executionAttempted=false)=>({status:'BLOCKED',reason,executionAttempted,executed:false,...flags});
const languages=new Set(['python','dart','csharp']);
const fixtures=new Set(['compatible','field-order-drift','field-width-drift','missing-export','wrong-oracle']);
const keys=new Set(['language','fixtureId','revisionSha256','expectedToolchainSha256','signal']);
const expectedC=[12,4,0,1,4,4,8,2],expectedFields=[19,287454020,21862],expectedValue=21949;
async function pin(path,max=512*1024*1024){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Enrolled artifact path');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>max)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const bytes of createReadStream(resolved)){size+=bytes.length;if(size>max)throw Error('Artifact budget');h.update(bytes);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');return {path:resolved,sha256:h.digest('hex')};
}
function run(binary,args,cwd,signal,timeoutMs=30000){return runBoundedProcess({binary:'/usr/bin/env',args:['HOME='+cwd,'DOTNET_CLI_TELEMETRY_OPTOUT=1','DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1','DOTNET_NOLOGO=1','DOTNET_MULTILEVEL_LOOKUP=0','DOTNET_CLI_HOME='+cwd,'DART_SUPPRESS_ANALYTICS=1',binary,...args],cwd,signal,timeoutMs,outputLimit:65536});}
export async function registerNativeCrossRuntimeAbiToolchain({language,signal}={}){
 if(!languages.has(language)||process.platform!=='linux'||process.arch!=='x64'||signal?.aborted)throw Error('Native ABI platform');
 const native=await registerNativeInterfaceToolchain({signal});
 if(native.target!=='x86_64-linux-gnu')throw Error('Native ABI target');
 const nm=await pin('/usr/bin/nm'),cwd=await mkdtemp(join(tmpdir(),'testlab-cross-abi-enroll-'));
 try{
  let runtime;
  if(language==='python'){
   const binary=await pin(process.env.TESTLAB_PYTHON_FFI_BIN??'/usr/bin/python3');
   const q=await run(binary.path,['-I','-S','-c','import ctypes,_ctypes,sys;print(sys.version.split()[0]);print(ctypes.__file__);print(_ctypes.__file__)'],cwd,signal);
   if(!good(q))throw Error('Native ctypes unavailable');
   const [version,ctypes,extension]=q.output.trim().split('\n');if(!/^3\.(?:11|12|13|14)\.\d+$/.test(version))throw Error('Unsupported Python');
   const components=[await pin(ctypes),await pin(extension)];
   const ldd=await run('/usr/bin/ldd',[components[1].path],cwd,signal);
   const ffi=/libffi[^\s]*\s+=>\s+(\/[^\s]+)/.exec(ldd.output)?.[1];
   if(!good(ldd)||!ffi)throw Error('Native libffi pin unavailable');components.push(await pin(ffi));
   runtime={binary,version,components};
  }else if(language==='dart'){
   const binary=await pin(process.env.TESTLAB_DART_BIN),root=dirname(dirname(binary.path));
   const q=await run(binary.path,['--version'],cwd,signal);if(!good(q)||!/^Dart SDK version: 3\./.test(q.output))throw Error('Unsupported Dart');
   const dir=join(root,'lib','ffi'),files=(await readdir(dir)).filter(x=>x.endsWith('.dart')).sort();
   if(!files.length||files.length>64)throw Error('Native FFI library inventory');
   const components=[await pin(join(root,'lib','_internal','vm_platform_strong.dill'))];for(const file of files)components.push(await pin(join(dir,file)));
   runtime={binary,version:q.output.trim(),components};
  }else{
   const semantic=await registerCSharpSemanticToolchain({signal}),binary=semantic.binary,root=dirname(binary.path);
   const versions=(await readdir(join(root,'shared','Microsoft.NETCore.App'))).filter(x=>/^8\.0\.\d+$/.test(x)).sort();
   const version=semantic.referencePack;if(!versions.includes(version))throw Error('Matching .NET native runtime required');
   const refs=join(root,'packs','Microsoft.NETCore.App.Ref',semantic.referencePack,'ref','net8.0');
   const names=(await readdir(refs)).filter(x=>x.endsWith('.dll')).sort();if(!names.length||names.length>200)throw Error('Reference inventory');
   const components=[await pin(join(root,'sdk',semantic.sdk,'Roslyn','bincore','csc.dll')),
    await pin(join(root,'shared','Microsoft.NETCore.App',version,'libcoreclr.so')),
    await pin(join(root,'shared','Microsoft.NETCore.App',version,'System.Private.CoreLib.dll')),
    await pin(join(root,'shared','Microsoft.NETCore.App',version,'System.Runtime.InteropServices.dll'))];
   const references=[];for(const name of names)references.push(await pin(join(refs,name)));
   runtime={binary,version,compiler:components[0],components,references,semantic};
  }
  const identity={schemaVersion:1,language,native,nm,runtime};return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
 }finally{await rm(cwd,{recursive:true,force:true});}
}
function cSource(missing){return `typedef struct { unsigned char tag; unsigned int count; unsigned short delta; } Packet;
#define FIELD_SIZE(n) sizeof(((Packet*)0)->n)
static const Packet packet = { 19, 0x11223344u, 0x5566u };
unsigned int testlab_layout(unsigned int index) {
 static const unsigned int layout[] = { sizeof(Packet), _Alignof(Packet),
 __builtin_offsetof(Packet,tag), FIELD_SIZE(tag), __builtin_offsetof(Packet,count), FIELD_SIZE(count),
 __builtin_offsetof(Packet,delta), FIELD_SIZE(delta) };
 return index < 8 ? layout[index] : 0;
}
const Packet *testlab_packet(void) { return &packet; }
unsigned int ${missing?'testlab_other':'testlab_value'}(Packet p) { return p.tag + (p.count & 255u) + p.delta; }
`;}
function fieldDefinitions(id){return id==='field-order-drift'?[['delta','u16'],['count','u32'],['tag','u8']]:id==='field-width-drift'?[['tag','u16'],['count','u32'],['delta','u16']]:[['tag','u8'],['count','u32'],['delta','u16']];}
function pythonSource(fields){const map={u8:'c_uint8',u16:'c_uint16',u32:'c_uint32'};
 return `import ctypes as c
class Packet(c.Structure):
    _fields_ = [${fields.map(([n,t])=>"('"+n+"', c."+map[t]+")").join(', ')}]
lib = c.CDLL('./fixture.so')
layout = lib.testlab_layout
layout.argtypes=[c.c_uint32]
layout.restype=c.c_uint32
native=[layout(i) for i in range(8)]
print('C_LAYOUT:'+','.join(map(str,native)))
width=dict(Packet._fields_)
consumer=[c.sizeof(Packet),c.alignment(Packet)]
for name in ('tag','count','delta'):
    consumer.extend([getattr(Packet,name).offset,c.sizeof(width[name])])
print('CONSUMER:'+','.join(map(str,consumer)))
if consumer!=native:
    print('STATE:LAYOUT_MISMATCH')
    raise SystemExit(0)
packet=lib.testlab_packet
packet.argtypes=[]
packet.restype=c.POINTER(Packet)
p=packet().contents
print('FIELDS:'+','.join(map(str,[p.tag,p.count,p.delta])))
value=lib.testlab_value
value.argtypes=[Packet]
value.restype=c.c_uint32
print('RESULT:'+str(value(p)))
print('STATE:ABI_OBSERVED')
`;}
function dartSource(fields){
 const map={u8:'Uint8',u16:'Uint16',u32:'Uint32'},width=Object.fromEntries(fields);
 return `import 'dart:ffi';
final class Packet extends Struct {
${fields.map(([n,t])=>'  @'+map[t]+'() external int '+n+';').join('\n')}
}
void main() {
 final lib=DynamicLibrary.open('./fixture.so');
 final layout=lib.lookupFunction<Uint32 Function(Uint32),int Function(int)>('testlab_layout');
 final native=List.generate(8,layout);
 print('C_LAYOUT:\${native.join(",")}');
 final widths=[sizeOf<${map[width.tag]}>(), sizeOf<${map[width.count]}>(),sizeOf<${map[width.delta]}>()];
 final consumer=[sizeOf<Packet>(),...widths];
 print('CONSUMER:\${consumer.join(",")}');
 if(consumer[0]!=native[0]||widths[0]!=native[3]||widths[1]!=native[5]||widths[2]!=native[7]) {
  print('STATE:LAYOUT_MISMATCH');return;
 }
 final packet=lib.lookupFunction<Pointer<Packet> Function(),Pointer<Packet> Function()>('testlab_packet');
 final p=packet().ref;
 final observed=[p.tag,p.count,p.delta];
 print('FIELDS:\${observed.join(",")}');
 if(observed[0]!=19||observed[1]!=287454020||observed[2]!=21862){print('STATE:LAYOUT_MISMATCH');return;}
 final value=lib.lookupFunction<Uint32 Function(Packet),int Function(Packet)>('testlab_value');
 print('RESULT:\${value(p)}');
 print('STATE:ABI_OBSERVED');
}
`;}
function csharpSource(fields){
 const map={u8:'byte',u16:'ushort',u32:'uint'};
 return `using System;
using System.IO;
using System.Runtime.InteropServices;
[StructLayout(LayoutKind.Sequential)] struct Packet {
${fields.map(([n,t])=>' public '+map[t]+' '+n+';').join('\n')}
}
[StructLayout(LayoutKind.Sequential)] struct AlignmentProbe { public byte pad; public Packet p; }
class Program {
 [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint Layout(uint i);
 [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate IntPtr GetPacket();
 [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint Value(Packet p);
 static int Main() {
  var lib=NativeLibrary.Load(Path.GetFullPath("fixture.so"));
  try {
   var layout=Marshal.GetDelegateForFunctionPointer<Layout>(NativeLibrary.GetExport(lib,"testlab_layout"));
   int[] native=new int[8];for(uint i=0;i<8;i++)native[i]=(int)layout(i);
   Console.WriteLine("C_LAYOUT:"+string.Join(",",native));
   int[] consumer={Marshal.SizeOf<Packet>(),(int)Marshal.OffsetOf<AlignmentProbe>("p"),
    (int)Marshal.OffsetOf<Packet>("tag"),Marshal.SizeOf<${map[Object.fromEntries(fields).tag]}>(),
    (int)Marshal.OffsetOf<Packet>("count"),Marshal.SizeOf<${map[Object.fromEntries(fields).count]}>(),
    (int)Marshal.OffsetOf<Packet>("delta"),Marshal.SizeOf<${map[Object.fromEntries(fields).delta]}>()};
   Console.WriteLine("CONSUMER:"+string.Join(",",consumer));
   for(int i=0;i<8;i++)if(consumer[i]!=native[i]){Console.WriteLine("STATE:LAYOUT_MISMATCH");return 0;}
   var get=Marshal.GetDelegateForFunctionPointer<GetPacket>(NativeLibrary.GetExport(lib,"testlab_packet"));
   var p=Marshal.PtrToStructure<Packet>(get());
   Console.WriteLine("FIELDS:"+p.tag+","+p.count+","+p.delta);
   var value=Marshal.GetDelegateForFunctionPointer<Value>(NativeLibrary.GetExport(lib,"testlab_value"));
   Console.WriteLine("RESULT:"+value(p));Console.WriteLine("STATE:ABI_OBSERVED");
   return 0;
  } finally {NativeLibrary.Free(lib);}
 }
}
`;
}
function parse(output,language,id){
 const rows=output.trim().split('\n'),read=(prefix,n)=>{const m=new RegExp('^'+prefix+':([0-9]+(?:,[0-9]+){'+(n-1)+'})$').exec(rows.shift()??'');if(!m)throw Error('Unexpected ABI evidence');return m[1].split(',').map(Number);};
 const cLayout=read('C_LAYOUT',8),consumer=read('CONSUMER',language==='dart'?4:8);
 if(JSON.stringify(cLayout)!==JSON.stringify(expectedC))throw Error('C target ABI mismatch');
 let fields=null,observed=null,state;
 if(rows[0]?.startsWith('FIELDS:'))fields=read('FIELDS',3);
 if(rows[0]?.startsWith('RESULT:'))observed=read('RESULT',1)[0];
 const match=/^STATE:(LAYOUT_MISMATCH|ABI_OBSERVED)$/.exec(rows.shift()??'');if(!match||rows.length)throw Error('Malformed ABI status');state=match[1];
 if(state==='LAYOUT_MISMATCH'){
  const expectedConsumer=language==='dart'?[cLayout[0],cLayout[3],cLayout[5],cLayout[7]]:cLayout;
  if(observed!==null||!['field-order-drift','field-width-drift'].includes(id)||(JSON.stringify(consumer)===JSON.stringify(expectedConsumer)&&(!fields||JSON.stringify(fields)===JSON.stringify(expectedFields))))throw Error('Inconsistent mismatch');
  return {status:'ABI_LAYOUT_MISMATCH',cLayout,consumerLayout:consumer,fields,observed:null,invokedByValue:false};
 }
 if(!fields||JSON.stringify(fields)!==JSON.stringify(expectedFields)||observed===null||!Number.isSafeInteger(observed)||
    JSON.stringify(consumer)!==JSON.stringify(language==='dart'?[cLayout[0],cLayout[3],cLayout[5],cLayout[7]]:cLayout)||['field-order-drift','field-width-drift'].includes(id))throw Error('Unconfirmed ABI');
 const expected=id==='wrong-oracle'?expectedValue+1:expectedValue;
 return {status:observed===expected?'ABI_FIXTURE_MATCHED':'ABI_FIXTURE_MISMATCHED',cLayout,consumerLayout:consumer,fields,expected,observed,invokedByValue:true};
}
export async function observeNativeCrossRuntimeAbi(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||!languages.has(input.language)||!fixtures.has(input.fixtureId)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {language,fixtureId,revisionSha256,expectedToolchainSha256,signal}=input;let pin;
 try{pin=await registerNativeCrossRuntimeAbiToolchain({language,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(pin.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const fields=fieldDefinitions(fixtureId),c=cSource(fixtureId==='missing-export'),consumer=language==='python'?pythonSource(fields):language==='dart'?dartSource(fields):csharpSource(fields);
 const path=language==='python'?'fixture.py':language==='dart'?'fixture.dart':'Fixture.cs',cwd=await mkdtemp(join(tmpdir(),'testlab-cross-runtime-abi-'));
 const cc=['-shared','-fPIC','-nostdlib','-fno-stack-protector','-fno-ident','-Wall','-Wextra','-Werror','-Wl,--build-id=none','-Wl,-z,noexecstack','-Wl,--no-undefined','-o','fixture.so','fixture.c'];
 const runtimeConfig=language==='csharp'?JSON.stringify({runtimeOptions:{tfm:'net8.0',framework:{name:'Microsoft.NETCore.App',version:pin.runtime.version},rollForward:'Disable'}}):null;
 const managedCompile=language==='csharp'?['exec',pin.runtime.compiler.path,'-nologo','-nostdlib+','-deterministic+','-pathmap:<private>=/testlab/fixture','-target:exe','-out:Fixture.dll',...pin.runtime.references.map(x=>'-r:'+x.path),path]:null;
 const invoke=language==='python'?['-I','-S',path]:language==='dart'?[path]:['Fixture.dll'];
 const scope={language,fixtureId,revisionSha256,sourceSha256:hash(JSON.stringify([c,consumer])),toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify({cc,path,fields,runtimeConfig,managedCompile,invoke}))};
 let executionAttempted=false;
 try{
  await writeFile(join(cwd,'fixture.c'),c,{mode:0o600,flag:'wx'});await writeFile(join(cwd,path),consumer,{mode:0o600,flag:'wx'});
  const compiler=pin.native.compilers.find(p=>p.language==='c').components.find(p=>p.role==='driver');
  if(!good(await run(compiler.path,cc,cwd,signal)))return blocked('NATIVE_COMPILE_UNCONFIRMED');
  const library=await pinArtifact(join(cwd,'fixture.so'));
  const exports=await run(pin.nm.path,['-D','--defined-only','fixture.so'],cwd,signal);
  if(!good(exports))return blocked('NATIVE_EXPORT_UNCONFIRMED');
  const names=exports.output.trim().split('\n').map(l=>l.trim().split(/\s+/).at(-1)).sort();
  const expectedExports=['testlab_layout','testlab_packet',fixtureId==='missing-export'?'testlab_other':'testlab_value'].sort();
  if(JSON.stringify(names)!==JSON.stringify(expectedExports))return blocked('NATIVE_EXPORT_MISMATCH');
  const unchanged=async()=>hash(await readFile(join(cwd,'fixture.c')))===hash(c)&&hash(await readFile(join(cwd,path)))===hash(consumer)&&
   (await pinArtifact(join(cwd,'fixture.so')))===library&&(await registerNativeCrossRuntimeAbiToolchain({language,signal})).toolchainSha256===expectedToolchainSha256;
  if(fixtureId==='missing-export'){
   if(!await unchanged())return blocked('EVIDENCE_CHANGED');
   return {status:'ABI_MISSING_EXPORT',scope,librarySha256:library,exports:names,executionAttempted:false,executed:false,invokedByValue:false,...flags};
  }
  let consumerArtifactSha256=null;
  if(language==='csharp'){
   await writeFile(join(cwd,'Fixture.runtimeconfig.json'),runtimeConfig,{mode:0o600,flag:'wx'});
   const compile=managedCompile.map(x=>x.replace('<private>',cwd));
   if(!good(await run(pin.runtime.binary.path,compile,cwd,signal,60000)))return blocked('MANAGED_COMPILE_UNCONFIRMED');
   consumerArtifactSha256=await pinArtifact(join(cwd,'Fixture.dll'));
  }
  if(signal?.aborted)return blocked('CANCELLED');
  executionAttempted=true;
  const observed=await run(pin.runtime.binary.path,invoke,cwd,signal,60000);
  if(!good(observed)||!await unchanged()||(consumerArtifactSha256!==null&&(await pinArtifact(join(cwd,'Fixture.dll'))!==consumerArtifactSha256||hash(await readFile(join(cwd,'Fixture.runtimeconfig.json')))!==hash(runtimeConfig))))return blocked('NATIVE_RUNTIME_UNCONFIRMED',true);
  const result=parse(observed.output,language,fixtureId);
  return {...result,scope,librarySha256:library,consumerArtifactSha256,exports:names,executionAttempted:true,executed:true,...flags,
   limitations:['Fixed repository-owned Linux x64 C shared-library aggregate only; no arbitrary customer FFI or universal ABI guarantee','Dart confirms native size, field widths and real field readback rather than separate consumer offsets/alignment; mismatched layout never invokes the by-value call']};
 }catch{return blocked('ABI_OBSERVATION_UNCONFIRMED',executionAttempted);}finally{await rm(cwd,{recursive:true,force:true});}
}
async function pinArtifact(path){const s=await lstat(path);if(!s.isFile()||s.nlink!==1||s.size<1||s.size>1024*1024)throw Error('Artifact budget');return hash(await readFile(path));}

// A fixed native handle table models one bounded resource, distinct from
// actual OS resources or customer memory. Managed-language bodies exercise
// real cross-runtime acquire/read/release and exceptional cleanup.
const leaseSource=`static unsigned generation, active, opened, closed, denied;
unsigned testlab_acquire(void) {
 if(active){denied++;return 0;} active=1;opened++;return ++generation;
}
int testlab_read(unsigned h) {
 if(!active||h!=generation){denied++;return -1;}return 42;
}
int testlab_release(unsigned h) {
 if(!active||h!=generation){denied++;return -1;}active=0;closed++;return 0;
}
unsigned testlab_stats(unsigned i){
 switch(i){case 0:return active;case 1:return opened;case 2:return closed;case 3:return denied;default:return 0;}
}
`;
const resourceIds=new Set(['cleanup','exception-cleanup','leaked-handle','stale-handle','wrong-oracle']);
const resourceExports=['testlab_acquire','testlab_read','testlab_release','testlab_stats'];
function pythonResourceSource(id){
 const setup=`import ctypes as c
lib=c.CDLL('./fixture.so')
acquire=lib.testlab_acquire; acquire.argtypes=[]; acquire.restype=c.c_uint32
read=lib.testlab_read; read.argtypes=[c.c_uint32]; read.restype=c.c_int32
release=lib.testlab_release; release.argtypes=[c.c_uint32]; release.restype=c.c_int32
stats=lib.testlab_stats; stats.argtypes=[c.c_uint32]; stats.restype=c.c_uint32
values=[]; caught=0
`;
 const body=id==='stale-handle'?`a=acquire()
values.append(read(a)); values.append(release(a))
b=acquire()
values.append(read(a)); values.append(release(a)); values.append(read(b)); values.append(release(b))
`:id==='leaked-handle'?`h=acquire();values.append(read(h))
`:id==='exception-cleanup'?`h=acquire()
try:
    try:
        values.append(read(h))
        raise ValueError('fixture')
    finally: values.append(release(h))
except ValueError: caught=1
`:`h=acquire()
try: values.append(read(h))
finally: values.append(release(h))
`;
 return setup+body+`print('VALUES:'+','.join(map(str,values)))
print('STATS:'+','.join(str(stats(i)) for i in range(4)))
print('CAUGHT:'+str(caught))
`;
}
function dartResourceSource(id){
 const setup=`import 'dart:ffi';
void main(){
 final lib=DynamicLibrary.open('./fixture.so');
 final acquire=lib.lookupFunction<Uint32 Function(),int Function()>('testlab_acquire');
 final read=lib.lookupFunction<Int32 Function(Uint32),int Function(int)>('testlab_read');
 final release=lib.lookupFunction<Int32 Function(Uint32),int Function(int)>('testlab_release');
 final stats=lib.lookupFunction<Uint32 Function(Uint32),int Function(int)>('testlab_stats');
 final values=<int>[];var caught=0;
`;
 const body=id==='stale-handle'?` final a=acquire();values.add(read(a));values.add(release(a));
 final b=acquire();values.add(read(a));values.add(release(a));values.add(read(b));values.add(release(b));
`:id==='leaked-handle'?` final h=acquire();values.add(read(h));
`:id==='exception-cleanup'?` final h=acquire();try{try{values.add(read(h));throw StateError('fixture');}finally{values.add(release(h));}}on StateError{caught=1;}
`:` final h=acquire();try{values.add(read(h));}finally{values.add(release(h));}
`;
 return setup+body+` print('VALUES:\${values.join(",")}');print('STATS:\${List.generate(4,stats).join(",")}');print('CAUGHT:$caught');
}
`;
}
function csharpResourceSource(id){
 const setup=`using System;
using System.IO;
using System.Collections.Generic;
using System.Runtime.InteropServices;
class Program {
 [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint Acquire();
 [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int Op(uint h);
 [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint Stats(uint i);
 static void Main(){
 var lib=NativeLibrary.Load(Path.GetFullPath("fixture.so"));
 try{
 var acquire=Marshal.GetDelegateForFunctionPointer<Acquire>(NativeLibrary.GetExport(lib,"testlab_acquire"));
 var read=Marshal.GetDelegateForFunctionPointer<Op>(NativeLibrary.GetExport(lib,"testlab_read"));
 var release=Marshal.GetDelegateForFunctionPointer<Op>(NativeLibrary.GetExport(lib,"testlab_release"));
 var stats=Marshal.GetDelegateForFunctionPointer<Stats>(NativeLibrary.GetExport(lib,"testlab_stats"));
 var values=new List<int>();int caught=0;
`;
 const body=id==='stale-handle'?` var a=acquire();values.Add(read(a));values.Add(release(a));
 var b=acquire();values.Add(read(a));values.Add(release(a));values.Add(read(b));values.Add(release(b));
`:id==='leaked-handle'?` var h=acquire();values.Add(read(h));
`:id==='exception-cleanup'?` var h=acquire();try{try{values.Add(read(h));throw new InvalidOperationException("fixture");}finally{values.Add(release(h));}}catch(InvalidOperationException){caught=1;}
`:` var h=acquire();try{values.Add(read(h));}finally{values.Add(release(h));}
`;
 return setup+body+` Console.WriteLine("VALUES:"+string.Join(",",values));Console.WriteLine("STATS:"+stats(0)+","+stats(1)+","+stats(2)+","+stats(3));Console.WriteLine("CAUGHT:"+caught);
 }finally{NativeLibrary.Free(lib);}
 }
}
`;
}
function resourceOracle(fixtureId){
 if(fixtureId==='stale-handle')return {values:[42,0,-1,-1,42,0],stats:[0,2,2,2],caught:0};
 if(fixtureId==='leaked-handle')return {values:[42],stats:[1,1,0,0],caught:0};
 return {values:[fixtureId==='wrong-oracle'?43:42,0],stats:[0,1,1,0],caught:fixtureId==='exception-cleanup'?1:0};
}
function parseResource(output){
 const rows=output.trim().split('\n');
 if(rows.length!==3)throw Error('Native resource output shape');
 const v=/^VALUES:(-?\d+(?:,-?\d+){0,5})$/.exec(rows[0]),s=/^STATS:(\d,\d,\d,\d)$/.exec(rows[1]),c=/^CAUGHT:([01])$/.exec(rows[2]);
 if(!v||!s||!c)throw Error('Native resource evidence invalid');
 return {values:v[1].split(',').map(Number),stats:s[1].split(',').map(Number),caught:Number(c[1])};
}
export async function observeNativeCrossRuntimeResources(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||!languages.has(input.language)||!resourceIds.has(input.fixtureId)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {language,fixtureId,revisionSha256,expectedToolchainSha256,signal}=input;let pin;
 try{pin=await registerNativeCrossRuntimeAbiToolchain({language,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(pin.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const consumer=language==='python'?pythonResourceSource(fixtureId):language==='dart'?dartResourceSource(fixtureId):csharpResourceSource(fixtureId);
 const path=language==='python'?'fixture.py':language==='dart'?'fixture.dart':'Fixture.cs',cwd=await mkdtemp(join(tmpdir(),'testlab-cross-runtime-resource-'));
 const cc=['-shared','-fPIC','-nostdlib','-fno-stack-protector','-fno-ident','-Wall','-Wextra','-Werror','-Wl,--build-id=none','-Wl,-z,noexecstack','-Wl,--no-undefined','-o','fixture.so','fixture.c'];
 const runtimeConfig=language==='csharp'?JSON.stringify({runtimeOptions:{tfm:'net8.0',framework:{name:'Microsoft.NETCore.App',version:pin.runtime.version},rollForward:'Disable'}}):null;
 const managedCompile=language==='csharp'?['exec',pin.runtime.compiler.path,'-nologo','-nostdlib+','-deterministic+','-pathmap:<private>=/testlab/fixture','-target:exe','-out:Fixture.dll',...pin.runtime.references.map(x=>'-r:'+x.path),path]:null;
 const invoke=language==='python'?['-I','-S',path]:language==='dart'?[path]:['Fixture.dll'];
 const oracle=resourceOracle(fixtureId),scope={language,fixtureId,revisionSha256,sourceSha256:hash(JSON.stringify([leaseSource,consumer])),toolchainSha256:expectedToolchainSha256,
  configurationSha256:hash(JSON.stringify({cc,path,runtimeConfig,managedCompile,invoke})),oracleSha256:hash(JSON.stringify(oracle))};
 let executionAttempted=false;
 try{
  await writeFile(join(cwd,'fixture.c'),leaseSource,{mode:0o600,flag:'wx'});await writeFile(join(cwd,path),consumer,{mode:0o600,flag:'wx'});
  const compiler=pin.native.compilers.find(p=>p.language==='c').components.find(p=>p.role==='driver');
  if(!good(await run(compiler.path,cc,cwd,signal)))return blocked('NATIVE_COMPILE_UNCONFIRMED');
  const librarySha256=await pinArtifact(join(cwd,'fixture.so')),exports=await run(pin.nm.path,['-D','--defined-only','fixture.so'],cwd,signal);
  if(!good(exports)||JSON.stringify(exports.output.trim().split('\n').map(l=>l.trim().split(/\s+/).at(-1)).sort())!==JSON.stringify(resourceExports))return blocked('NATIVE_EXPORT_UNCONFIRMED');
  let consumerArtifactSha256=null;
  if(language==='csharp'){
   await writeFile(join(cwd,'Fixture.runtimeconfig.json'),runtimeConfig,{mode:0o600,flag:'wx'});
   if(!good(await run(pin.runtime.binary.path,managedCompile.map(x=>x.replace('<private>',cwd)),cwd,signal,60000)))return blocked('MANAGED_COMPILE_UNCONFIRMED');
   consumerArtifactSha256=await pinArtifact(join(cwd,'Fixture.dll'));
  }
  if(signal?.aborted)return blocked('CANCELLED');
  executionAttempted=true;const result=await run(pin.runtime.binary.path,invoke,cwd,signal,60000);
  if(!good(result)||hash(await readFile(join(cwd,'fixture.c')))!==hash(leaseSource)||hash(await readFile(join(cwd,path)))!==hash(consumer)||
     await pinArtifact(join(cwd,'fixture.so'))!==librarySha256||
     (await registerNativeCrossRuntimeAbiToolchain({language,signal})).toolchainSha256!==expectedToolchainSha256||
     (consumerArtifactSha256!==null&&(await pinArtifact(join(cwd,'Fixture.dll'))!==consumerArtifactSha256||hash(await readFile(join(cwd,'Fixture.runtimeconfig.json')))!==hash(runtimeConfig))))return blocked('NATIVE_RUNTIME_UNCONFIRMED',true);
  const observation=parseResource(result.output),matched=hash(JSON.stringify(observation))===scope.oracleSha256;
  const status=!matched?'RESOURCE_FIXTURE_MISMATCHED':fixtureId==='leaked-handle'?'RESOURCE_LEAK_OBSERVED':fixtureId==='stale-handle'?'RESOURCE_STALE_ACCESS_REJECTED':'RESOURCE_CLEANUP_MATCHED';
  return {status,scope,oracle,observation,observationSha256:hash(JSON.stringify(observation)),librarySha256,consumerArtifactSha256,executionAttempted:true,executed:true,...flags,
   limitations:['Fixed synthetic native handle counter; real managed try/finally, exceptional cleanup and stale/double-release rejection in trusted fixtures only','No actual OS resource leak, customer execution, general memory or lifetime safety proof']};
 }catch{return blocked('RESOURCE_OBSERVATION_UNCONFIRMED',executionAttempted);}finally{await rm(cwd,{recursive:true,force:true});}
}
