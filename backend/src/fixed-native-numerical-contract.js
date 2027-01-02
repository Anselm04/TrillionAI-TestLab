import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,mkdir,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerNativeInterfaceToolchain} from './native-object-replay.js';
import {registerFixedDependencyToolchain} from './fixed-dependency-simulation.js';
import {deriveFixedNumericalOracle} from './binary64-rational-oracle.js';
import {fixedManagedLanguages,registerFixedManagedArtifact,runFixedManagedArtifact} from './fixed-managed-runtime-artifact.js';
import {registerFixedNodeArtifact,runFixedNodeArtifact,emitFixedNodeArtifact} from './fixed-node-runtime-artifact.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,externalServiceCalled:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
// Independently specified IEEE 754 binary64 encodings and exact integer
// expectations. Expected rounding/loss is explicitly not an exact-real pass.
const oracle=[
 ['decimal-sum','BITS','3fd3333333333334','EXPECTED_ROUNDING'],
 ['cancellation','BITS','0000000000000000','PRECISION_LOSS_OBSERVED'],
 ['sqrt-two','BITS','3ff6a09e667f3bcd','EXPECTED_ROUNDING'],
 ['one-third','BITS','3fd5555555555555','EXPECTED_ROUNDING'],
 ['overflow','BITS','7ff0000000000000','OVERFLOW_OBSERVED'],
 ['underflow','BITS','0000000000000000','UNDERFLOW_OBSERVED'],
 ['negative-zero','BITS','8000000000000000','SIGNED_ZERO_PRESERVED'],
 ['division-zero','BITS','7ff0000000000000','LANGUAGE_SPECIFIC_DIVISION'],
 ['integer-as-double','BITS','4340000000000000','PRECISION_LOSS_OBSERVED'],
 ['sqrt-negative','NAN','NAN','LANGUAGE_SPECIFIC_DOMAIN'],
 ['exact-integer','INTEGER','9007199254740993','EXACT_INTEGER_PRESERVED'],
];
const derived=deriveFixedNumericalOracle();
for(const [id,kind,value] of oracle)if(Object.hasOwn(derived,id)&&(kind!=='BITS'||derived[id]!==value))throw Error('Independent rational oracle mismatch');
const nodeSource=`
function bits(id,v){if(Number.isNaN(v))console.log(id+'|NAN|NAN');else{const b=Buffer.alloc(8);b.writeDoubleBE(v);console.log(id+'|BITS|'+b.toString('hex'));}}
const p=Number;
bits('decimal-sum',p('0.1')+p('0.2'));bits('cancellation',(p('10000000000000000')+p('1'))-p('10000000000000000'));
bits('sqrt-two',Math.sqrt(p('2')));bits('one-third',p('1')/p('3'));bits('overflow',Number.MAX_VALUE*p('2'));bits('underflow',Number.MIN_VALUE/p('2'));
bits('negative-zero',p('-0.0')*p('1'));bits('division-zero',p('1')/p('0'));bits('integer-as-double',p('9007199254740992')+p('1'));bits('sqrt-negative',Math.sqrt(p('-1')));
console.log('exact-integer|INTEGER|'+String(BigInt('9007199254740992')+1n));
`;
const tsSource=`interface Number {}
declare const Number: { (input:string):number; isNaN(input:number):boolean; MAX_VALUE:number; MIN_VALUE:number };
declare const Math: {sqrt(input:number):number};
declare const Buffer: {alloc(size:number):{writeDoubleBE(value:number):number;toString(encoding:'hex'):string}};
declare const String: (value:bigint)=>string;
declare const BigInt: (value:string)=>bigint;
declare const console: {log(message:string):void};
`+nodeSource.replace('function bits(id,v)','function bits(id: string,v: number): void');
const dartSource=`import 'dart:math' as math;
import 'dart:typed_data';
double p(String x)=>double.parse(x);
void bits(String id,double v){
 if(v.isNaN){print('$id|NAN|NAN');return;}
 final data=ByteData(8)..setFloat64(0,v,Endian.big);
 final hi=data.getUint32(0,Endian.big).toRadixString(16).padLeft(8,'0');
 final lo=data.getUint32(4,Endian.big).toRadixString(16).padLeft(8,'0');
 print('$id|BITS|$hi$lo');
}
void main(){
 bits('decimal-sum',p('0.1')+p('0.2'));bits('cancellation',(p('10000000000000000')+p('1'))-p('10000000000000000'));
 bits('sqrt-two',math.sqrt(p('2')));bits('one-third',p('1')/p('3'));bits('overflow',double.maxFinite*p('2'));bits('underflow',double.minPositive/p('2'));
 bits('negative-zero',p('-0.0')*p('1'));bits('division-zero',p('1')/p('0'));bits('integer-as-double',p('9007199254740992')+p('1'));bits('sqrt-negative',math.sqrt(p('-1')));
 print('exact-integer|INTEGER|'+(int.parse('9007199254740992')+1).toString());
}
`;
const csharpSource=`using System;
using System.Globalization;
public static class Fixture {
 static double P(string x)=>double.Parse(x,CultureInfo.InvariantCulture);
 static void Bits(string id,double v){Console.WriteLine(double.IsNaN(v)?id+"|NAN|NAN":id+"|BITS|"+BitConverter.DoubleToUInt64Bits(v).ToString("x16",CultureInfo.InvariantCulture));}
 public static void Main(){
 Bits("decimal-sum",P("0.1")+P("0.2"));Bits("cancellation",(P("10000000000000000")+P("1"))-P("10000000000000000"));
 Bits("sqrt-two",Math.Sqrt(P("2")));Bits("one-third",P("1")/P("3"));Bits("overflow",double.MaxValue*P("2"));Bits("underflow",double.Epsilon/P("2"));
 Bits("negative-zero",P("-0.0")*P("1"));Bits("division-zero",P("1")/P("0"));Bits("integer-as-double",P("9007199254740992")+P("1"));Bits("sqrt-negative",Math.Sqrt(P("-1")));
 Console.WriteLine("exact-integer|INTEGER|"+(long.Parse("9007199254740992",CultureInfo.InvariantCulture)+1L).ToString(CultureInfo.InvariantCulture));
 }
}
`;
const pythonSource=`
import math,struct,sys
def bits(id,v):
 if math.isnan(v): print(id+"|NAN|NAN")
 else: print(id+"|BITS|"+struct.pack(">d",v).hex())
p=float
bits("decimal-sum",p("0.1")+p("0.2"))
bits("cancellation",(p("10000000000000000")+p("1"))-p("10000000000000000"))
bits("sqrt-two",math.sqrt(p("2")));bits("one-third",p("1")/p("3"))
bits("overflow",sys.float_info.max*p("2"));bits("underflow",p("5e-324")/p("2"))
bits("negative-zero",p("-0.0")*p("1"))
try: bits("division-zero",p("1")/p("0"))
except ZeroDivisionError: print("division-zero|EXCEPTION|ZeroDivisionError")
bits("integer-as-double",p("9007199254740992")+p("1"))
try: bits("sqrt-negative",math.sqrt(p("-1")))
except ValueError: print("sqrt-negative|EXCEPTION|ValueError")
print("exact-integer|INTEGER|"+str(int("9007199254740992")+1))
`;
const javaSource=`public final class Fixture {
 static double p(String s){return Double.parseDouble(s);}
 static void bits(String id,double v){if(Double.isNaN(v))System.out.println(id+"|NAN|NAN");else System.out.printf("%s|BITS|%016x%n",id,Double.doubleToRawLongBits(v));}
 public static void main(String[] args){
 bits("decimal-sum",p("0.1")+p("0.2"));bits("cancellation",(p("10000000000000000")+p("1"))-p("10000000000000000"));
 bits("sqrt-two",StrictMath.sqrt(p("2")));bits("one-third",p("1")/p("3"));
 bits("overflow",Double.MAX_VALUE*p("2"));bits("underflow",Double.MIN_VALUE/p("2"));
 bits("negative-zero",p("-0.0")*p("1"));bits("division-zero",p("1")/p("0"));bits("integer-as-double",p("9007199254740992")+p("1"));bits("sqrt-negative",StrictMath.sqrt(p("-1")));
 System.out.println("exact-integer|INTEGER|"+(Long.parseLong("9007199254740992")+1L));
 }
}`;
const goSource=`package main
import ("fmt";"math";"strconv")
func p(s string)float64 {v,e:=strconv.ParseFloat(s,64);if e!=nil{panic(e)};return v}
func bits(id string,v float64){if math.IsNaN(v){fmt.Printf("%s|NAN|NAN\\n",id)}else{fmt.Printf("%s|BITS|%016x\\n",id,math.Float64bits(v))}}
func main(){bits("decimal-sum",p("0.1")+p("0.2"));bits("cancellation",(p("10000000000000000")+p("1"))-p("10000000000000000"));bits("sqrt-two",math.Sqrt(p("2")));bits("one-third",p("1")/p("3"));bits("overflow",math.MaxFloat64*p("2"));bits("underflow",math.SmallestNonzeroFloat64/p("2"));bits("negative-zero",p("-0.0")*p("1"));bits("division-zero",p("1")/p("0"));bits("integer-as-double",p("9007199254740992")+p("1"));bits("sqrt-negative",math.Sqrt(p("-1")));n,e:=strconv.ParseInt("9007199254740992",10,64);if e!=nil{panic(e)};fmt.Printf("exact-integer|INTEGER|%d\\n",n+1)}
`;
// Same independent binary64 oracle, but actually compile and execute
// fixed C and C++ fixtures with the enrolled native GNU toolchain.
const cSource=`
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>
#include <string.h>
#include <math.h>
#include <float.h>
static double p(const char *s){return strtod(s,0);}
static void bits(const char *id,double v){
 if(isnan(v)){printf("%s|NAN|NAN\\n",id);return;}
 uint64_t raw=0;memcpy(&raw,&v,sizeof raw);printf("%s|BITS|%016" PRIx64 "\\n",id,raw);
}
int main(void){
 bits("decimal-sum",p("0.1")+p("0.2"));
 bits("cancellation",(p("10000000000000000")+p("1"))-p("10000000000000000"));
 bits("sqrt-two",sqrt(p("2")));bits("one-third",p("1")/p("3"));
 bits("overflow",DBL_MAX*p("2"));bits("underflow",p("5e-324")/p("2"));
 bits("negative-zero",p("-0.0")*p("1"));bits("division-zero",p("1")/p("0"));
 bits("integer-as-double",p("9007199254740992")+p("1"));bits("sqrt-negative",sqrt(p("-1")));
 printf("exact-integer|INTEGER|%lld\\n",strtoll("9007199254740992",0,10)+1LL);
 return 0;
}
`;
const sources={javascript:{name:'fixture.mjs',source:nodeSource},typescript:{name:'fixture.ts',source:tsSource},dart:{name:'fixture.dart',source:dartSource},csharp:{name:'Fixture.cs',source:csharpSource},python:{name:'fixture.py',source:pythonSource},java:{name:'Fixture.java',source:javaSource},go:{name:'fixture.go',source:goSource},c:{name:'fixture.c',source:cSource},cpp:{name:'fixture.cpp',source:cSource}};
export const nativeNumericalLanguages=Object.freeze(Object.keys(sources).sort());
const goModule='module testlab.local/numerical-contract\n\ngo 1.27.5\n';
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
async function artifact(path){const before=await lstat(path);if(!before.isFile()||before.size<1||before.size>128*1024*1024)throw Error('Artifact budget');let count=0;const h=createHash('sha256');for await(const b of createReadStream(path)){count+=b.length;if(count>128*1024*1024)throw Error('Artifact budget');h.update(b);}const after=await lstat(path);if(count!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');return h.digest('hex');}
export async function registerNativeNumericalToolchain({language,signal}={}){
 if(!Object.hasOwn(sources,language)||signal?.aborted)throw Error('Numerical toolchain not registered');
 let tool;
 if(['c','cpp'].includes(language)){
  if(process.platform!=='linux'||process.arch!=='x64')throw Error('Native GNU binary64 target required');
  const native=await registerNativeInterfaceToolchain({signal}),compiler=native.compilers.find(c=>c.language===language);
  const runtime=[];for(const original of ['/lib/x86_64-linux-gnu/libc.so.6','/lib/x86_64-linux-gnu/libm.so.6','/lib64/ld-linux-x86-64.so.2']){const path=await realpath(original);runtime.push({path,sha256:await artifact(path)});}
  tool={binary:compiler.components[0],extra:[],version:compiler.version??native.target,native,runtime,configuration:'GNU_X64_BINARY64_O0_NO_FAST_MATH_NO_FMA'};
 }else if(fixedManagedLanguages.includes(language)){
  const managedArtifact=await registerFixedManagedArtifact(language,signal);tool={binary:language==='dart'?managedArtifact.toolchain.components.runtime:managedArtifact.toolchain.native.binary,extra:[],version:managedArtifact.configuration,managedArtifact};
 }else if(language==='typescript'){
  const nodeArtifact=await registerFixedNodeArtifact(language,signal);tool={...nodeArtifact.node,nodeArtifact};
 }else tool=await registerFixedDependencyToolchain({language,signal});
 const body={language,binary:tool.binary,extra:tool.extra,version:tool.version,sourceSha256:hash(sources[language].source),oracleSha256:hash(JSON.stringify([oracle,derived])),...(fixedManagedLanguages.includes(language)?{managedArtifact:tool.managedArtifact}:{}),...(language==='typescript'?{nodeArtifact:tool.nodeArtifact,emittedSha256:hash(emitFixedNodeArtifact(language,tsSource))}:{}),...(language==='go'?{moduleSha256:hash(goModule)}:{}),...(['c','cpp'].includes(language)?{native:tool.native,runtime:tool.runtime,configuration:tool.configuration}:{})};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
function expected(language,id,kind,value){
 return language==='python'&&id==='division-zero'?['EXCEPTION','ZeroDivisionError']:language==='python'&&id==='sqrt-negative'?['EXCEPTION','ValueError']:[kind,value];
}
export async function observeNativeNumericalContract(input={}){
 if(!input||Object.keys(input).some(k=>!['language','revisionSha256','expectedToolchainSha256','signal'].includes(k))||!Object.hasOwn(sources,input.language)||
 typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256)||input.signal?.aborted)return blocked('INVALID_NUMERICAL_REQUEST');
 const {language,revisionSha256,expectedToolchainSha256,signal}=input,fixture=sources[language];let tool;
 try{tool=await registerNativeNumericalToolchain({language,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-native-numerical-'));
 try{
  const path=join(cwd,fixture.name);if(language!=='typescript'&&!fixedManagedLanguages.includes(language))await writeFile(path,fixture.source,{mode:0o600,flag:'wx'});
  let command=tool.binary.path,args=language==='python'?['-I','-B',path]:[path],artifactPath=null,artifactSha256=null;
  if(['c','cpp'].includes(language)){
   artifactPath=join(cwd,'fixture');const r=await runBoundedProcess({binary:tool.binary.path,args:[language==='c'?'-std=c11':'-std=c++17','-O0','-g0','-fno-ident','-fno-fast-math','-ffp-contract=off','-Wl,--build-id=none','-o',artifactPath,path,'-lm'],cwd,timeoutMs:30000,signal});if(!good(r))return blocked('NUMERICAL_COMPILE_UNCONFIRMED');
   command=artifactPath;args=[];
  }else if(language==='java'){
   const r=await runBoundedProcess({binary:tool.extra[0].path,args:['-d',cwd,path],cwd,timeoutMs:30000,signal});if(!good(r))return blocked('NUMERICAL_COMPILE_UNCONFIRMED');
   artifactPath=join(cwd,'Fixture.class');args=['-classpath',cwd,'Fixture'];
  }else if(language==='go'){
   await writeFile(join(cwd,'go.mod'),goModule,{mode:0o600,flag:'wx'});const cache=join(cwd,'cache');await mkdir(cache,{mode:0o700});
   artifactPath=join(cwd,'fixture');const r=await runBoundedProcess({binary:'/usr/bin/env',args:['GO111MODULE=on','GOWORK=off','GOTOOLCHAIN=local','GOENV=off','GOFLAGS=','GOPROXY=off','GOSUMDB=off','GOCACHE='+cache,tool.binary.path,'build','-trimpath','-buildvcs=false','-ldflags=-buildid=','-o',artifactPath,'.'],cwd,timeoutMs:120000,signal});if(!good(r))return blocked('NUMERICAL_COMPILE_UNCONFIRMED');
   command=artifactPath;args=[];
  }
  let output;
  if(fixedManagedLanguages.includes(language)){
   const native=await runFixedManagedArtifact({language,source:fixture.source,tool:tool.managedArtifact,cwd,signal});artifactPath=join(cwd,language==='dart'?'fixture.aot':'Fixture.dll');artifactSha256=native.artifactSha256;output=native.output;
  }else if(language==='typescript'){
   const native=await runFixedNodeArtifact({language,source:fixture.source,tool:tool.nodeArtifact,cwd,signal});artifactPath=join(cwd,'fixture.cjs');artifactSha256=native.artifactSha256;output=native.output;
   if(artifactSha256!==tool.emittedSha256)return blocked('NUMERICAL_ARTIFACT_UNCONFIRMED');
  }else{
   if(artifactPath)artifactSha256=await artifact(artifactPath);
   const r=await runBoundedProcess({binary:command,args,cwd,timeoutMs:15000,outputLimit:16384,signal});if(!good(r))return blocked('NUMERICAL_OBSERVATION_UNCONFIRMED');output=r.output;
  }
  const lines=output.trim().split('\n');if(lines.length!==oracle.length)return blocked('NUMERICAL_CASE_COUNT_MISMATCH');
  const records=oracle.map(([id,kind,value,classification],i)=>{
   const [expectedKind,expectedValue]=expected(language,id,kind,value),actual=lines[i].split('|');
   if(actual.length!==3||actual[0]!==id||!['BITS','NAN','INTEGER','EXCEPTION'].includes(actual[1])||!(/^[0-9a-f]{16}$/.test(actual[2])||/^[0-9]{1,20}$/.test(actual[2])||['NAN','ZeroDivisionError','ValueError'].includes(actual[2])))throw Error('Malformed numerical observation');
   return {id,classification,expectedKind,expectedValue,kind:actual[1],value:actual[2],matched:actual[1]===expectedKind&&actual[2]===expectedValue};
  });
  if(signal?.aborted||hash(await readFile(path))!==tool.sourceSha256||(artifactPath&&await artifact(artifactPath)!==artifactSha256)||(language==='go'&&hash(await readFile(join(cwd,'go.mod')))!==tool.moduleSha256)||(await registerNativeNumericalToolchain({language,signal})).toolchainSha256!==expectedToolchainSha256)return blocked('NUMERICAL_EVIDENCE_CHANGED');
  return {status:records.every(x=>x.matched)?'FIXED_NATIVE_NUMERICAL_CONTRACT_MATCHED':'FIXED_NATIVE_NUMERICAL_CONTRACT_MISMATCH',language,
   scope:{fixtureId:'fixed-numerical-suite',revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,configurationSha256:tool.oracleSha256},artifactSha256,records,...flags};
 }catch{return blocked('NUMERICAL_OBSERVATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}

export function validateNativeNumericalReport(r,language,revisionSha256,toolchainSha256){
 if(!r||!Object.hasOwn(sources,language)||r.language!==language||r.executedCustomerSource!==false||r.externalServiceCalled!==false||r.productionReady!==false||r.deploymentAuthorized!==false||
 r.scope?.fixtureId!=='fixed-numerical-suite'||r.scope.sourceSha256!==hash(sources[language].source)||r.scope.revisionSha256!==revisionSha256||r.scope.toolchainSha256!==toolchainSha256||r.scope.configurationSha256!==hash(JSON.stringify([oracle,derived]))||
 (language==='typescript'?r.artifactSha256!==hash(emitFixedNodeArtifact(language,tsSource)):['java','go','c','cpp',...fixedManagedLanguages].includes(language)?typeof r.artifactSha256!=='string'||!sha.test(r.artifactSha256):r.artifactSha256!==null)||!Array.isArray(r.records)||r.records.length!==oracle.length)return false;
 for(const [i,row] of r.records.entries()){
  const [id,kind,value,classification]=oracle[i],[expectedKind,expectedValue]=expected(language,id,kind,value);
  if(!row||Object.keys(row).sort().join(',')!=='classification,expectedKind,expectedValue,id,kind,matched,value'||row.id!==id||row.classification!==classification||row.expectedKind!==expectedKind||row.expectedValue!==expectedValue||
   !['BITS','NAN','INTEGER','EXCEPTION'].includes(row.kind)||typeof row.value!=='string'||row.matched!==(row.kind===expectedKind&&row.value===expectedValue))return false;
 }
 return r.status===(r.records.every(x=>x.matched)?'FIXED_NATIVE_NUMERICAL_CONTRACT_MATCHED':'FIXED_NATIVE_NUMERICAL_CONTRACT_MISMATCH');
}
