import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,mkdir,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerNativeInterfaceToolchain} from './native-object-replay.js';
import {registerFixedDependencyToolchain} from './fixed-dependency-simulation.js';
import {registerFixedPythonBytecodeToolchain,inspectFixedPythonPycHeader} from './fixed-python-bytecode.js';
import {runBoundedProcess} from './bounded-process.js';

const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_COMPILER_CORRECTNESS_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const specs=Object.freeze({c:{name:'fixture.c',standard:'c11'},cpp:{name:'fixture.cpp',standard:'c++17'},go:{name:'fixture.go'},python:{name:'fixture.py'}});
export const nativeTranslationLanguages=Object.freeze(Object.keys(specs));
const variants=['baseline','optimized','mutant'];
const goModule='module testlab.local/translation-validation\n\ngo 1.27.5\n';
function source(language,mutant){
 if(language==='python')return `def transform(x,y):
    """Fixed finite integer transformation."""
    assert 0 <= x < 16 and 0 <= y < 16
    v = (x*17+y*13)^((x+y)<<3)
    if (x+y)%2 == 0:
        v += x*3
    else:
        v += y*5
    for i in range(4):
        v = (v+((x+y+i)&15))*3
    ${mutant?'if x == 7 and y == 11: v += 1':''}
    return v

for x in range(16):
    for y in range(16):
        print(f"{x},{y},{transform(x,y)}")
`;
 const drift=mutant?'if(x==7 && y==11){v+=1;}':'';
 if(language==='go')return `package main
import "fmt"
func transform(x,y uint32) uint32 {
 v := (x*17+y*13)^((x+y)<<3)
 if (x+y)%2==0 { v+=x*3 } else { v+=y*5 }
 for i:=uint32(0);i<4;i++ { v=(v+((x+y+i)&15))*3 }
 ${drift}
 return v
}
func main(){for x:=uint32(0);x<16;x++{for y:=uint32(0);y<16;y++{fmt.Printf("%d,%d,%d\\n",x,y,transform(x,y))}}}
`;
 return `#include <stdint.h>
#include <stdio.h>
static uint32_t transform(uint32_t x,uint32_t y){
 uint32_t v=(x*17u+y*13u)^((x+y)<<3u);
 if ((x+y)%2u==0u) v+=x*3u; else v+=y*5u;
 for(uint32_t i=0;i<4;i++) v=(v+((x+y+i)&15u))*3u;
 ${drift}
 return v;
}
int main(void){for(unsigned x=0;x<16;x++){for(unsigned y=0;y<16;y++){if(printf("%u,%u,%lu\\n",x,y,(unsigned long)transform(x,y))<0)return 1;}}return 0;}
`;
}
// Independently expressed finite mathematical function: use exact arithmetic
// and a closed-form expansion of the four accumulator updates.
function expected(x,y){
 const a=BigInt(x),b=BigInt(y),n=a+b;
 const seed=(17n*a+13n*b)^(8n*n);
 const initial=seed+(n%2n===0n?3n*a:5n*b);
 return Number(81n*initial+81n*(n%16n)+27n*((n+1n)%16n)+9n*((n+2n)%16n)+3n*((n+3n)%16n));
}
const domain=Array.from({length:256},(_,i)=>{const x=Math.floor(i/16),y=i%16;return {x,y,expected:expected(x,y)};});
const oracleSha256=hash(JSON.stringify(domain));
export function fixedNativeTranslationOracle(){return domain.map(row=>({...row}));}
const sourceDigest=language=>hash(JSON.stringify([source(language,false),source(language,true)]));
const configuration=language=>language==='python'?{baseline:'CPython compile optimize=0',optimized:'CPython compile optimize=2',artifact:'CHECKED_HASH_PYC',domain:oracleSha256}:language==='go'?{baseline:'-gcflags=-N -l',optimized:'default',moduleSha256:hash(goModule),domain:oracleSha256}:{baseline:'-O0',optimized:'-O2',standard:specs[language].standard,domain:oracleSha256};
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
async function digestFile(path){
 const before=await lstat(path);if(!before.isFile()||before.size<1||before.size>128*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let count=0;for await(const b of createReadStream(path)){count+=b.length;if(count>128*1024*1024)throw Error('Artifact budget');h.update(b);}
 const after=await lstat(path);if(count!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact drift');return h.digest('hex');
}
export async function registerNativeTranslationToolchain({language,signal}={}){
 if(!Object.hasOwn(specs,language)||signal?.aborted||process.platform!=='linux')throw Error('Translation profile unavailable');
 const native=language==='python'?await registerFixedPythonBytecodeToolchain({signal}):language==='go'?await registerFixedDependencyToolchain({language,signal}):await registerNativeInterfaceToolchain({signal});
 const body={language,native,sourceSha256:sourceDigest(language),configurationSha256:hash(JSON.stringify(configuration(language)))};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
function expectations(id){
 return domain.map(r=>({...r,actual:r.expected+(id==='mutant'&&r.x===7&&r.y===11?1:0)}));
}
function parse(output){
 const lines=output.trim().split('\n');if(lines.length!==domain.length)throw Error('Incomplete domain');
 return lines.map((line,i)=>{
  if(!/^(?:0|[1-9][0-9]{0,9}),(?:0|[1-9][0-9]{0,9}),(?:0|[1-9][0-9]{0,9})$/.test(line))throw Error('Invalid row');
  const [x,y,actual]=line.split(',').map(Number),row=domain[i];
  if(x!==row.x||y!==row.y||!Number.isSafeInteger(actual)||actual>4294967295)throw Error('Domain mismatch');
  return {...row,actual};
 });
}
function summarize(id,rows,artifactSha256){
 const mismatches=rows.filter(r=>r.actual!==r.expected);
 return {id,artifactSha256,observationsSha256:hash(JSON.stringify(rows)),mismatchCount:mismatches.length,firstMismatch:mismatches[0]??null};
}
export async function observeNativeTranslationValidation(input={}){
 if(!input||Object.keys(input).some(k=>!['language','revisionSha256','expectedToolchainSha256','signal'].includes(k))||!Object.hasOwn(specs,input.language)||
 typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256)||input.signal?.aborted)return blocked('INVALID_TRANSLATION_REQUEST');
 const {language,revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerNativeTranslationToolchain({language,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-translation-'));
 try{
  const path=join(cwd,specs[language].name),out=join(cwd,language==='python'?'fixture.pyc':'fixture'),records=[];
  if(language==='go'){await mkdir(join(cwd,'cache'),{mode:0o700});await writeFile(join(cwd,'go.mod'),goModule,{mode:0o600,flag:'wx'});}
  for(const id of variants){
   const fixture=source(language,id==='mutant');await writeFile(path,fixture,{mode:0o600});
   let build;
   if(language==='go'){
    build=await runBoundedProcess({binary:'/usr/bin/env',args:['GO111MODULE=on','GOWORK=off','GOTOOLCHAIN=local','GOENV=off','GOFLAGS=','GOPROXY=off','GOSUMDB=off','GOCACHE='+join(cwd,'cache'),tool.native.binary.path,'build','-trimpath','-buildvcs=false','-ldflags=-buildid=',...(id==='baseline'?['-gcflags=-N -l']:[]),'-o',out,'.'],cwd,signal,timeoutMs:120000});
   }else if(language==='python'){
    const optimize=id==='baseline'?'0':'2';
    const compile='import py_compile,sys; py_compile.compile(sys.argv[1],cfile=sys.argv[2],dfile="fixture.py",doraise=True,optimize=int(sys.argv[3]),invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)';
    build=await runBoundedProcess({binary:tool.native.base.python.path,args:['-I','-S','-B','-c',compile,path,out,optimize],cwd,signal,timeoutMs:10000});
   }else{
    const compiler=tool.native.compilers.find(c=>c.language===language);
    build=await runBoundedProcess({binary:compiler.components[0].path,args:['-std='+specs[language].standard,id==='baseline'?'-O0':'-O2','-g0','-Wall','-Wextra','-Werror','-fno-ident','-Wl,--build-id=none','-o',out,specs[language].name],cwd,signal,timeoutMs:30000});
   }
   if(!good(build))return blocked('TRANSLATION_BUILD_UNCONFIRMED');
   const artifactSha256=await digestFile(out);
   if(language==='python'){
    const stat=await lstat(out);if(!stat.isFile()||stat.nlink!==1||stat.size>32768)return blocked('TRANSLATION_OBSERVATION_UNCONFIRMED');
    const header=await readFile(out);
    // Independently reproduce the native checked-hash source header.
    const pin=await runBoundedProcess({binary:tool.native.base.python.path,args:['-I','-S','-B','-c','import importlib.util,sys; print(importlib.util.source_hash(open(sys.argv[1],"rb").read()).hex())',path],cwd,signal,timeoutMs:5000,outputLimit:1024});
    if(!good(pin)||inspectFixedPythonPycHeader(header,tool.native.magic,pin.output.trim()).artifactSha256!==artifactSha256)return blocked('TRANSLATION_OBSERVATION_UNCONFIRMED');
    // Only decode the exact just-compiled fixed artifact after header checking.
    // Assert removal and docstring removal distinguish the actual optimizer modes.
    const check='import dis,marshal,sys,types; c=marshal.loads(open(sys.argv[1],"rb").read()[16:]); f=[v for v in c.co_consts if isinstance(v,types.CodeType) and v.co_name=="transform"]; print(int(len(f)==1 and (any(i.opname=="LOAD_ASSERTION_ERROR" for i in dis.get_instructions(f[0])))==(sys.argv[2]=="0") and (f[0].co_consts[0]=="Fixed finite integer transformation.")==(sys.argv[2]=="0")))';
    const inspection=await runBoundedProcess({binary:tool.native.base.python.path,args:['-I','-S','-B','-c',check,out,id==='baseline'?'0':'2'],cwd,signal,timeoutMs:5000,outputLimit:1024});
    if(!good(inspection)||inspection.output.trim()!=='1'||await digestFile(out)!==artifactSha256)return blocked('TRANSLATION_OPTIMIZER_UNCONFIRMED');
   }
   const r=await runBoundedProcess({binary:language==='python'?tool.native.base.python.path:out,args:language==='python'?['-I','-S','-B',out]:[],cwd,signal,timeoutMs:10000,outputLimit:16384});
   if(!good(r)||await digestFile(out)!==artifactSha256||hash(await readFile(path))!==hash(fixture))return blocked('TRANSLATION_OBSERVATION_UNCONFIRMED');
   records.push(summarize(id,parse(r.output),artifactSha256));
   await rm(out);
  }
  if(signal?.aborted||(language==='go'&&hash(await readFile(join(cwd,'go.mod')))!==hash(goModule))||(await registerNativeTranslationToolchain({language,signal})).toolchainSha256!==expectedToolchainSha256)return blocked('TRANSLATION_EVIDENCE_CHANGED');
  const matched=records.every((r,i)=>r.observationsSha256===hash(JSON.stringify(expectations(variants[i]))))&&records[0].artifactSha256!==records[1].artifactSha256;
  return {status:matched?'FIXED_TRANSLATION_VALIDATION_MATCHED':'FIXED_TRANSLATION_VALIDATION_MISMATCH',language,
   scope:{fixtureId:'fixed-translation-suite',revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,configurationSha256:tool.configurationSha256},
   inputCount:domain.length,oracleSha256,variants:records,...flags};
 }catch{return blocked('TRANSLATION_OBSERVATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
export function validateNativeTranslationReport(r,language,revisionSha256,toolchainSha256){
 if(!r||!Object.hasOwn(specs,language)||r.language!==language||r.executedCustomerSource!==false||r.productionReady!==false||r.deploymentAuthorized!==false||r.proof!==flags.proof||
 r.scope?.fixtureId!=='fixed-translation-suite'||r.scope.revisionSha256!==revisionSha256||r.scope.toolchainSha256!==toolchainSha256||r.scope.sourceSha256!==sourceDigest(language)||r.scope.configurationSha256!==hash(JSON.stringify(configuration(language)))||
 r.inputCount!==256||r.oracleSha256!==oracleSha256||!Array.isArray(r.variants)||r.variants.length!==3)return false;
 // Only admit exact expected positive and deliberate negative results; a
 // discrepant report stays unqualified and cannot become signed passing evidence.
 if(r.status!=='FIXED_TRANSLATION_VALIDATION_MATCHED'||!r.variants[0]||!r.variants[1]||r.variants[0].artifactSha256===r.variants[1].artifactSha256)return false;
 return r.variants.every((row,i)=>row&&typeof row.artifactSha256==='string'&&sha.test(row.artifactSha256)&&JSON.stringify(row)===JSON.stringify(summarize(variants[i],expectations(variants[i]),row.artifactSha256)));
}
