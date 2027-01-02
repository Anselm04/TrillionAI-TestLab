import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerNativeInterfaceToolchain} from './native-object-replay.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const profiles={c:{file:'fixture.c',expanded:'fixture.i',standard:'c11'},cpp:{file:'fixture.cpp',expanded:'fixture.ii',standard:'c++17'}};
export const nativeMacroLanguages=Object.freeze(Object.keys(profiles));
const variants=['baseline','changed-definition'];
const source=(language,variant)=>`#define JOIN(a,b) a##b
#define SQUARE(a) ((a)*(a)${variant==='changed-definition'?'+1u':''})
#define ADD(a,b) ((a)+(b))
${language==='cpp'?'extern "C"':'extern'} int printf(const char *, ...);
static unsigned JOIN(cal,culate)(unsigned x) {
  return ADD(SQUARE(x),3u);
}
int main(void) { for(unsigned x=0;x<8;x++){if(printf("%u\\n",calculate(x))<0)return 1;}return 0; }
`;
const expected=variant=>Array.from({length:8},(_,x)=>x*x+3+(variant==='changed-definition'?1:0));
const inputDigest=language=>hash(JSON.stringify(variants.map(v=>source(language,v))));
const configDigest=language=>hash(JSON.stringify({language,standard:profiles[language].standard,preprocessor:['-E','-undef','-nostdinc'],compiler:['-O0','-g0','-Werror','-fno-ident','-Wl,--build-id=none'],domain:[0,7]}));
const succeeded=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
// GNU linemarkers prove only the invocation line, not token-to-definition
// attribution. No external files are admitted in this closed macro corpus.
function expandedEvidence(language,variant,text){
 const {file}=profiles[language],lines=text.split('\n');let origin=null,line=0,body=[];
 if(lines.length>128||Buffer.byteLength(text)>16384)throw Error('Expansion budget');
 for(const [index,row] of lines.entries()){
  const marker=/^# (\d+) "([^"\r\n]+)"(?: [1-4])*$/.exec(row);
  if(marker){line=Number(marker[1]);origin=marker[2];if(![file,'<built-in>','<command-line>'].includes(origin)||line>32)throw Error('Unknown expansion source');continue;}
  if(row.trim()){
   if(origin!==file||line<1||line>8)throw Error('Unattributed generated source');
   body.push({line,generatedLine:index+1,text:row.trim()});
  }
  line++;
 }
 const signature=body.find(r=>r.line===5),expression=body.find(r=>r.line===6);
 const expandedExpression=variant==='baseline'?'return ((((x)*(x)))+(3u));':'return ((((x)*(x)+1u))+(3u));';
 if(!signature||signature.text!=='static unsigned calculate(unsigned x) {'||!expression||expression.text!==expandedExpression||body.length!==5)throw Error('Unexpected macro expansion');
 const origins=[{id:'name',invocationLine:5,definitionLines:[1],generatedLine:signature.generatedLine,expandedText:signature.text,attribution:'INVOCATION_LINE_ONLY'},
 {id:'expression',invocationLine:6,definitionLines:[2,3],generatedLine:expression.generatedLine,expandedText:expression.text,attribution:'INVOCATION_LINE_ONLY'}];
 return {origins,preprocessedSha256:hash(text)};
}
async function artifactDigest(path){
 const before=await lstat(path);if(!before.isFile()||before.size<1||before.size>16*1024*1024)throw Error('Macro artifact budget');
 const h=createHash('sha256');let bytes=0;for await(const chunk of createReadStream(path)){bytes+=chunk.length;if(bytes>16*1024*1024)throw Error('Macro artifact budget');h.update(chunk);}
 const after=await lstat(path);if(bytes!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Macro artifact changed');return h.digest('hex');
}
export async function registerNativeMacroToolchain({language,signal}={}){
 if(!Object.hasOwn(profiles,language)||signal?.aborted)throw Error('Unregistered macro profile');
 const native=await registerNativeInterfaceToolchain({signal}),body={language,native,sourceSha256:inputDigest(language),configurationSha256:configDigest(language)};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
export async function observeFixedNativeMacro(input={}){
 if(!input||Object.keys(input).some(k=>!['language','revisionSha256','expectedToolchainSha256','signal'].includes(k))||!Object.hasOwn(profiles,input.language)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256)||input.signal?.aborted)return blocked('INVALID_MACRO_REQUEST');
 const {language,revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerNativeMacroToolchain({language,signal});}catch{return blocked('MACRO_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('MACRO_TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-macro-origin-')),profile=profiles[language];
 try{
  const driver=tool.native.compilers.find(c=>c.language===language).components[0].path;
  const results=[];
  for(const id of variants){
   const inputPath=join(cwd,profile.file),pre=join(cwd,profile.expanded),out=join(cwd,'fixture'),text=source(language,id);
   await writeFile(inputPath,text,{mode:0o600});
   const p=await runBoundedProcess({binary:driver,args:['-std='+profile.standard,'-E','-undef','-nostdinc',profile.file],cwd,signal,timeoutMs:10000,outputLimit:16384});
   if(!succeeded(p))return blocked('MACRO_PREPROCESSING_UNCONFIRMED');
   const evidence=expandedEvidence(language,id,p.output);await writeFile(pre,p.output,{mode:0o600});
   const compiled=await runBoundedProcess({binary:driver,args:['-std='+profile.standard,'-O0','-g0','-Werror','-fno-ident','-Wl,--build-id=none','-o',out,profile.expanded],cwd,signal,timeoutMs:30000});
   if(!succeeded(compiled))return blocked('MACRO_COMPILE_UNCONFIRMED');
   const artifactSha256=await artifactDigest(out),runtime=await runBoundedProcess({binary:out,args:[],cwd,signal,timeoutMs:10000,outputLimit:1024});
   if(!succeeded(runtime)||await artifactDigest(out)!==artifactSha256||hash(await readFile(pre))!==evidence.preprocessedSha256||hash(await readFile(inputPath))!==hash(text))return blocked('MACRO_RUNTIME_UNCONFIRMED');
   const lines=runtime.output.trim().split('\n');if(lines.length!==8||lines.some(s=>!/^(?:0|[1-9][0-9]{0,9})$/.test(s)))return blocked('MACRO_RESULT_INVALID');
   results.push({id,...evidence,artifactSha256,results:lines.map(Number)});
   await rm(out);
  }
  if(signal?.aborted||(await registerNativeMacroToolchain({language,signal})).toolchainSha256!==expectedToolchainSha256)return blocked('MACRO_EVIDENCE_CHANGED');
  return {status:results.every(v=>JSON.stringify(v.results)===JSON.stringify(expected(v.id)))&&results[0].artifactSha256!==results[1].artifactSha256?'FIXED_MACRO_ORIGIN_MATCHED':'FIXED_MACRO_ORIGIN_MISMATCH',language,
   scope:{fixtureId:'fixed-native-macro-origin',revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,configurationSha256:tool.configurationSha256},variants:results,...flags};
 }catch{return blocked('MACRO_ORIGIN_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
export function validateFixedMacroReport(r,language,revisionSha256,toolchainSha256){
 if(!r||!Object.hasOwn(profiles,language)||r.language!==language||r.status!=='FIXED_MACRO_ORIGIN_MATCHED'||r.executedCustomerSource!==false||r.productionReady!==false||r.deploymentAuthorized!==false||
 r.scope?.fixtureId!=='fixed-native-macro-origin'||r.scope.revisionSha256!==revisionSha256||r.scope.toolchainSha256!==toolchainSha256||r.scope.sourceSha256!==inputDigest(language)||r.scope.configurationSha256!==configDigest(language)||
 !Array.isArray(r.variants)||r.variants.length!==2||!r.variants[0]||!r.variants[1]||r.variants[0].artifactSha256===r.variants[1].artifactSha256)return false;
 return r.variants.every((v,i)=>v.id===variants[i]&&typeof v.artifactSha256==='string'&&sha.test(v.artifactSha256)&&typeof v.preprocessedSha256==='string'&&sha.test(v.preprocessedSha256)&&
 JSON.stringify(v.results)===JSON.stringify(expected(v.id))&&Array.isArray(v.origins)&&v.origins.length===2&&v.origins.every((o,j)=>o&&o.id===['name','expression'][j]&&o.invocationLine===5+j&&
 JSON.stringify(o.definitionLines)===JSON.stringify(j===0?[1]:[2,3])&&Number.isSafeInteger(o.generatedLine)&&o.generatedLine>0&&o.generatedLine<=128&&o.attribution==='INVOCATION_LINE_ONLY'&&
 o.expandedText===(j===0?'static unsigned calculate(unsigned x) {':i===0?'return ((((x)*(x)))+(3u));':'return ((((x)*(x)+1u))+(3u));')));
}
