import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerEngineRuntime} from './registered-engine-runtime.js';
import {typeCheckTypeScriptFile} from './typescript-syntax.js';
import {runBoundedProcess} from './bounded-process.js';
const require=createRequire(import.meta.url),ts=require('typescript');
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const base64='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const exact=(x,keys)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===keys;
const source='type Box = { value?: number };\nfunction probe(input: Box | undefined): number {\n  const value = input?.value ?? 5;\n  return value * 3;\n}\n';
const wrapper='\nprocess.stdout.write(JSON.stringify([probe(undefined),probe({}),probe({value:0}),probe({value:-2}),probe({value:7})]));\n';
const targets=[['ES2017',ts.ScriptTarget.ES2017],['ES2022',ts.ScriptTarget.ES2022]],expected=[15,15,0,-6,21];
const configurationSha256=hash(JSON.stringify({targets:targets.map(x=>x[0]),module:'CommonJS',sourceMap:true,inlineSources:true,wrapperSha256:hash(wrapper),expected}));
function vlq(segment){
 const values=[];let value=0,shift=0;
 for(const c of segment){
  const digit=base64.indexOf(c);if(digit<0||shift>25)throw Error('Invalid source-map VLQ');
  value+=(digit&31)*2**shift;
  if(value>0x7fffffff)throw Error('Source-map value exceeds budget');
  if(digit&32){shift+=5;continue;}
  if(value===1)throw Error('Negative zero source map');
  values.push(value%2?-Math.floor(value/2):Math.floor(value/2));if(values.length>4)throw Error('Unregistered named mapping');value=0;shift=0;
 }
 if(shift||![1,4].includes(values.length))throw Error('Incomplete source-map segment');
 return values;
}
// A bounded, single-file v3 subset. External paths, indexed sections, names,
// missing source content and source/generated coordinates outside the exact
// supplied texts are deliberately refused.
export function decodeFixedSourceMap(map,original,generated){
 if(typeof original!=='string'||typeof generated!=='string'||Buffer.byteLength(original)>32768||Buffer.byteLength(generated)>65536||
 !exact(map,'file,mappings,names,sourceRoot,sources,sourcesContent,version')||map.version!==3||map.file!=='fixture.js'||map.sourceRoot!==''||
 JSON.stringify(map.sources)!=='["fixture.ts"]'||JSON.stringify(map.names)!=='[]'||JSON.stringify(map.sourcesContent)!==JSON.stringify([original])||
 typeof map.mappings!=='string'||map.mappings.length>32768)throw Error('Unregistered source-map inputs');
 const originals=original.split('\n'),generatedLines=generated.split('\n'),rows=map.mappings.split(';'),points=[];
 if(rows.length>generatedLines.length||rows.length>2048)throw Error('Source-map line budget');
 let sourceIndex=0,originalLine=0,originalColumn=0;
 for(const [line,row] of rows.entries()){
  if(!row)continue;
  let column=0,previous=-1;
  for(const segment of row.split(',')){
   const fields=vlq(segment);column+=fields[0];
   if(column<=previous||column<0||column>generatedLines[line].length||points.length>=8192)throw Error('Invalid generated coordinate');
   previous=column;let origin=null;
   if(fields.length===4){
    sourceIndex+=fields[1];originalLine+=fields[2];originalColumn+=fields[3];
    if(sourceIndex!==0||originalLine<0||originalLine>=originals.length||originalColumn<0||originalColumn>originals[originalLine].length)throw Error('Invalid original coordinate');
    origin={line:originalLine,column:originalColumn};
   }
   points.push({generated:{line,column},original:origin});
  }
 }
 return points;
}
function build(target){
 const [id,version]=target;
 if(typeCheckTypeScriptFile(source,'fixture.ts').status!=='CHECKED')throw Error('Fixed TypeScript source type-check failed');
 const result=ts.transpileModule(source,{fileName:'fixture.ts',compilerOptions:{target:version,module:ts.ModuleKind.CommonJS,sourceMap:true,inlineSources:true},reportDiagnostics:true});
 if(result.diagnostics?.some(d=>d.category===ts.DiagnosticCategory.Error)||typeof result.sourceMapText!=='string')throw Error('Emit rejected');
 const emitted=result.outputText,points=decodeFixedSourceMap(JSON.parse(result.sourceMapText),source,emitted);
 const file=ts.createSourceFile('fixture.js',emitted,ts.ScriptTarget.Latest,true,ts.ScriptKind.JS);
 if(file.parseDiagnostics.length)throw Error('Generated JavaScript syntax rejected');
 const lines=emitted.split('\n');
 const position=snippet=>{const matches=lines.flatMap((value,line)=>{const column=value.indexOf(snippet);return column<0?[]:[{line,column}];});if(matches.length!==1)throw Error('Ambiguous generated anchor');return matches[0];};
 const anchors=[['function','function probe',{line:1,column:0}],['declaration','const value',{line:2,column:2}],['return','return value',{line:3,column:2}]];
 const origins=anchors.map(([key,token,original])=>{
  const generated=position(token),match=points.find(p=>p.generated.line===generated.line&&p.generated.column===generated.column);
  if(!match||JSON.stringify(match.original)!==JSON.stringify(original))throw Error('Generated anchor source mismatch');
  return {id:key,generated,original,classification:'EXACT_EMITTED_ANCHOR'};
 });
 // The downlevel temporary declaration has no source location. Never
 // fabricate an origin by carrying a previous source-map line forward.
 if(id==='ES2017'){
  const generated=position('var _a;');
  if(points.some(p=>p.generated.line===generated.line&&p.original!==null))throw Error('Generated helper claimed source');
  origins.push({id:'helper',generated,original:null,classification:'UNMAPPED_GENERATED'});
 }else if(emitted.includes('var _a;'))throw Error('Unexpected modern helper');
 const executable=emitted+wrapper;
 return {id,emitted,map:result.sourceMapText,executable,record:{id,artifactSha256:hash(executable),emittedSha256:hash(emitted),mapSha256:hash(result.sourceMapText),mappingCount:points.length,origins}};
}
export async function registerGeneratedTypeScriptToolchain({signal}={}){
 if(signal?.aborted)throw Error('Cancelled');
 const engine=await registerEngineRuntime('typescript'),body={engine,sourceSha256:hash(source),configurationSha256};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
export async function observeFixedGeneratedTypeScript(input={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||
 typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256)||input.signal?.aborted)return blocked('INVALID_GENERATED_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;
 let tool;try{tool=await registerGeneratedTypeScriptToolchain({signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-fixed-generated-ts-'));
 try{
  const reports=[];
  for(const target of targets){
   const b=build(target),path=join(cwd,'fixture.cjs'),mapPath=join(cwd,'fixture.js.map');
   await writeFile(path,b.executable,{mode:0o600});await writeFile(mapPath,b.map,{mode:0o600});
   const actual=await runBoundedProcess({binary:tool.engine.components[0].path,args:[path],cwd,signal,timeoutMs:10000,outputLimit:1024});
   if(actual.status!=='COMMAND_SUCCEEDED'||actual.exitCode!==0||!actual.terminationConfirmed||actual.outputTruncated||
      hash(await readFile(path))!==b.record.artifactSha256||hash(await readFile(mapPath))!==b.record.mapSha256)return blocked('GENERATED_EXECUTION_UNCONFIRMED');
   const results=JSON.parse(actual.output);if(!Array.isArray(results)||results.length!==expected.length||results.some(v=>!Number.isSafeInteger(v)))return blocked('GENERATED_OUTPUT_UNCONFIRMED');
   reports.push({...b.record,results});
  }
  if(signal?.aborted||(await registerGeneratedTypeScriptToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('GENERATED_TOOLCHAIN_CHANGED');
  return {status:reports.every(r=>JSON.stringify(r.results)===JSON.stringify(expected))?'FIXED_GENERATED_TYPESCRIPT_MATCHED':'FIXED_GENERATED_TYPESCRIPT_MISMATCH',language:'typescript',
   scope:{fixtureId:'fixed-generated-typescript',revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,configurationSha256},targets:reports,...flags};
 }catch{return blocked('GENERATED_ORIGIN_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
export function validateGeneratedTypeScriptReport(r,revisionSha256,toolchainSha256){
 if(!r||r.language!=='typescript'||r.status!=='FIXED_GENERATED_TYPESCRIPT_MATCHED'||r.executedCustomerSource!==false||r.productionReady!==false||r.deploymentAuthorized!==false||
 r.scope?.fixtureId!=='fixed-generated-typescript'||r.scope.revisionSha256!==revisionSha256||r.scope.toolchainSha256!==toolchainSha256||r.scope.sourceSha256!==hash(source)||r.scope.configurationSha256!==configurationSha256||
 !Array.isArray(r.targets)||r.targets.length!==targets.length)return false;
 try{return targets.every((target,i)=>JSON.stringify(r.targets[i])===JSON.stringify({...build(target).record,results:expected}));}catch{return false;}
}
