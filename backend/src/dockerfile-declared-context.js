import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {analyzeConfigurationSource} from './configuration-frontends.js';
const require=createRequire(import.meta.url);
const digest=value=>createHash('sha256').update(value).digest('hex');
const sha=/^[a-f0-9]{64}$/;
const canonical=path=>typeof path==='string'&&path.length>0&&path.length<=512&&
 path.split('/').every(part=>part!=='.'&&part!=='..'&&/^[A-Za-z0-9_.-]+$/.test(part));
/** Validate only exact local file COPY operands against a declared immutable
 * context inventory. No filesystem reads, Docker daemon, builds or image loads.
 * Directory/glob/ignore/symlink and stage output semantics remain unconfirmed.
 */
export function validateDockerfileDeclaredContext({source,path,revisionSha256,files}={}){
 if(typeof revisionSha256!=='string'||!sha.test(revisionSha256)||!Array.isArray(files)||files.length>1024)throw Error('Bounded Docker context inventory required');
 const byPath=new Map();
 for(const entry of files){
  if(!entry||!canonical(entry.path)||typeof entry.sha256!=='string'||!sha.test(entry.sha256)||byPath.has(entry.path)||Object.keys(entry).length!==2)throw Error('Invalid context file entry');
  byPath.set(entry.path,entry.sha256);
 }
 const inventory=[...byPath].sort(([a],[b])=>a<b?-1:a>b?1:0);
 const parsed=analyzeConfigurationSource('dockerfile',source,path);
 const base={schemaVersion:1,language:'dockerfile',scope:'DECLARED_EXACT_LOCAL_COPY_CONTEXT',path,sourceSha256:parsed.sourceSha256,revisionSha256,contextSha256:digest(JSON.stringify(inventory)),
  executed:false,productionReady:false,deploymentAuthorized:false};
 if(parsed.status!=='ANALYZED')return {...base,status:'SOURCE_NOT_ANALYZED',bindings:[],diagnostics:parsed.diagnostics};
 const {DockerfileParser}=require('dockerfile-ast'),sourceTree=DockerfileParser.parse(source);
 const starts=[0];
 for(let i=0;i<source.length;i++){if(source[i]==='\n'||source[i]==='\r'&&source[i+1]!=='\n')starts.push(i+1);}
 const span=({start,end})=>({startByte:Buffer.byteLength(source.slice(0,starts[start.line]+start.character)),endByte:Buffer.byteLength(source.slice(0,starts[end.line]+end.character))});
 const bindings=[],diagnostics=[],unassessed=[];
 for(const instruction of sourceTree.getInstructions()){
  const kind=instruction.getKeyword(),location=span(instruction.getRange());
  if(kind==='ADD'){unassessed.push({code:'ADD_NOT_INTERPRETED',...location});continue;}
  if(kind!=='COPY')continue;
  if(instruction.getFlags().length){unassessed.push({code:'COPY_FLAGS_NOT_INTERPRETED',...location});continue;}
  const json=Boolean(instruction.getOpeningBracket());
  const args=json?instruction.getJSONStrings():instruction.getArguments();
  for(const operand of args.slice(0,-1)){
   const range=span(operand.getRange());let raw=operand.getValue();
   if(json){try{raw=JSON.parse(raw);}catch{unassessed.push({code:'COPY_JSON_OPERAND_UNCONFIRMED',...range});continue;}}
   if(!canonical(raw)){unassessed.push({code:'COPY_SOURCE_NOT_EXACT_FILE',...range});continue;}
   if(!byPath.has(raw)){diagnostics.push({code:'COPY_SOURCE_NOT_IN_DECLARED_CONTEXT',...range});continue;}
   bindings.push({source:raw,sha256:byPath.get(raw),...range});
  }
 }
 return {...base,status:diagnostics.length?'INVALID_CONTEXT':unassessed.length?'PARTIAL_CONTEXT':'DECLARED_SOURCES_VALIDATED',
  bindings:diagnostics.length?[]:bindings,diagnostics:diagnostics.slice(0,32),unassessed:unassessed.slice(0,32),
  diagnosticsTruncated:diagnostics.length>32||unassessed.length>32,
  limitations:['Declared explicit local COPY sources only','No context inspection, .dockerignore, directories, symlinks, destination evaluation, stage output, image or build execution']};
}
