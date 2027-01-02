import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const keys=new Set(['path','source','sourceSha256','revisionSha256','expectedToolchainSha256','signal']);
const flags={executedCustomerSource:false,applied:false,provisioned:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const cli='disable_checkpoint = true\n';
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Unenrolled tool');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>256*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const bytes of createReadStream(resolved)){size+=bytes.length;if(size>256*1024*1024)throw Error('Artifact budget');h.update(bytes);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','ctimeMs','mtimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
const run=(driver,args,cwd,signal)=>runBoundedProcess({binary:'/usr/bin/env',args:['HOME='+cwd,'TF_DATA_DIR='+join(cwd,'tfdata'),'TF_CLI_CONFIG_FILE='+join(cwd,'cli.rc'),'TF_IN_AUTOMATION=1','CHECKPOINT_DISABLE=1',driver,...args],cwd,signal,timeoutMs:20000,outputLimit:262144});
export async function registerTerraformClosedToolchain({signal}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Native unavailable');
 const driver=await pin(process.env.TESTLAB_TERRAFORM_BIN);
 if(driver.sha256!==process.env.TESTLAB_TERRAFORM_BINARY_SHA256)throw Error('Pin mismatch');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-terraform-identity-'));
 try{
  await writeFile(join(cwd,'cli.rc'),cli,{mode:0o600,flag:'wx'});
  const r=await run(driver.path,['version','-json'],cwd,signal);
  if(!good(r))throw Error('Tool query');
  const v=JSON.parse(r.output);
  if(v.terraform_version!=='1.13.5'||v.platform!=='linux_amd64'||Object.keys(v.provider_selections??{}).length!==0)throw Error('Version mismatch');
  const identity={schemaVersion:1,driver,version:v.terraform_version,platform:v.platform,cliSha256:hash(cli)};
  return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
 }finally{await rm(cwd,{recursive:true,force:true});}
}
function admit(source){
 const rows=source.split('\n'),starts=[0];for(let i=0;i<rows.length-1;i++)starts.push(starts[i]+rows[i].length+1);
 if(rows.at(-1)==='')rows.pop();if(rows.length>128||rows.some(r=>r.length>160))return null;
 let i=0;const declarations=new Map(),edges=[];
 const range=(line,a,b)=>({path:'main.tf',startByte:starts[line]+a,endByte:starts[line]+b});
 const add=(kind,m,line,group=1)=>{
  const name=m[group],id=kind+'.'+name,[a,b]=m.indices[group];
  if(declarations.has(id)||declarations.size>=32)throw Error('Duplicate declaration');
  declarations.set(id,{id,name,kind,range:range(line,a,b)});return id;
 };
 const expression=(raw,offset,line,id)=>{
  if(!/^(?:\d{1,6}|(?:var|local)\.[a-z][a-z0-9_]*)(?: [+-] (?:\d{1,6}|(?:var|local)\.[a-z][a-z0-9_]*))?$/.test(raw))throw Error('Expression outside closed grammar');
  for(const m of raw.matchAll(/(?:var|local)\.[a-z][a-z0-9_]*/g)){
   if(edges.some(e=>e.from===id&&e.to===m[0]))throw Error('Ambiguous repeated edge');
   edges.push({from:id,to:m[0],range:range(line,offset+m.index,offset+m.index+m[0].length)});
  }
 };
 try{
  for(;i<rows.length;){
   if(rows[i]===''){i++;continue;}
   let m=/^variable "([a-z][a-z0-9_]*)" \{$/d.exec(rows[i]);
   if(m){
    const id=add('var',m,i);
    if(rows[i+1]!=='  type = number'||!/^  default = (?:\d{1,6}|"bad")$/.test(rows[i+2]??'')||rows[i+3]!=='}')return null;
    const raw=rows[i+2].slice('  default = '.length);declarations.get(id).declaredType='number';declarations.get(id).defaultValue=raw==='"bad"'?'bad':Number(raw);i+=4;continue;
   }
   if(rows[i]==='locals {'){
    i++;let count=0;
    for(;i<rows.length&&rows[i]!=='}';i++){
     m=/^  ([a-z][a-z0-9_]*) = (.+)$/d.exec(rows[i]);if(!m)return null;
     const id=add('local',m,i);expression(m[2],m.indices[2][0],i,id);count++;
    }
    if(!count||rows[i]!=='}')return null;i++;continue;
   }
   m=/^output "([a-z][a-z0-9_]*)" \{$/d.exec(rows[i]);
   if(m){
    const id=add('output',m,i),v=/^  value = ((?:var|local)\.[a-z][a-z0-9_]*)$/d.exec(rows[i+1]??'');
    if(!v||rows[i+2]!=='}')return null;
    expression(v[1],v.indices[1][0],i+1,id);i+=3;continue;
   }
   return null;
  }
  if(!declarations.size||![...declarations.values()].some(d=>d.kind==='output')||edges.some(e=>!declarations.has(e.to)))return null;
  const active=new Set(),seen=new Set();
  function visit(id){if(active.has(id))return false;if(seen.has(id))return true;active.add(id);for(const edge of edges.filter(e=>e.from===id))if(!visit(edge.to))return false;active.delete(id);seen.add(id);return true;}
  if(![...declarations.keys()].every(visit))return null;
  return {declarations,edges};
 }catch{return null;}
}
function graph(raw,admitted){
 const seen=new Set(),native=[],rootOutputs=new Set();
 for(const line of raw.split('\n').map(l=>l.trim()).filter(Boolean)){
  if(['digraph {','compound = "true"','newrank = "true"','subgraph "root" {','}'].includes(line))continue;
  let m=/^"\[root\] (var\.[a-z][a-z0-9_]*)" \[label = "\1", shape = "note"\]$/.exec(line);
  if(m){if(!admitted.declarations.has(m[1])||seen.has(m[1]))throw Error('Unknown native node');seen.add(m[1]);continue;}
  m=/^"\[root\] ((?:var|local|output)\.[a-z][a-z0-9_]*|root)(?: \(expand\))?" -> "\[root\] ((?:var|local|output)\.[a-z][a-z0-9_]*)(?: \(expand\))?"$/.exec(line);
  if(!m||!admitted.declarations.has(m[2]))throw Error('Unexpected native edge');
  if(m[1]==='root'){if(!m[2].startsWith('output.')||rootOutputs.has(m[2]))throw Error('Unknown root edge');rootOutputs.add(m[2]);seen.add(m[2]);continue;}
  if(!admitted.declarations.has(m[1])||native.some(e=>e.from===m[1]&&e.to===m[2]))throw Error('Unexpected native edge');
  const e=admitted.edges.find(e=>e.from===m[1]&&e.to===m[2]);if(!e)throw Error('Observed graph differs');
  native.push(e);seen.add(m[1]);seen.add(m[2]);
 }
 if(native.length!==admitted.edges.length||seen.size!==admitted.declarations.size||rootOutputs.size!==[...admitted.declarations.values()].filter(d=>d.kind==='output').length)throw Error('Incomplete native graph');
 return native.sort((a,b)=>a.range.startByte-b.range.startByte);
}
function values(report,admitted){
 if(report.terraform_version!=='1.13.5'||report.errored!==false||report.complete!==true||
    report.resource_changes?.length||report.resource_drift?.length||report.planned_values?.root_module?.resources?.length||
    Object.keys(report.configuration?.provider_config??{}).length)throw Error('Outside provider-free plan');
 const root=report.configuration?.root_module,variables=root?.variables??{},outputs=root?.outputs??{},planned=report.planned_values?.outputs??{};
 if(!root||Object.keys(root).some(k=>!['variables','outputs'].includes(k)))throw Error('Outside graph');
 const actual=[];
 for(const d of admitted.declarations.values()){
  if(d.kind==='var'){
   if(variables[d.name]?.default!==d.defaultValue||report.variables?.[d.name]?.value!==d.defaultValue)throw Error('Native variable mismatch');
  }else if(d.kind==='output'){
   const refs=outputs[d.name]?.expression?.references,expected=admitted.edges.filter(e=>e.from===d.id).map(e=>e.to),v=planned[d.name];
   if(JSON.stringify(refs)!==JSON.stringify(expected)||v?.sensitive!==false||v.type!=='number'||!Number.isSafeInteger(v.value))throw Error('Native output mismatch');
   actual.push({id:d.id,type:v.type,value:v.value});
  }
 }
 if(Object.keys(outputs).length!==actual.length||Object.keys(planned).length!==actual.length||Object.keys(variables).length!==[...admitted.declarations.values()].filter(d=>d.kind==='var').length)throw Error('Native inventory mismatch');
 return actual.sort((a,b)=>a.id.localeCompare(b.id));
}
export async function observeClosedTerraformDependencies(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||input.path!=='main.tf'||typeof input.source!=='string'||input.source.length<1||input.source.length>4096||!/^([\x0a\x20-\x7e])*$/.test(input.source)||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input,admitted=admit(source);
 if(!admitted)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerTerraformClosedToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const commands=[['validate','-json'],['graph','-type=plan'],['plan','-input=false','-refresh=false','-lock=false','-no-color','-out=fixture.plan'],['show','-json','fixture.plan']];
 const scope={path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify(commands))};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-terraform-closed-'));
 try{
  await writeFile(join(cwd,'cli.rc'),cli,{mode:0o600,flag:'wx'});await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const v=await run(tool.driver.path,commands[0],cwd,signal);
  if(signal?.aborted)return blocked('CANCELLED');
  const exact=async()=>hash(await readFile(join(cwd,path)))===sourceSha256&&hash(await readFile(join(cwd,'cli.rc')))===hash(cli)&&(await registerTerraformClosedToolchain({signal})).toolchainSha256===expectedToolchainSha256;
  if(v.status==='COMMAND_FAILED'&&v.exitCode===1&&v.terminationConfirmed&&!v.outputTruncated){
   const report=JSON.parse(v.output),diagnostics=report.diagnostics?.filter(d=>d.severity==='error'&&d.range?.filename===path).map(d=>({path,line:d.range.start.line,column:d.range.start.column,summary:d.summary,detail:d.detail}));
   if(report.valid!==false||!diagnostics?.length||diagnostics.length>32||!await exact())return blocked('REJECTION_UNCONFIRMED');
   return {status:'COMPILER_REJECTED',scope,diagnostics,...flags};
  }
  if(!good(v)||JSON.parse(v.output).valid!==true)return blocked('VALIDATION_UNCONFIRMED');
  const g=await run(tool.driver.path,commands[1],cwd,signal);if(!good(g))return blocked('GRAPH_UNCONFIRMED');
  const referenceEdges=graph(g.output,admitted);
  const p=await run(tool.driver.path,commands[2],cwd,signal);if(!good(p))return blocked('PLAN_UNCONFIRMED');
  const q=await run(tool.driver.path,commands[3],cwd,signal);if(!good(q)||!await exact())return blocked('PLAN_EVIDENCE_UNCONFIRMED');
  const observation={declarations:[...admitted.declarations.values()].sort((a,b)=>a.range.startByte-b.range.startByte),referenceEdges,outputs:values(JSON.parse(q.output),admitted)};
  return {status:'DEPENDENCIES_OBSERVED',scope,observation,observationSha256:hash(JSON.stringify(observation)),...flags,limitations:['Actual Terraform provider-free graph and planned numeric outputs only; no resource or provider blocks, no apply, no infrastructure or customer execution']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
