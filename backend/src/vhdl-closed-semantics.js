import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const keys=new Set(['path','source','sourceSha256','revisionSha256','expectedToolchainSha256','signal']);
const helper=fileURLToPath(new URL('../tools/vhdl-semantic-xml.py',import.meta.url));
const names=/^[a-z][a-z0-9_]*$/;
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Expected enrolled artifact');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>128*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const chunk of createReadStream(resolved)){size+=chunk.length;if(size>128*1024*1024)throw Error('Artifact budget');h.update(chunk);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
export async function registerVhdlClosedToolchain({signal}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Native compiler unavailable');
 const compiler=await pin(process.env.TESTLAB_GHDL_BIN??'/usr/bin/ghdl-mcode'),python=await pin('/usr/bin/python3'),probe=await pin(helper);
 const command=async args=>{const r=await runBoundedProcess({binary:compiler.path,args,signal,timeoutMs:5000,outputLimit:8000});if(!good(r))throw Error('Native tool query failed');return r.output.trim();};
 const version=await command(['--version']),config=await command(['--disp-config']);
 if(!/^GHDL /.test(version))throw Error('Unregistered GHDL');
 const m=/^library directory:\s*(\/[^\n]+)$/m.exec(config);if(!m)throw Error('Unknown GHDL library directory');
 const standard=await pin(join(m[1].trim(),'std','v08','std-obj08.cf'));
 const identity={schemaVersion:1,compiler,python,probe,standard,version:version.split('\n')[0]};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
function admitted(source){
 if(!/^[a-z0-9_\s()=:;,<>+\-*/]+$/.test(source)||/--|\b(?:library|use|package|process|wait|signal|variable|file|component|generic|generate|configuration|assert|report|after|transport|inertial|access|shared|impure)\b/.test(source))return false;
 const top=/^\s*entity fixture is\s+port\s*\(([^()]+)\);\s*end entity;\s*architecture rtl of fixture is\s*/.exec(source);
 if(!top)return false;
 const ports=new Map(),functions=[];
 try{
  for(const group of top[1].split(';')){
   const m=/^\s*([a-z][a-z0-9_, ]*)\s*:\s*(in|out)\s+(integer|boolean)\s*$/.exec(group);if(!m)return false;
   for(const name of m[1].split(',').map(x=>x.trim())){if(!names.test(name)||ports.has(name)||ports.size>=16)return false;ports.set(name,{mode:m[2],type:m[3]});}
  }
  let remaining=source.slice(top[0].length);
  while(remaining.startsWith('function ')){
   const m=/^function ([a-z][a-z0-9_]*)\s*\(([^()]*)\)\s+return (integer|boolean) is\s+begin\s+return ([^;]+);\s*end function;\s*/.exec(remaining);
   if(!m||functions.length>=16||functions.some(f=>f.name===m[1])||ports.has(m[1]))return false;
   const params=new Map();
   for(const group of m[2].split(';')){
    const p=/^\s*([a-z][a-z0-9_, ]*)\s*:\s*(integer|boolean)\s*$/.exec(group);if(!p)return false;
    for(const n of p[1].split(',').map(x=>x.trim())){if(!names.test(n)||params.has(n)||params.size>=16)return false;params.set(n,p[2]);}
   }
   functions.push({name:m[1],params,expression:m[4],calls:[]});remaining=remaining.slice(m[0].length);
  }
  const body=/^begin\s+([\s\S]+)\s*end architecture;\s*$/.exec(remaining);
  if(!body)return false;
  const assignments=body[1].split(';').map(l=>l.trim()).filter(Boolean);
  if(!assignments.length||assignments.length>16)return false;
  function expression(raw,scope,calls){
   const tokens=raw.match(/[a-z][a-z0-9_]*|\d+|[^\s]/g)??[];let i=0,depth=0;
   const operators=new Set(['+','-','*','/','and','or','xor']);
   function factor(){
    if(++depth>32)throw Error('Depth');
    try{
     const t=tokens[i++];if(t==='('){expr();if(tokens[i++]!==')')throw Error('Paren');return;}
     if(t==='-'||t==='not'){factor();return;}
     if(/^\d+$/.test(t??'')||['true','false'].includes(t)){if(t.length>18)throw Error('Literal');return;}
     if(!names.test(t??''))throw Error('Identifier');
     if(tokens[i]==='('){
      i++;let count=0;if(tokens[i]!==')'){expr();count++;while(tokens[i]===','){i++;expr();count++;}}
      if(tokens[i++]!==')')throw Error('Parenthesis');
      if(!functions.some(f=>f.name===t&&f.params.size===count))throw Error('Unknown function');
      calls.push(t);
     }else if(!scope.has(t))throw Error('Unknown reference');
    }finally{depth--;}
   }
   function expr(){factor();while(operators.has(tokens[i])){i++;factor();}}
   expr();if(i!==tokens.length||tokens.length>256)throw Error('Expression shape');
  }
  for(const f of functions)expression(f.expression,f.params,f.calls);
  const active=new Set(),done=new Set();
  function acyclic(f){if(active.has(f.name))return false;if(done.has(f.name))return true;active.add(f.name);for(const call of f.calls)if(!acyclic(functions.find(x=>x.name===call)))return false;active.delete(f.name);done.add(f.name);return true;}
  if(!functions.every(acyclic))return false;
  for(const assignment of assignments){
   const a=/^([a-z][a-z0-9_]*)\s*<=\s*(.+)$/.exec(assignment);if(!a||!ports.has(a[1]))return false;
   expression(a[2],ports,[]);
  }
  return true;
 }catch{return false;}
}
function validate(report,source,path){
 if(report.status==='UNSUPPORTED_SOURCE')return report;
 if(report.status!=='SEMANTICS_OBSERVED'||!Array.isArray(report.declarations)||!Array.isArray(report.references)||!Array.isArray(report.calls)||
    report.declarations.length>256||report.references.length>512||report.calls.length>128)throw Error('Invalid semantic observation');
 const range=r=>r?.path===path&&Number.isSafeInteger(r.startByte)&&Number.isSafeInteger(r.endByte)&&r.startByte>=0&&r.endByte>r.startByte&&r.endByte<=source.length;
 const scalar=t=>['integer','boolean'].includes(t);const byId=new Map();
 for(const d of report.declarations){
  if(!range(d.range)||!['PORT','FUNCTION','PARAMETER'].includes(d.kind)||!scalar(d.type)||!names.test(d.name)||source.slice(d.range.startByte,d.range.endByte)!==d.name||
     d.id!==path+':'+d.range.startByte+':'+d.range.endByte||byId.has(d.id)||
     (d.kind==='PORT'?!['in','out'].includes(d.mode):d.mode!==null)||
     (d.kind==='FUNCTION'?!(Array.isArray(d.parameters)&&d.parameters.every(scalar)):d.parameters!==null))throw Error('Invalid declaration');
  byId.set(d.id,d);
 }
 for(const r of report.references){
  const d=byId.get(r.declarationId);
  if(!d||r.type!==d.type||!range(r.range)||source.slice(r.range.startByte,r.range.endByte)!==d.name||
     r.kind!==(d.kind==='FUNCTION'?'FUNCTION_REFERENCE':'SIGNAL_OR_PARAMETER_REFERENCE'))throw Error('Invalid native reference');
 }
 for(const c of report.calls){
  const d=byId.get(c.targetId);if(d?.kind!=='FUNCTION'||d.type!==c.returnType||!range(c.range)||source.slice(c.range.startByte,c.range.endByte)!==d.name||
     JSON.stringify(c.argumentTypes)!==JSON.stringify(d.parameters))throw Error('Invalid native call');
 }
 return report;
}
function diagnostics(raw,source,path){
 const rows=source.split('\n'),out=[];
 for(const line of raw.split('\n')){
  const m=/^fixture\.vhd:(\d+):(\d+):\s*(?:error:\s*)?(.+)$/.exec(line);if(!m||m[3].startsWith('warning:'))continue;
  const l=Number(m[1]),c=Number(m[2]);if(l<1||l>rows.length||c<1||c>rows[l-1].length+1||m[3].length>1024)throw Error('Diagnostic range');
  out.push({path,line:l,column:c,message:m[3]});
 }
 if(!out.length||out.length>64)throw Error('Unconfirmed compiler rejection');
 return out;
}
export async function observeClosedVhdlSemantics(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||input.path!=='fixture.vhd'||typeof input.source!=='string'||input.source.length<1||input.source.length>4096||
    !/^[\x0a\x20-\x7e]*$/.test(input.source)||typeof input.sourceSha256!=='string'||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input;
 if(!admitted(source))return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerVhdlClosedToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const args=['--file-to-xml','--std=08',path],scope={revisionSha256,path,sourceSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify(args))};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-vhdl-closed-'));
 try{
  await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const r=await runBoundedProcess({binary:tool.compiler.path,args,cwd,signal,timeoutMs:15000,outputLimit:1048576});
  if(signal?.aborted)return blocked('CANCELLED');
  if(hash(await readFile(join(cwd,path)))!==sourceSha256||(await registerVhdlClosedToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  if(r.status==='COMMAND_FAILED'&&r.exitCode===1&&r.terminationConfirmed&&!r.outputTruncated)return {status:'COMPILER_REJECTED',scope,diagnostics:diagnostics(r.output,source,path),...flags};
  if(!good(r)||!r.output.startsWith('<?xml'))return blocked('ANALYZER_UNCONFIRMED');
  await writeFile(join(cwd,'tree.xml'),r.output,{mode:0o600,flag:'wx'});
  const output=await runBoundedProcess({binary:tool.python.path,args:['-I','-B',tool.probe.path,join(cwd,'tree.xml'),join(cwd,path)],cwd,signal,timeoutMs:10000,outputLimit:262144});
  if(!good(output))return blocked('XML_PROJECTION_UNCONFIRMED');
  const observation=validate(JSON.parse(output.output),source,path);
  if(observation.status==='UNSUPPORTED_SOURCE')return blocked('UNSUPPORTED_SOURCE');
  return {status:observation.status,scope,observation,observationSha256:hash(JSON.stringify(observation)),...flags,
   limitations:['Actual GHDL compiler source-bound generic scalar combinational entity/function semantic references only','No elaboration, simulation, synthesis, runtime execution or whole hardware proof']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
