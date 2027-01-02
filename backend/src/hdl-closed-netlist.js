import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const fields=new Set(['language','path','source','sourceSha256','revisionSha256','expectedToolchainSha256','signal']);
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Unenrolled artifact');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>64*1024*1024)throw Error('Size budget');
 const h=createHash('sha256');let size=0;
 for await(const bytes of createReadStream(resolved)){size+=bytes.length;if(size>64*1024*1024)throw Error('Size budget');h.update(bytes);}
 const after=await lstat(resolved);
 if(size!==before.size||['dev','ino','size','ctimeMs','mtimeMs'].some(k=>before[k]!==after[k]))throw Error('Changed artifact');
 return {path:resolved,sha256:h.digest('hex')};
}
export async function registerHdlClosedToolchain({signal}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Native tool unavailable');
 const driver=await pin(process.env.TESTLAB_IVERILOG_BIN??'/usr/bin/iverilog'),base=await realpath(process.env.TESTLAB_IVERILOG_BASE??'/usr/lib/x86_64-linux-gnu/ivl');
 const artifacts=await Promise.all(['ivl','ivlpp','null.conf','null-s.conf','null.tgt','system.vpi','v2005_math.vpi','v2009.vpi','va_math.vpi'].map(x=>pin(join(base,x))));
 const r=await runBoundedProcess({binary:driver.path,args:['-B',base,'-V'],signal,timeoutMs:5000,outputLimit:32768});
 if(!good(r)||!/^Icarus Verilog version (?:11|12)\./.test(r.output))throw Error('Native version mismatch');
 const identity={schemaVersion:1,driver,base,artifacts,version:r.output.split('\n')[0]};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
function admit(source,language,path){
 if(!/^[a-zA-Z0-9_\s\[\]:(),;=+]+$/.test(source))return null;
 const top=/^module fixture\(([^()]+)\);\n/.exec(source);
 if(!top)return null;
 const used=new Map(),assignments=[],range=(a,b)=>({path,startByte:a,endByte:b});
 const declaration=(match,offset,port)=>{
  const [direction,kind,signed,high,name]=port?match.slice(1):['internal',...match.slice(1)];
  const nameGroup=port?5:4,[a,b]=match.indices[nameGroup],width=Number(high)+1;
  if((language==='verilog'&&kind!=='wire')||!Number.isSafeInteger(width)||width<1||width>32||used.has(name)||name.startsWith('_ivl_')||used.size>=32)throw Error('Declaration');
  used.set(name,{name,direction,width,signed:Boolean(signed),range:range(offset+a,offset+b)});
 };
 try{
  const ports=top[1].split(',');let offset='module fixture('.length;
  for(const part of ports){
   const m=/^\s*(input|output) (wire|logic) (signed )?\[([0-9]{1,2}):0\] ([a-z][a-z0-9_]*)\s*$/d.exec(part);
   if(!m)return null;declaration(m,offset,true);offset+=part.length+1;
  }
  if(![...used.values()].some(x=>x.direction==='input')||![...used.values()].some(x=>x.direction==='output'))return null;
  offset=top[0].length;
  const rows=source.slice(offset).split('\n');
  if(rows.at(-1)==='')rows.pop();
  if(rows.pop()!=='endmodule')return null;
  for(const line of rows){
   const d=/^(wire|logic) (signed )?\[([0-9]{1,2}):0\] ([a-z][a-z0-9_]*);$/d.exec(line);
   if(d){if(assignments.length)return null;declaration(d,offset,false);}
   else{
    const a=/^assign ([a-z][a-z0-9_]*) = ([a-z][a-z0-9_]*)(?: \+ ([a-z][a-z0-9_]*))?;$/d.exec(line);
    if(!a||assignments.length>=32)return null;
    const target=used.get(a[1]),operands=a.slice(2).filter(Boolean).map(n=>used.get(n));
    if(!target||target.direction==='input'||operands.some(x=>!x||x.width!==target.width||x.signed!==target.signed))return null;
    const refs=[1,2,...(a[3]?[3]:[])].map((n,i)=>({name:a[n],role:i===0?'WRITE':'READ',range:range(offset+a.indices[n][0],offset+a.indices[n][1])}));
    assignments.push({target:a[1],inputs:a.slice(2).filter(Boolean),width:target.width,kind:a[3]?'ADD':'BUFFER',references:refs});
   }
   offset+=line.length+1;
  }
  if(!assignments.length)return null;
  const seen=new Set(),active=new Set();
  function visit(name){if(active.has(name))return false;if(seen.has(name))return true;active.add(name);for(const a of assignments.filter(x=>x.target===name))for(const x of a.inputs)if(!visit(x))return false;active.delete(name);seen.add(name);return true;}
  if(![...used.keys()].every(visit))return null;
  return {used,assignments};
 }catch{return null;}
}
function extract(raw,admitted){
 if(raw.length>262144||!raw.includes('SCOPES:\n')||!raw.includes('ELABORATED NODES:\n'))throw Error('Native shape');
 const [scope,tail]=raw.split('ELABORATED NODES:\n'),[nodeText,etc]=tail.split('ELABORATED BRANCHES:\n');
 if(etc?.trim()!=='ELABORATED PROCESSES:')throw Error('Outside combinational scope');
 const declarations=[],pins=new Map(),names=new Set(),lines=scope.split('\n');
 for(let i=0;i<lines.length;i++){
  const m=/^\s*(wire|uwire|reg)(?: \/\*implicit\*\/)?\s*:\s*([a-zA-Z_][a-zA-Z0-9_]*) unpacked dims=0 pin_count=1( \(local\))?(?: (input|output))? netvector_t:logic (signed|unsigned)\[(\d+):0\] .*scope=fixture .*vector_width=(\d+) pin_count=1$/.exec(lines[i]);
  if(!m)continue;
  const p=/^\s*\[0\]: (0x[a-f0-9]+) fixture\.([a-zA-Z_][a-zA-Z0-9_]*)$/.exec(lines[++i]??'');
  if(!p)throw Error('Native pin shape');if(m[3])continue;
  const expected=admitted.used.get(m[2]);
  if(!expected||names.has(m[2])||expected.width!==Number(m[6])+1||expected.width!==Number(m[7])||expected.signed!==(m[5]==='signed')||expected.direction!==(m[4]??'internal')||pins.has(p[1]))throw Error('Native declaration mismatch');
  names.add(m[2]);pins.set(p[1],m[2]);declarations.push({...expected,nativeKind:m[1]});
 }
 if(names.size!==admitted.used.size)throw Error('Native declaration closure');
 const actual=[];
 let block=null;
 for(const line of nodeText.split('\n')){
  if(!line.trim())continue;
  const n=/^(?:Adder \(NetAddSub\): (_ivl_\d+) width=(\d+) pin_count=4|NetBUFZ: (_ivl_\d+) scope=fixture delay=\(0,0,0\) width=(\d+) non-transparent)$/.exec(line);
  if(n){block={kind:n[1]?'ADD':'BUFFER',width:Number(n[2]??n[4]),inputs:[],target:null};actual.push(block);continue;}
  if(!block)throw Error('Unknown native node');
  if(/^\s*LPM_Direction = ""ADD""$/.test(line)&&block.kind==='ADD')continue;
  if(/^\s*0 Cout\s+O \(strong0 strong1\):\s*$/.test(line)&&block.kind==='ADD')continue;
  const p=/^\s*\d+ (?:DataA|DataB|Result|pin0|pin1)\s+([IO]) \(strong0 strong1\): (0x[a-f0-9]+) fixture\.[a-zA-Z_][a-zA-Z0-9_]*$/.exec(line);
  if(!p||!pins.has(p[2]))throw Error('Unknown native connectivity');
  const name=pins.get(p[2]);if(p[1]==='I')block.inputs.push(name);else{if(block.target)throw Error('Multiple outputs');block.target=name;}
 }
 const matched=[];
 for(const n of actual){
  const index=admitted.assignments.findIndex((a,i)=>!matched.includes(i)&&a.kind===n.kind&&a.width===n.width&&a.target===n.target&&JSON.stringify(a.inputs)===JSON.stringify(n.inputs));
  if(index<0)throw Error('Native/source connection mismatch');matched.push(index);
 }
 if(matched.length!==admitted.assignments.length)throw Error('Incomplete native connections');
 return {declarations:declarations.sort((a,b)=>a.range.startByte-b.range.startByte),connections:matched.sort((a,b)=>a-b).map(i=>admitted.assignments[i])};
}
export async function observeClosedHdlNetlist(input={}){
 if(!input||Object.keys(input).some(k=>!fields.has(k))||!['verilog','systemverilog'].includes(input.language)||input.path!==(input.language==='verilog'?'fixture.v':'fixture.sv')||typeof input.source!=='string'||input.source.length<1||input.source.length>4096||!/^([\x0a\x20-\x7e])*$/.test(input.source)||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {language,path,source,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input,admitted=admit(source,language,path);
 if(!admitted)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerHdlClosedToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const args=['-B',tool.base,language==='verilog'?'-g2005':'-g2012','-s','fixture','-tnull','-N','netlist.txt',path];
 const scope={language,path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify(args))};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-hdl-netlist-'));
 try{
  await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const r=await runBoundedProcess({binary:tool.driver.path,args,cwd,signal,timeoutMs:15000,outputLimit:65536});
  if(signal?.aborted)return blocked('CANCELLED');
  if(hash(await readFile(join(cwd,path)))!==sourceSha256||(await registerHdlClosedToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  if(r.status==='COMMAND_FAILED'&&Number.isInteger(r.exitCode)&&r.exitCode>=1&&r.exitCode<=32&&r.terminationConfirmed&&!r.outputTruncated){
   const diagnostics=r.output.split('\n').map(l=>/^fixture\.(?:sv|v):(\d+): (?:error: (.+)|(syntax error))$/.exec(l)).filter(Boolean).map(m=>({path,line:Number(m[1]),message:m[2]??m[3]}));
   if(r.exitCode!==1&&!diagnostics.some(d=>/syntax error/i.test(d.message)))return blocked('REJECTION_UNCONFIRMED');
   if(!diagnostics.length||diagnostics.length>32||diagnostics.some(d=>d.line<1||d.line>source.split('\n').length||d.message.length>1024))return blocked('REJECTION_UNCONFIRMED');
   return {status:'COMPILER_REJECTED',scope,diagnostics,...flags};
  }
  if(!good(r))return blocked('ELABORATION_UNCONFIRMED');
  const artifact=join(cwd,'netlist.txt'),meta=await lstat(artifact);
  if(!meta.isFile()||meta.size<1||meta.size>262144)return blocked('NETLIST_BUDGET');
  const observation=extract(await readFile(artifact,'utf8'),admitted);
  return {status:'NETLIST_OBSERVED',scope,observation,observationSha256:hash(JSON.stringify(observation)),...flags,limitations:['Actual compile-only native named vector types and direct combinational connectivity; physical token ranges matched by bounded admission','No cycle simulation, synthesis, arbitrary hardware, customer execution or general proof']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
