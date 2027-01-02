import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const keys=new Set(['source','path','sourceSha256','revisionSha256','expectedToolchainSha256','signal']),flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags}),good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Unenrolled artifact');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>128*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const bytes of createReadStream(resolved)){size+=bytes.length;if(size>128*1024*1024)throw Error('Artifact budget');h.update(bytes);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','ctimeMs','mtimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');return {path:resolved,sha256:h.digest('hex')};
}
export async function registerAssemblyClosedToolchain({signal}={}){
 if(process.platform!=='linux'||process.arch!=='x64'||signal?.aborted)throw Error('Native unavailable');
 const as=await pin('/usr/bin/as'),readelf=await pin('/usr/bin/readelf'),objdump=await pin('/usr/bin/objdump'),versions=[];
 for(const t of [as,readelf,objdump]){
  const r=await runBoundedProcess({binary:t.path,args:['--version'],signal,timeoutMs:5000,outputLimit:8192});
  if(!good(r)||!/^GNU (?:assembler|readelf|objdump)/.test(r.output))throw Error('Native GNU tool version');
  versions.push(r.output.split('\n')[0]);
 }
 const identity={schemaVersion:1,as,readelf,objdump,versions};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
function admit(source){
 const rows=source.split('\n'),starts=[0];for(let i=0;i<rows.length-1;i++)starts.push(starts[i]+rows[i].length+1);
 if(rows.at(-1)==='')rows.pop();
 if(rows.length!==15||rows[0]!=='.data'||rows[6]!=='.text'||rows[12]!=='  ret'||rows[14]!=='.section .note.GNU-stack,"",@progbits')return null;
 const data=/^([a-z][a-z0-9_]*):$/d.exec(rows[4]),fn=/^([a-z][a-z0-9_]*):$/d.exec(rows[9]),value=/^  \.long (\d{1,6})$/d.exec(rows[5]),
 move=/^  movl ([a-z][a-z0-9_]*)\(%rip\), %(eax|rax)$/d.exec(rows[10]),add=/^  addl \$(\d{1,2}), %(eax|rax)$/d.exec(rows[11]);
 if(!data||!fn||!value||!move||!add||data[1]===fn[1]||data[1]!==move[1]||rows[1]!=='.globl '+data[1]||rows[2]!=='.type '+data[1]+', @object'||rows[3]!=='.size '+data[1]+', 4'||rows[7]!=='.globl '+fn[1]||rows[8]!=='.type '+fn[1]+', @function'||rows[13]!=='.size '+fn[1]+', .-'+fn[1])return null;
 const range=(line,a,b)=>({path:'fixture.s',startByte:starts[line]+a,endByte:starts[line]+b});
 return {rows,starts,data:{name:data[1],range:range(4,...data.indices[1]),value:Number(value[1])},fn:{name:fn[1],range:range(9,...fn.indices[1])},reference:{name:move[1],range:range(10,...move.indices[1]),line:11},moveRegister:move[2],addRegister:add[2],immediate:Number(add[1])};
}
function extract(elf,disassembly,listing,a){
 if(!/Class:\s+ELF64/.test(elf)||!/Type:\s+REL \(Relocatable file\)/.test(elf)||!/Machine:\s+Advanced Micro Devices X86-64/.test(elf))throw Error('Native object architecture');
 const symbols=[];
 for(const m of elf.matchAll(/^\s*(\d+):\s+([a-f0-9]+)\s+(\d+)\s+(OBJECT|FUNC)\s+GLOBAL\s+DEFAULT\s+(\d+)\s+([a-z][a-z0-9_]*)\s*$/gm)){
  const d=m[4]==='OBJECT'?a.data:a.fn;
  if(d.name!==m[6]||Number.parseInt(m[2],16)!==0||symbols.some(s=>s.kind===m[4])||Number(m[3])<1||Number(m[3])>64)throw Error('Native symbol mismatch');
  symbols.push({kind:m[4],name:d.name,range:d.range,sizeBytes:Number(m[3]),sectionIndex:Number(m[5]),nativeIndex:Number(m[1])});
 }
 if(symbols.length!==2||symbols.find(s=>s.kind==='OBJECT').sizeBytes!==4||symbols[0].sectionIndex===symbols[1].sectionIndex)throw Error('Native symbol inventory');
 const reloc=[...elf.matchAll(/^([a-f0-9]{16})\s+([a-f0-9]{16})\s+(R_X86_64_PC32)\s+[a-f0-9]{16}\s+([a-z][a-z0-9_]*)\s+-\s+4\s*$/gm)];
 if(reloc.length!==1||reloc[0][4]!==a.data.name||Number.parseInt(reloc[0][2].slice(0,8),16)!==symbols.find(s=>s.kind==='OBJECT').nativeIndex||!/Relocation section '\.rela\.text'.+contains 1 entry:/.test(elf)||!/Symbol table '\.symtab' contains 3 entries:/.test(elf))throw Error('Native relocation mismatch');
 const offset=Number.parseInt(reloc[0][1],16),instructions=[];
 const header=new RegExp('^0+ <'+a.fn.name+'>:$','m');if(!header.test(disassembly)||!disassembly.includes('file format elf64-x86-64'))throw Error('Native disassembly source function');
 for(const line of disassembly.split('\n')){
  const m=/^\s*([a-f0-9]+):\s+((?:[a-f0-9]{2}\s+)+)\s*(mov|add|ret)\s*(.*)$/.exec(line);if(!m)continue;
  const bytes=m[2].trim().split(/\s+/),address=Number.parseInt(m[1],16);
  if(bytes.some(x=>!/^[a-f0-9]{2}$/.test(x)))throw Error('Native bytes');
  instructions.push({address,bytes,kind:m[3],operands:m[4].trim()});
 }
 if(instructions.length!==3||instructions.map(x=>x.kind).join(',')!=='mov,add,ret'||instructions[0].address!==0||instructions[1].address!==instructions[0].bytes.length||instructions[2].address!==instructions[1].address+instructions[1].bytes.length||
    instructions[2].address+instructions[2].bytes.length!==symbols.find(s=>s.kind==='FUNC').sizeBytes)throw Error('Native instruction boundaries');
 const [mov,add,ret]=instructions;
 if(!new RegExp('^0x0\\(%rip\\),%eax\\s+#.*'+offset.toString(16)+': R_X86_64_PC32\\s+'+a.data.name+'-0x4$').test(mov.operands)||offset<mov.address||offset+4>mov.address+mov.bytes.length||
    add.operands!=='$0x'+a.immediate.toString(16)+',%eax'||ret.operands!==''||a.moveRegister!=='eax'||a.addRegister!=='eax')throw Error('Native operand or relocation mismatch');
 const listed=new Map();
 for(const line of listing.split('\n')){
  const m=/^\s*(\d+)\s+(?:([0-9A-Fa-f]{4,})\s+([0-9A-Fa-f]+)\s*)?\t(.*)$/.exec(line);
  if(!m)continue;
  const n=Number(m[1]);if(n<1||n>a.rows.length||m[4]!==a.rows[n-1]||listed.has(n))throw Error('Native source listing mismatch');
  listed.set(n,{address:m[2]===undefined?null:Number.parseInt(m[2],16),bytes:m[3]?.toLowerCase()??null});
 }
 if(listed.size!==a.rows.length||listed.get(11)?.address!==mov.address||listed.get(12)?.address!==add.address||listed.get(13)?.address!==ret.address)throw Error('Native source map mismatch');
 const expectedData=Buffer.alloc(4);expectedData.writeUInt32LE(a.data.value);
 if(listed.get(6)?.bytes!==expectedData.toString('hex')||listed.get(6)?.address!==0)throw Error('Native data observation mismatch');
 const safeSymbols=symbols.map(({nativeIndex,...x})=>x);
 return {symbols:safeSymbols,relocations:[{type:'R_X86_64_PC32',target:a.data.name,sourceRange:a.reference.range,offset,addend:-4}],instructions:instructions.map(({operands,...x},i)=>({...x,sourceLine:11+i,...(i<2?{register:'eax',registerWidthBits:32}:{})})),data:{name:a.data.name,value:a.data.value,widthBytes:4}};
}
function diagnostics(raw,a){
 const ds=[];
 for(const m of raw.matchAll(/^fixture\.s:(\d+): Error: (.+)$/gm)){
  const line=Number(m[1]);if(line<1||line>a.rows.length||m[2].length>2048)continue;ds.push({path:'fixture.s',line,message:m[2]});
 }
 if(!ds.length||ds.length>32)throw Error('Unconfirmed native rejection');return ds;
}
export async function observeClosedAssemblyRelocations(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||input.path!=='fixture.s'||typeof input.source!=='string'||input.source.length<1||input.source.length>4096||!/^([\x0a\x20-\x7e])*$/.test(input.source)||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input,a=admit(source);
 if(!a)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerAssemblyClosedToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const commands=[['--64','-al=listing.txt','-o','fixture.o',path],['--wide','--syms','--relocs','-h','fixture.o'],['-drw','fixture.o']];
 const scope={path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify(commands))};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-asm-closed-'));
 try{
  await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const run=(b,args)=>runBoundedProcess({binary:b,args,cwd,signal,timeoutMs:15000,outputLimit:262144});
  const result=await run(tool.as.path,commands[0]);
  const exact=async()=>hash(await readFile(join(cwd,path)))===sourceSha256&&(await registerAssemblyClosedToolchain({signal})).toolchainSha256===expectedToolchainSha256;
  if(signal?.aborted)return blocked('CANCELLED');
  if(result.status==='COMMAND_FAILED'&&result.exitCode===1&&result.terminationConfirmed&&!result.outputTruncated&&await exact())return {status:'ASSEMBLER_REJECTED',scope,diagnostics:diagnostics(result.output,a),...flags};
  if(!good(result))return blocked('ASSEMBLY_UNCONFIRMED');
  const object=join(cwd,'fixture.o'),meta=await lstat(object);if(!meta.isFile()||meta.size<1||meta.size>262144)return blocked('ARTIFACT_BUDGET');
  const objectSha256=hash(await readFile(object)),elf=await run(tool.readelf.path,commands[1]),dis=await run(tool.objdump.path,commands[2]),list=join(cwd,'listing.txt'),lm=await lstat(list);
  if(!good(elf)||!good(dis)||!lm.isFile()||lm.size<1||lm.size>262144||hash(await readFile(object))!==objectSha256||!await exact())return blocked('EVIDENCE_UNCONFIRMED');
  const observation=extract(elf.output,dis.output,await readFile(list,'utf8'),a);
  return {status:'SYMBOLS_AND_RELOCATIONS_OBSERVED',scope,objectSha256,observation,observationSha256:hash(JSON.stringify(observation)),...flags,limitations:['Actual GNU as relocatable x86-64 object symbol widths and source-bound PC-relative relocation, native decoded register widths and source listing','No linking, execution, system calls, arbitrary object loading or generalized assembly proof']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
