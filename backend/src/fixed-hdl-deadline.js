import {createHash} from 'node:crypto';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {dirname,join} from 'node:path';
import {tmpdir} from 'node:os';
import {registerHdlClosedToolchain} from './hdl-closed-netlist.js';
import {registerVhdlClosedToolchain} from './vhdl-closed-semantics.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const languages=['verilog','systemverilog','vhdl'],variants=['baseline','delayed'];
const flags={executedCustomerSource:false,physicalHardwareQualified:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const delay=id=>id==='baseline'?2:3;
function source(language,id){
 const n=delay(id);
 if(language==='vhdl')return `library std;
use std.textio.all;
entity fixture is end entity;
architecture sim of fixture is
begin
 process
  variable remaining, accepted, done: integer := 0;
  variable l: line;
 begin
  for cycle in 1 to 10 loop
   wait for 10 ns;
   accepted:=0;done:=0;
   if remaining>0 then
    remaining:=remaining-1;
    if remaining=0 then done:=1;end if;
   end if;
   if (cycle=2 or cycle=6) and remaining=0 then remaining:=${n};accepted:=1;end if;
   write(l,string'("TRACE:"));write(l,cycle);write(l,string'(":"));write(l,accepted);write(l,string'(":"));write(l,done);write(l,string'(":"));write(l,remaining);writeline(output,l);
  end loop;
  wait;
 end process;
end architecture;
`;
 return `module fixture;
reg clk=0;
integer cycle=0,remaining=0,accepted=0,done=0;
always #5 clk=~clk;
always @(posedge clk) begin
cycle=cycle+1;accepted=0;done=0;
if(remaining>0) begin remaining=remaining-1;if(remaining==0) done=1;end
if((cycle==2||cycle==6)&&remaining==0)begin remaining=${n};accepted=1;end
$display("TRACE:%0d:%0d:%0d:%0d",cycle,accepted,done,remaining);
if(cycle==10) $finish;
end
endmodule
`;
}
const sourceDigest=language=>hash(JSON.stringify(variants.map(v=>source(language,v))));
const configDigest=language=>hash(JSON.stringify({language,cycles:10,requests:[2,6],deadlineCycles:2,variants:variants.map(id=>[id,delay(id)]),simulatorOnly:true}));
async function pin(path,max=64*1024*1024){
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>max)throw Error('Simulation artifact budget');
 const bytes=await readFile(resolved),after=await lstat(resolved);if(bytes.length!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Simulation artifact changed');
 return {path:resolved,sha256:hash(bytes)};
}
export async function registerFixedHdlDeadlineToolchain({language,signal}={}){
 if(!languages.includes(language)||signal?.aborted)throw Error('Unregistered HDL timing profile');
 let compiler,extras=[];
 if(language==='vhdl')compiler=await registerVhdlClosedToolchain({signal});
 else{
  compiler=await registerHdlClosedToolchain({signal});
  extras=await Promise.all([process.env.TESTLAB_VVP_BIN??join(dirname(compiler.driver.path),'vvp'),...'vvp.conf vvp-s.conf vvp.tgt'.split(' ').map(x=>join(compiler.base,x))].map(x=>pin(x)));
 }
 const body={language,compiler,extras,sourceSha256:sourceDigest(language),configurationSha256:configDigest(language)};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
// Independent arithmetic timing oracle uses explicit arrival and completion
// cycles, not the RTL's decrementing counter/control-flow implementation.
function expectedCycles(id){
 return Array.from({length:10},(_,i)=>{const cycle=i+1,arrival=[2,6].find(r=>cycle>=r&&cycle<=r+delay(id));
  return {cycle,accepted:[2,6].includes(cycle)?1:0,done:[2+delay(id),6+delay(id)].includes(cycle)?1:0,remaining:arrival===undefined?0:Math.max(0,arrival+delay(id)-cycle)};});
}
function parseCycles(output){
 const trace=[];
 for(const line of output.trim().split('\n')){
  const m=/^TRACE:(\d+):([01]):([01]):([0-3])$/.exec(line.trim());
  if(m){trace.push({cycle:Number(m[1]),accepted:Number(m[2]),done:Number(m[3]),remaining:Number(m[4])});continue;}
  if(!line.trim()||/^.*\$finish called at \d+(?: \([^)]*\))?$/.test(line)||/^.*simulation stopped.*$/.test(line))continue;
  throw Error('Unexpected simulation output');
 }
 if(trace.length!==10||trace.some((r,i)=>r.cycle!==i+1))throw Error('Simulation trace incomplete');
 return trace;
}
function summarize(cycles){
 const arrivals=[],latencies=[];
 for(const row of cycles){if(row.done){if(!arrivals.length)throw Error('Unmatched completion');latencies.push(row.cycle-arrivals.shift());}if(row.accepted)arrivals.push(row.cycle);}
 if(arrivals.length||latencies.length!==2)throw Error('Uncompleted simulation request');
 return {latencies,missedDeadlines:latencies.filter(n=>n>2).length};
}
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
export async function observeFixedHdlDeadline(input={}){
 if(!input||Object.keys(input).some(k=>!['language','revisionSha256','expectedToolchainSha256','signal'].includes(k))||!languages.includes(input.language)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256)||input.signal?.aborted)return blocked('INVALID_HDL_TIMING_REQUEST');
 const {language,revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerFixedHdlDeadlineToolchain({language,signal});}catch{return blocked('TIMING_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TIMING_TOOLCHAIN_MISMATCH');
 const root=await mkdtemp(join(tmpdir(),'testlab-hdl-deadline-'));
 try{
  const observed=[];
  for(const id of variants){
   const cwd=await mkdtemp(join(root,id+'-')),file=language==='vhdl'?'fixture.vhd':language==='systemverilog'?'fixture.sv':'fixture.v',src=source(language,id);
   const path=join(cwd,file);await writeFile(path,src,{mode:0o600,flag:'wx'});
   const run=(binary,args)=>runBoundedProcess({binary,args,cwd,signal,timeoutMs:20000,outputLimit:8192});
   let result,artifactPath,artifactSha256;
   if(language==='vhdl'){
    const bin=tool.compiler.compiler.path;
    if(!good(await run(bin,['-a','--std=08',file]))||!good(await run(bin,['-e','--std=08','fixture'])))return blocked('TIMING_ELABORATION_UNCONFIRMED');
    artifactPath=join(cwd,'work-obj08.cf');artifactSha256=(await pin(artifactPath)).sha256;
    result=await run(bin,['-r','--std=08','fixture','--assert-level=error','--stop-time=100ns']);
   }else{
    const compiled=await run(tool.compiler.driver.path,['-B',tool.compiler.base,language==='systemverilog'?'-g2012':'-g2005','-s','fixture','-o','fixture.vvp',file]);
    if(!good(compiled))return blocked('TIMING_ELABORATION_UNCONFIRMED');
    artifactPath=join(cwd,'fixture.vvp');artifactSha256=(await pin(artifactPath)).sha256;
    result=await run(tool.extras[0].path,['-M',tool.compiler.base,'fixture.vvp']);
   }
   if(!good(result)||(await pin(artifactPath)).sha256!==artifactSha256||hash(await readFile(path))!==hash(src))return blocked('TIMING_SIMULATION_UNCONFIRMED');
   const cycles=parseCycles(result.output),summary=summarize(cycles);observed.push({id,artifactSha256,cycles,...summary});
  }
  if(signal?.aborted||(await registerFixedHdlDeadlineToolchain({language,signal})).toolchainSha256!==expectedToolchainSha256)return blocked('TIMING_EVIDENCE_CHANGED');
  const matched=observed.every(v=>JSON.stringify(v.cycles)===JSON.stringify(expectedCycles(v.id)));
  return {status:matched?'FIXED_HDL_DEADLINE_MATCHED':'FIXED_HDL_DEADLINE_MISMATCH',language,scope:{fixtureId:'fixed-hdl-cycle-deadline',revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,configurationSha256:tool.configurationSha256},variants:observed,...flags};
 }catch{return blocked('TIMING_OBSERVATION_UNCONFIRMED');}finally{await rm(root,{recursive:true,force:true});}
}
export function validateHdlDeadlineReport(r,language,revisionSha256,toolchainSha256){
 if(!r||!languages.includes(language)||r.language!==language||r.status!=='FIXED_HDL_DEADLINE_MATCHED'||r.executedCustomerSource!==false||r.physicalHardwareQualified!==false||r.productionReady!==false||r.deploymentAuthorized!==false||
 r.scope?.fixtureId!=='fixed-hdl-cycle-deadline'||r.scope.revisionSha256!==revisionSha256||r.scope?.toolchainSha256!==toolchainSha256||r.scope?.sourceSha256!==sourceDigest(language)||r.scope?.configurationSha256!==configDigest(language)||!Array.isArray(r.variants)||r.variants.length!==2)return false;
 return r.variants.every((v,i)=>v&&v.id===variants[i]&&typeof v.artifactSha256==='string'&&sha.test(v.artifactSha256)&&JSON.stringify(v.cycles)===JSON.stringify(expectedCycles(v.id))&&JSON.stringify(v.latencies)===JSON.stringify([delay(v.id),delay(v.id)])&&v.missedDeadlines===(i===0?0:2));
}
