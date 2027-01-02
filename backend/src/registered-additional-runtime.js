import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
const digest=value=>createHash('sha256').update(value).digest('hex');
const sha=/^[a-f0-9]{64}$/;
const allowed=new Set(['language','fixtureId','revisionSha256','expectedToolchainSha256','signal']);
const fixtureIds=new Set(['positive','alternate','wrong-oracle','invalid-source','type-error']);
const command=(tool,args)=>({tool,args});
const spec=(tools,version,filename,compile,run,artifact=null)=>({tools,version,filename,compile,run,artifact});
// Trusted operator-installed command names only, no user-controlled paths,
// shell commands, flags, environment, build scripts or source text.
const registry=Object.freeze({
 fortran:spec(['gfortran'],command('gfortran',['--version']),'fixture.f90',[command('gfortran',['-std=f2008','-o','fixture.bin','fixture.f90'])],command(null,[]),'fixture.bin'),
 ada:spec(['gnatmake','gcc'],command('gnatmake',['--version']),'fixture.adb',[command('gnatmake',['-q','-o','fixture.bin','fixture.adb'])],command(null,[]),'fixture.bin'),
 cobol:spec(['cobc'],command('cobc',['-V']),'fixture.cob',[command('cobc',['-free','-x','-o','fixture.bin','fixture.cob'])],command(null,[]),'fixture.bin'),
 haskell:spec(['ghc'],command('ghc',['--version']),'Main.hs',[command('ghc',['-v0','-o','fixture.bin','Main.hs'])],command(null,[]),'fixture.bin'),
 ocaml:spec(['ocamlc','ocamlrun'],command('ocamlc',['-version']),'fixture.ml',[command('ocamlc',['-o','fixture.byte','fixture.ml'])],command('ocamlrun',['fixture.byte']),'fixture.byte'),
 r:spec(['Rscript'],command('Rscript',['--version']),'fixture.R',[],command('Rscript',['--vanilla','fixture.R'])),
 elixir:spec(['elixir','erl'],command('elixir',['--erl','+S 2:2','--version']),'fixture.exs',[],command('elixir',['--erl','+S 2:2','fixture.exs'])),
 erlang:spec(['escript','erl'],command('erl',['-version']),'fixture.escript',[],command('escript',['fixture.escript'])),
 verilog:spec(['iverilog','vvp'],command('iverilog',['-V']),'fixture.v',[command('iverilog',['-g2005','-s','fixture','-o','fixture.vvp','fixture.v'])],command('vvp',['fixture.vvp']),'fixture.vvp'),
 systemverilog:spec(['iverilog','vvp'],command('iverilog',['-V']),'fixture.sv',[command('iverilog',['-g2012','-s','fixture','-o','fixture.vvp','fixture.sv'])],command('vvp',['fixture.vvp']),'fixture.vvp'),
 vhdl:spec(['ghdl'],command('ghdl',['--version']),'fixture.vhd',[command('ghdl',['-a','--std=08','fixture.vhd']),command('ghdl',['-e','--std=08','fixture'])],command('ghdl',['-r','--std=08','fixture','--assert-level=error']))
});
export const additionalNativeLanguages=Object.freeze(Object.keys(registry));
export const additionalNativeTypeLanguages=Object.freeze(['fortran','ada','haskell','ocaml','vhdl']);
const completed=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const rejected=r=>r.status==='COMMAND_FAILED'&&Number.isInteger(r.exitCode)&&r.exitCode!==0&&r.terminationConfirmed&&!r.outputTruncated&&r.output.trim().length>0;
const blocked=(reason,executionAttempted=false)=>({status:'BLOCKED',reason,executionAttempted,executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false});
async function fileHash(path,max=128*1024*1024,privateArtifact=false){
 const before=await lstat(path);
 if(!before.isFile()||(privateArtifact&&before.nlink!==1)||before.size<1||before.size>max)throw Error('Artifact policy');
 const h=createHash('sha256');let bytes=0;
 for await(const chunk of createReadStream(path)){bytes+=chunk.length;if(bytes>max)throw Error('Artifact budget');h.update(chunk);}
 const after=await lstat(path);
 if(before.size!==bytes||['dev','ino','mode','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return h.digest('hex');
}
export async function registerAdditionalNativeRuntime(language,{signal}={}){
 if(!Object.hasOwn(registry,language)||process.platform!=='linux')throw Error('Unregistered native runtime');
 const definition=registry[language],components=[];
 for(const tool of definition.tools){
  const path=await realpath('/usr/bin/'+tool);
  if(!/^\/usr\/(bin|lib)\//.test(path))throw Error('Unregistered system tool');
  components.push({tool,path,sha256:await fileHash(path,256*1024*1024)});
 }
 const v=definition.version;
 const result=await runBoundedProcess({binary:components.find(c=>c.tool===v.tool).path,args:v.args,timeoutMs:10000,outputLimit:32000,signal});
 if(!completed(result)||!result.output.trim())throw Error('Toolchain version unavailable');
 const enrollment={schemaVersion:1,language,components,version:result.output.trim().split(/\r?\n/)[0].slice(0,500),versionOutputSha256:digest(result.output)};
 return {...enrollment,toolchainSha256:digest(JSON.stringify(enrollment))};
}
function fixture(language,id){
 const alt=id==='alternate',invalid=id==='invalid-source',op=alt?'-':'+',expected=id==='wrong-oracle'?11:alt?4:10;
 // The invalid source deliberately has a lexical/syntax error, not a command.
 if(invalid)return {source:'@@@ invalid fixture syntax @@@\n',expected};
 if(id==='type-error'){
  const typed={
   fortran:'program fixture\n implicit none\n integer :: r\n r="bad"\nend program fixture\n',
   ada:'procedure Fixture is\n A : constant Integer := "bad";\nbegin null; end Fixture;\n',
   haskell:'module Main where\nprobe :: Int -> Int -> Int\nprobe a b = "bad"\nmain = print (probe 7 3)\n',
   ocaml:'let probe a b = a + "bad"\nlet () = print_int (probe 7 3)\n',
   vhdl:'entity fixture is end entity;\narchitecture test of fixture is\n function probe(a,b:integer) return integer is begin return "bad"; end;\nbegin end architecture;\n'
  };
  return {source:typed[language],expected};
 }
 let source;
 if(language==='fortran')source='program fixture\n implicit none\n integer :: a,b,r\n a=7\n b=3\n r=a'+op+'b\n write(*,"(A,I0)") "TESTLAB_INT=",r\nend program fixture\n';
 else if(language==='ada')source='with Ada.Text_IO; use Ada.Text_IO;\nwith Ada.Integer_Text_IO; use Ada.Integer_Text_IO;\nprocedure Fixture is\n A : constant Integer := 7; B : constant Integer := 3;\nbegin\n Put("TESTLAB_INT="); Put(A '+op+' B, Width => 0); New_Line;\nend Fixture;\n';
 else if(language==='cobol')source='identification division.\nprogram-id. fixture.\ndata division.\nworking-storage section.\n01 a pic 99 value 7.\n01 b pic 99 value 3.\n01 r pic 99.\nprocedure division.\n compute r = a '+op+' b.\n display "TESTLAB_INT=" r.\n stop run.\n';
 else if(language==='haskell')source='module Main where\nprobe :: Int -> Int -> Int\nprobe a b = a '+op+' b\nmain :: IO ()\nmain = putStrLn ("TESTLAB_INT=" ++ show (probe 7 3))\n';
 else if(language==='ocaml')source='let probe a b = a '+op+' b\nlet () = Printf.printf "TESTLAB_INT=%d\\n" (probe 7 3)\n';
 else if(language==='r')source='probe <- function(a,b) a '+op+' b\ncat(sprintf("TESTLAB_INT=%d\\n", probe(7L,3L)))\n';
 else if(language==='elixir')source='defmodule Fixture do\n  def probe(a, b), do: a '+op+' b\nend\nIO.puts("TESTLAB_INT=#{Fixture.probe(7, 3)}")\n';
 else if(language==='erlang')source='#!/usr/bin/env escript\n%%! +S 2:2\nmain(_) -> io:format("TESTLAB_INT=~B~n", [probe(7,3)]).\nprobe(A,B) -> A '+op+' B.\n';
 else if(language==='verilog'||language==='systemverilog'){
  const t=language==='verilog'?'integer':'int';
  source='module fixture;\n function '+t+' probe;\n input '+t+' a,b;\n begin probe = a '+op+' b; end\n endfunction\n initial begin $display("TESTLAB_INT=%0d", probe(7,3)); end\nendmodule\n';
 }else if(language==='vhdl')source='library ieee;\nuse std.textio.all;\nentity fixture is end entity;\narchitecture test of fixture is\n function probe(a,b:integer) return integer is begin return a '+op+' b; end;\nbegin\n process variable l:line; begin write(l,string\'("TESTLAB_INT=")); write(l,probe(7,3)); writeline(output,l); wait; end process;\nend architecture;\n';
 return {source,expected};
}
export async function observeAdditionalNativeRuntime(input={}){
 if(!input||Object.keys(input).some(k=>!allowed.has(k))||typeof input.language!=='string'||!Object.hasOwn(registry,input.language)||typeof input.fixtureId!=='string'||!fixtureIds.has(input.fixtureId)||
   typeof input.revisionSha256!=='string'||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.revisionSha256)||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {language,fixtureId,revisionSha256,expectedToolchainSha256,signal}=input;
 if(fixtureId==='type-error'&&!additionalNativeTypeLanguages.includes(language))return blocked('UNREGISTERED_INPUT');
 if(signal?.aborted)return blocked('CANCELLED');
 let tool;try{tool=await registerAdditionalNativeRuntime(language,{signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const definition=registry[language],source=fixture(language,fixtureId);
 const scope={revisionSha256,sourceSha256:digest(source.source),toolchainSha256:expectedToolchainSha256,configurationSha256:digest(JSON.stringify({definition,expected:source.expected}))};
 const directory=await mkdtemp(join(tmpdir(),'testlab-extra-runtime-'));let executionAttempted=false;
 const resolveTool=step=>step.tool?tool.components.find(c=>c.tool===step.tool).path:join(directory,definition.artifact);
 try{
  const path=join(directory,definition.filename);
  await writeFile(path,source.source,{mode:0o600,flag:'wx'});
  for(const step of definition.compile){
   const r=await runBoundedProcess({binary:resolveTool(step),args:step.args,cwd:directory,timeoutMs:45000,outputLimit:16000,signal});
   if(!completed(r)){
    if(['invalid-source','type-error'].includes(fixtureId)&&rejected(r))return {status:'COMPILER_REJECTED',language,fixtureId,scope,executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
    return blocked('COMPILATION_UNCONFIRMED');
   }
  }
  const artifactPath=definition.artifact?join(directory,definition.artifact):null;
  const artifactSha256=artifactPath?await fileHash(artifactPath,64*1024*1024,true):null;
  if((await registerAdditionalNativeRuntime(language,{signal})).toolchainSha256!==expectedToolchainSha256||await fileHash(path,65536,true)!==scope.sourceSha256)return blocked('ENROLLED_INPUT_CHANGED');
  if(signal?.aborted)return blocked('CANCELLED');
  executionAttempted=true;
  const r=await runBoundedProcess({binary:resolveTool(definition.run),args:definition.run.args,cwd:directory,timeoutMs:20000,outputLimit:16000,signal});
  if(['invalid-source','type-error'].includes(fixtureId)){
   if(!definition.compile.length&&rejected(r))return {status:'SOURCE_REJECTED',language,fixtureId,scope,executed:false,interpreterInvoked:true,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
   return blocked('INVALID_SOURCE_ACCEPTED_OR_UNCONFIRMED',true);
  }
  if(!completed(r))return blocked('RUNTIME_UNCONFIRMED',true);
  if(signal?.aborted)return blocked('CANCELLED',true);
  if(await fileHash(path,65536,true)!==scope.sourceSha256||artifactPath&&await fileHash(artifactPath,64*1024*1024,true)!==artifactSha256)return blocked('ARTIFACT_CHANGED',true);
  const match=/^TESTLAB_INT= *([0-9]{1,6})\r?\n$/.exec(r.output),observed=match?Number(match[1]):NaN;
  if(!Number.isSafeInteger(observed))return blocked('RESULT_PROTOCOL_MISMATCH',true);
  return {status:observed===source.expected?'FIXTURE_MATCHED':'FIXTURE_MISMATCHED',language,fixtureId,scope,artifactSha256,observed,expected:source.expected,executed:true,executedCustomerSource:false,
   productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF',limitations:['Fixed trusted scalar source and local tool only','Hardware languages are simulation only; no physical hardware or synthesis qualification','Not a customer sandbox, arbitrary source or complete dependency/independent host custody']};
 }catch{return blocked('OBSERVATION_UNCONFIRMED',executionAttempted);}
 finally{await rm(directory,{recursive:true,force:true});}
}
