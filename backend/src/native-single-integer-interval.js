import {createHash} from 'node:crypto';
import {lstat,mkdtemp,readFile,readdir,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerZigClosedToolchain} from './zig-closed-ir.js';
import {registerFortranClosedToolchain} from './fortran-closed-symbols.js';
import {runBoundedProcess} from './bounded-process.js';
import {analyzeNormalizedIntegerEvidence} from './normalized-integer-interval-evidence.js';
import {verifyClosedIntegerInterval} from './closed-interval-symbolic.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,terminationProved:false,proof:'ABSTRACT_OVERAPPROXIMATION_ONLY'};
const block=reason=>({status:'BLOCKED',reason,...flags}),good=x=>x.status==='COMMAND_SUCCEEDED'&&x.exitCode===0&&x.terminationConfirmed&&!x.outputTruncated;
const suffix={zig:'zig',fortran:'f90'};
export async function registerNativeSingleIntegerToolchain({language,signal,binary}={}){
 if(!Object.hasOwn(suffix,language))throw Error('Unsupported primitive model');
 const native=language==='zig'?await registerZigClosedToolchain({signal,zigPath:binary}):await registerFortranClosedToolchain({signal,compilerPath:binary});
 const body={language,native,normalizerSha256:hash(await readFile(new URL(import.meta.url))),configuration:language==='zig'?'ZIG_NATIVE_LLVM_SINGLE_SIGNED_I64_OPERATION':'GNU_FORTRAN_NATIVE_KIND8_SINGLE_RESULT_OPERATION'};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
function normalize(source,path,language){
 if(!/^[\x0a\x20-\x7e]{1,4096}$/.test(source))throw Error('Unsupported source');
 const rows=source.split('\n');if(rows.at(-1)==='')rows.pop();
 let fn,param,result,op,value,row,statement;
 if(language==='zig'){
  if(rows.length!==3||rows[2]!=='}')throw Error('Unsupported Zig source');
  const h=/^export fn ([a-z][a-z0-9_]{0,63})\(([a-z][a-z0-9_]{0,63}): i64\) i64 \{$/.exec(rows[0]);
  const m=/^    return ([a-z][a-z0-9_]{0,63}) ([+*-]) ([1-9][0-9]{0,5});$/.exec(rows[1]);
  if(!h||!m||h[2]!==m[1])throw Error('Unsupported Zig operation');
  fn=h[1];param=h[2];op=m[2];value=Number(m[3]);row=1;statement=rows[row].slice(4);
 }else{
  if(rows.length!==8||rows.slice(0,3).join('\n')!=='module fixture\nimplicit none\ncontains'||rows[7]!=='end module fixture')throw Error('Unsupported Fortran source');
  const h=/^integer\(kind=8\) function ([a-z][a-z0-9_]{0,63})\(([a-z][a-z0-9_]{0,63})\) result\(([a-z][a-z0-9_]{0,63})\)$/.exec(rows[3]);
  const m=/^([a-z][a-z0-9_]{0,63}) = ([a-z][a-z0-9_]{0,63}) ([+*-]) ([1-9][0-9]{0,5})_8$/.exec(rows[5]);
  if(!h||!m||new Set(h.slice(1)).size!==3||h[2]!==m[2]||h[3]!==m[1]||rows[4]!=='integer(kind=8), intent(in) :: '+h[2]||rows[6]!=='end function '+h[1])throw Error('Unsupported Fortran operation');
  fn=h[1];param=h[2];result=h[3];op=m[3];value=Number(m[4]);row=5;statement=rows[row];
 }
 if(['if','while','return','module','program','fn','function','const','var','export','end'].includes(fn)||['if','while','return','module','program','fn','function','const','var','export','end'].includes(param))throw Error('Reserved source identifier');
 const start=rows.slice(0,row).reduce((n,s)=>n+s.length+1,0)+(language==='zig'?4:0);
 return {fn,param,result,op,value,statement,normalized:'function f(v0) {\nreturn v0 '+op+' '+value+';\n}',parameterMap:{[param]:'v0'},symbolMap:{[param]:'v0'},ranges:[{generatedLine:1,sourceStatementRange:{path,startByte:start,endByte:start+statement.length}}]};
}
function validateZig(raw,n,cwd){
 const definitions=raw.match(/^define .+$/gm)??[];if(definitions.length!==1)throw Error('Native definition inventory');
 const header=new RegExp('^define .+ i64 @'+n.fn+'\\(i64 %([0-9]+)\\) .+ !dbg !(\\d+) \\{$').exec(definitions[0]);
 if(!header)throw Error('Native i64 ABI mismatch');
 const input='%'+header[1],scope=header[2],lines=raw.split('\n'),at=lines.indexOf(definitions[0]),end=lines.indexOf('}',at),body=lines.slice(at+1,end).map(l=>l.trim()).filter(Boolean);
 const metadata=new Map();for(const l of lines){const m=/^!(\d+) = (.*)$/.exec(l);if(m)metadata.set(m[1],m[2]);}
 const fnMeta=metadata.get(scope)??'';
 if(!fnMeta.startsWith('distinct !DISubprogram(name: "'+n.fn+'",')||!fnMeta.includes('line: 1,')||!metadata.get(/file: !(\d+)/.exec(fnMeta)?.[1])?.startsWith('!DIFile(filename: "fixture.zig", directory: "'+cwd+'")'))throw Error('Native source identity mismatch');
 if(body.length<3||body[0]!=='Entry:')throw Error('Native control shape');
 const debug=new RegExp('^#dbg_value\\(i64 '+input+', !(\\d+), !DIExpression\\(\\), !(\\d+)\\)$').exec(body[1]);
 if(!debug||!metadata.get(debug[1])?.includes('name: "'+n.param+'", arg: 1, scope: !'+scope+','))throw Error('Native parameter attribution missing');
 const typeId=/type: !(\d+)\)/.exec(metadata.get(debug[1]))?.[1];if(metadata.get(typeId)!=='!DIBasicType(name: "i64", size: 64, encoding: DW_ATE_signed)')throw Error('Native signed type mismatch');
 if(n.op==='*'&&n.value===1){
  const identity=new RegExp('^ret i64 '+input+', !dbg !(\\d+)$').exec(body[2]);
  if(body.length!==3||!identity||!new RegExp('^!DILocation\\(line: 2, column: \\d+, scope: !'+scope+'\\)$').test(metadata.get(identity[1])??''))throw Error('Identity operation mismatch');return;
 }
 if(body.length!==4)throw Error('Native straight-line shape mismatch');
 const op=/^(%\d+) = (add|sub|mul|shl)(?: nsw)? i64 (%\d+), (-?\d+), !dbg !(\d+)$/.exec(body[2]),ret=/^ret i64 (%\d+), !dbg !(\d+)$/.exec(body[3]);if(!op||!ret||op[1]!==ret[1]||op[3]!==input)throw Error('Native arithmetic shape');
 const c=Number(op[4]),v=n.value;
 const agrees=n.op==='+'?op[2]==='add'&&c===v:n.op==='-'?op[2]==='sub'&&c===v||op[2]==='add'&&c===-v:op[2]==='mul'&&c===v||op[2]==='shl'&&c>=0&&c<=20&&2**c===v;
 if(!agrees||!new RegExp('^!DILocation\\(line: 2, column: \\d+, scope: !'+scope+'\\)$').test(metadata.get(op[5])??'')||!new RegExp('^!DILocation\\(line: 2, column: \\d+, scope: !'+scope+'\\)$').test(metadata.get(ret[2])??''))throw Error('Native source operator mismatch');
}
function validateFortran(symbols,tree,n){
 const lines=symbols.split('\n').map(l=>l.trim()).filter(Boolean);
 const generic=/^symtree: '[a-z][a-z0-9_]*' +\|\| symbol: '[a-z][a-z0-9_]*'(?: from namespace 'fixture')?$/;
 const fn=lines.findIndex(l=>l.startsWith("symtree: '"+n.fn+"'")&&!l.endsWith("from namespace 'fixture'"));
 const param=lines.findIndex(l=>l.startsWith("symtree: '"+n.param+"'")),result=lines.findIndex(l=>l.startsWith("symtree: '"+n.result+"'"));
 if(fn<0||param<0||result<0||!generic.test(lines[fn])||!generic.test(lines[param])||!generic.test(lines[result])||lines[fn+1]!=='type spec : (INTEGER 8)'||lines[param+1]!=='type spec : (INTEGER 8)'||lines[result+1]!=='type spec : (INTEGER 8)'||lines[param+2]!=='attributes: (VARIABLE  DUMMY(IN))'||lines[result+2]!=='attributes: (VARIABLE  RESULT)'||!lines.includes('Formal arglist: '+n.param)||!lines.includes('result: '+n.result))throw Error('Native Fortran signed-kind bindings');
 const assignments=lines.filter(l=>l.startsWith('ASSIGN '));if(assignments.length!==1||assignments[0]!=='ASSIGN '+n.fn+':'+n.result+' ('+n.op+' '+n.fn+':'+n.param+' '+n.value+'_8)')throw Error('Native Fortran source expression mismatch');
 const normalized=tree.trim().split('\n').map(l=>l.trim()).filter(Boolean),expectedHead='integer(kind=8) '+n.fn+' (integer(kind=8) & restrict '+n.param+')';
 const assignment=n.result+' = *'+n.param+' '+n.op+' '+n.value+';',alternate=n.op==='-'?n.result+' = *'+n.param+' + -'+n.value+';':assignment;
 if(normalized.length!==7||!normalized[0].startsWith('__attribute__((fn spec (')||normalized[1]!==expectedHead||normalized[2]!=='{'||normalized[3]!=='integer(kind=8) '+n.result+';'||![assignment,alternate].includes(normalized[4])||normalized[5]!=='return '+n.result+';'||normalized[6]!=='}')throw Error('Native lowered Fortran operation mismatch');
}
export function analyzeNativeSingleIntegerIntervals(input={},options={}){return observe(input,null,undefined,options);}
export function verifyNativeSingleIntegerInterval(input={},solver,{claimedInterval,binary}={}){return observe(input,solver,claimedInterval,{binary});}
async function observe(input,solver,claimedInterval,{binary}={}){
 if(!input||Object.keys(input).some(k=>!['language','source','sourceSha256','revisionSha256','path','inputs','expectedToolchainSha256','signal'].includes(k))||!Object.hasOwn(suffix,input.language)||typeof input.source!=='string'||input.source.length>4096||typeof input.path!=='string'||input.path.length>256||
 !new RegExp('^(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\\.'+suffix[input.language]+'$').test(input.path)||![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(x=>typeof x==='string'&&sha.test(x))||hash(input.source)!==input.sourceSha256||!input.inputs||typeof input.inputs!=='object'||Array.isArray(input.inputs)||input.signal?.aborted)return block('INVALID_INTERVAL_REQUEST');
 const {language,source,path,revisionSha256,expectedToolchainSha256,signal}=input,prefix=language.toUpperCase();let n,tool,cwd;
 try{n=normalize(source,path,language);}catch{return block('OUTSIDE_CLOSED_'+prefix+'_I64_GRAMMAR');}
 try{tool=await registerNativeSingleIntegerToolchain({language,binary,signal});}catch{return block(prefix+'_INTERVAL_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block(prefix+'_INTERVAL_TOOLCHAIN_MISMATCH');
 try{
  cwd=await mkdtemp(join(tmpdir(),'testlab-native-single-integer-'));const filename='fixture.'+suffix[language],staged=join(cwd,filename);await writeFile(staged,source,{mode:0o600,flag:'wx'});
  const native=tool.native,r=language==='zig'?await runBoundedProcess({binary:native.tool.path,args:['build-obj',filename,'-target','x86_64-linux-gnu','-O','ReleaseFast','-fno-emit-bin','-femit-llvm-ir=fixture.ll','--cache-dir','cache','--global-cache-dir','global-cache'],cwd,signal,timeoutMs:30000,outputLimit:65536}):await runBoundedProcess({binary:native.driver.path,args:['-S','-O0','-fdump-fortran-original','-fdump-tree-original','-fno-use-linker-plugin','-J','.',filename],cwd,signal,timeoutMs:30000,outputLimit:65536});
  if(!good(r))return block(prefix+'_NATIVE_COMPILATION_UNCONFIRMED');
  const filenameIr=language==='zig'?'fixture.ll':(await readdir(cwd)).find(f=>/^fixture\.f90\.\d+t\.original$/.test(f));if(!filenameIr)return block(prefix+'_NATIVE_IR_UNCONFIRMED');
  const artifact=join(cwd,filenameIr),st=await lstat(artifact);if(!st.isFile()||st.size<1||st.size>262144)return block(prefix+'_NATIVE_IR_BUDGET');
  const raw=await readFile(artifact,'utf8');if(language==='zig')validateZig(raw,n,cwd);else validateFortran(r.output,raw,n);
  if(hash(await readFile(staged))!==input.sourceSha256||signal?.aborted||(await registerNativeSingleIntegerToolchain({language,binary,signal})).toolchainSha256!==expectedToolchainSha256)return block(prefix+'_INTERVAL_EVIDENCE_CHANGED');
  const observed=analyzeNormalizedIntegerEvidence(n,input,prefix);if(!solver||observed.status!=='INTERVALS_OBSERVED')return observed;
  const generated={source:n.normalized,sourceSha256:hash(n.normalized),revisionSha256,path:'generated.js',inputs:{v0:input.inputs[n.param]}};
  const formal=await verifyClosedIntegerInterval(generated,solver,{signal,claimedInterval});
  if(signal?.aborted||(await registerNativeSingleIntegerToolchain({language,binary,signal})).toolchainSha256!==expectedToolchainSha256)return block(prefix+'_INTERVAL_EVIDENCE_CHANGED');
  return formal.status!=='CLOSED_INTERVAL_MODEL_VERIFIED'?{status:'INCONCLUSIVE',reason:formal.reason??prefix+'_INTERVAL_MODEL_UNCONFIRMED',scope:observed.scope,sourceProved:false,...flags}:{status:'CLOSED_'+prefix+'_INTERVAL_MODEL_VERIFIED',scope:observed.scope,returnInterval:formal.returnInterval,abstractReturnInterval:observed.returnInterval,querySha256:formal.querySha256,arithmeticChecks:formal.arithmeticChecks,solver:formal.solver,sourceProved:false,...flags};
 }catch{return block(prefix+'_NATIVE_IR_OBSERVATION_UNCONFIRMED');}finally{if(cwd)await rm(cwd,{recursive:true,force:true});}
}
