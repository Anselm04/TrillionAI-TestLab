import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {readFile,realpath,lstat} from 'node:fs/promises';
import {dirname,join} from 'node:path';
const require=createRequire(import.meta.url),wabtFactory=require('wabt');
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={instantiated:false,executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const ops=new Map([[0x02,'block'],[0x03,'loop'],[0x04,'if'],[0x05,'else'],[0x0b,'end'],[0x0c,'br'],[0x0d,'br_if'],[0x0f,'return'],[0x20,'local.get'],[0x21,'local.set'],[0x22,'local.tee'],[0x41,'i32.const'],[0x45,'i32.eqz'],[0x46,'i32.eq'],[0x47,'i32.ne'],[0x6a,'i32.add'],[0x6b,'i32.sub'],[0x6c,'i32.mul']]);
const plain=new Set(['else','end','return','i32.eqz','i32.eq','i32.ne','i32.add','i32.sub','i32.mul']);
async function registerWasmControlFlow(){
 const entry=await realpath(require.resolve('wabt'));
 let dir=dirname(entry),pkg=null,packageFile;
 for(let i=0;i<6;i++){
  try{const p=join(dir,'package.json'),j=JSON.parse(await readFile(p,'utf8'));if(j.name==='wabt'){pkg=j;packageFile=p;break;}}catch{}
  dir=dirname(dir);
 }
 if(pkg?.version!=='1.0.39')throw Error('Unenrolled WABT');
 const artifacts=[];
 for(const p of [entry,packageFile]){
  const meta=await lstat(p);if(!meta.isFile()||meta.size<1||meta.size>16*1024*1024)throw Error('Artifact budget');
  artifacts.push({role:p===entry?'wabt-entry':'package',sha256:hash(await readFile(p))});
 }
 const identity={schemaVersion:1,wabt:pkg.version,node:process.version,v8:process.versions.v8,artifacts};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
export {registerWasmControlFlow};
function admit(source){
 const rows=source.split('\n'),starts=[0];for(let i=0;i<rows.length-1;i++)starts.push(starts[i]+rows[i].length+1);
 if(rows.at(-1)==='')rows.pop();
 if(rows.length<4||rows.length>128||rows[0]!=='(module'||rows[1]!=='  (func (export "probe") (param i32) (result i32)'||rows.at(-1)!=='  ))')return null;
 const instructions=[];
 for(let i=2;i<rows.length-1;i++){
  const m=/^( {4,16})([a-z0-9_.]+)(?: (.+))?$/.exec(rows[i]);if(!m)return null;
  const [,indent,op,arg]=m;
  let immediate=null;
  if(['block','loop','if'].includes(op)){if(arg!==undefined&&arg!=='(result i32)')return null;immediate=arg?'i32':'empty';}
  else if(['br','br_if','local.get','local.set','local.tee'].includes(op)){if(!/^\d{1,2}$/.test(arg??''))return null;immediate=Number(arg);}
  else if(op==='i32.const'){if(!/^-?\d{1,6}$/.test(arg??''))return null;immediate=Number(arg);}
  else if(!plain.has(op)||arg!==undefined)return null;
  instructions.push({op,immediate,sourceRange:{path:'fixture.wat',startByte:starts[i]+indent.length,endByte:starts[i]+rows[i].length}});
 }
 if(!instructions.length)return null;
 return instructions;
}
function decoder(binary,expected){
 const b=Buffer.from(binary),header=[0,97,115,109,1,0,0,0];
 if(b.length>65536||!header.every((x,i)=>b[i]===x))throw Error('Wasm header/budget');
 let cursor=8;
 const byte=(end)=>{if(cursor>=end)throw Error('Binary boundary');return b[cursor++];};
 const u32=end=>{let n=0n;for(let i=0;i<5;i++){const v=byte(end);n|=BigInt(v&127)<<BigInt(i*7);if(!(v&128)){if(n>0xffffffffn)throw Error('LEB limit');return Number(n);}}throw Error('LEB size');};
 const s32=end=>{let n=0n,shift=0n;for(let i=0;i<5;i++){const v=byte(end);n|=BigInt(v&127)<<shift;shift+=7n;if(!(v&128)){if(v&64)n|=(-1n)<<shift;if(n< -2147483648n||n>2147483647n)throw Error('Signed LEB limit');return Number(n);}}throw Error('Signed LEB size');};
 const sections=new Map();
 while(cursor<b.length){
  const id=byte(b.length),len=u32(b.length),start=cursor,end=start+len;
  if(![1,3,7,10].includes(id)||sections.has(id)||end>b.length)throw Error('Outside core sections');
  sections.set(id,{start,end});cursor=end;
 }
 if(sections.size!==4)throw Error('Incomplete core section set');
 const slice=sections.get(10);cursor=slice.start;if(u32(slice.end)!==1)throw Error('Function count');
 const length=u32(slice.end),bodyEnd=cursor+length;if(bodyEnd!==slice.end)throw Error('Body range');
 if(u32(bodyEnd)!==0)throw Error('Outside local declarations');
 const frames=[{kind:'function',start:-1,end:null,elseIndex:null}],active=[frames[0]],decoded=[];
 while(cursor<bodyEnd){
  const startByte=cursor,code=byte(bodyEnd),op=ops.get(code);if(!op||decoded.length>128)throw Error('Outside instruction set');
  let immediate=null;
  if(['block','loop','if'].includes(op)){const t=byte(bodyEnd);if(t!==0x40&&t!==0x7f)throw Error('Block type');immediate=t===0x40?'empty':'i32';}
  else if(['br','br_if','local.get','local.set','local.tee'].includes(op))immediate=u32(bodyEnd);
  else if(op==='i32.const')immediate=s32(bodyEnd);
  const index=decoded.length,ins={op,immediate,startByte,endByte:cursor,sourceRange:null,frame:null,targetFrame:null};
  if(op==='end'&&active.length===1){
   if(index!==expected.length||cursor!==bodyEnd)throw Error('Unexpected function end');
  }else{
   const e=expected[index];if(!e||e.op!==op||e.immediate!==immediate)throw Error('WAT/binary instruction mismatch');ins.sourceRange=e.sourceRange;
  }
  if(['block','loop','if'].includes(op)){
   const f={kind:op,start:index,end:null,elseIndex:null};frames.push(f);active.push(f);ins.frame=f;
  }else if(op==='else'){
   const f=active.at(-1);if(f.kind!=='if'||f.elseIndex!==null)throw Error('Else mismatch');f.elseIndex=index;ins.frame=f;
  }else if(op==='end'){
   const f=active.pop();if(!f||f.end!==null)throw Error('End mismatch');f.end=index;ins.frame=f;
  }else if(op==='br'||op==='br_if'){
   if(immediate>=active.length)throw Error('Branch depth');ins.targetFrame=active[active.length-1-immediate];
  }else if(['local.get','local.set','local.tee'].includes(op)&&immediate!==0)throw Error('Outside local index');
  decoded.push(ins);
 }
 if(active.length||frames.some(f=>f.end===null)||decoded.length!==expected.length+1)throw Error('Incomplete control structure');
 const exitOffset=bodyEnd,edges=[],next=i=>i<decoded.length?decoded[i].startByte:exitOffset;
 const target=f=>f.kind==='loop'?next(f.start+1):next(f.end+1);
 for(let i=0;i<decoded.length;i++){
  const n=decoded[i],edge=(kind,offset)=>edges.push({fromByte:n.startByte,toByte:offset,kind});
  if(n.op==='br')edge('BRANCH',target(n.targetFrame));
  else if(n.op==='br_if'){edge('BRANCH_TAKEN',target(n.targetFrame));edge('BRANCH_NOT_TAKEN',next(i+1));}
  else if(n.op==='if'){edge('IF_TRUE',next(i+1));edge('IF_FALSE',n.frame.elseIndex===null?next(n.frame.end+1):next(n.frame.elseIndex+1));}
  else if(n.op==='else')edge('ELSE_SKIP',next(n.frame.end+1));
  else if(n.op==='return'||n.op==='end'&&n.frame.kind==='function')edge('FUNCTION_EXIT',exitOffset);
  else edge('FALLTHROUGH',next(i+1));
 }
 return {instructions:decoded.map(({frame,targetFrame,...n})=>n),controlFrames:frames.map(f=>({kind:f.kind,startByte:f.start<0?decoded[0].startByte:decoded[f.start].startByte,endByte:decoded[f.end].startByte,elseByte:f.elseIndex===null?null:decoded[f.elseIndex].startByte})),edges,exitByte:exitOffset};
}
export async function observeClosedWasmControlFlow(input={}){
 if(!input||Object.keys(input).some(k=>!['source','path','sourceSha256','revisionSha256','expectedToolchainSha256'].includes(k))||input.path!=='fixture.wat'||typeof input.source!=='string'||input.source.length<1||input.source.length>8192||!/^([\x0a\x20-\x7e])*$/.test(input.source)||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256}=input,expected=admit(source);
 if(!expected)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerWasmControlFlow();}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const scope={path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash('closed-wat-native-structured-control-v1')};
 let module;
 try{
  const wabt=await wabtFactory();
  try{
   module=wabt.parseWat(path,source);
   module.resolveNames();module.validate();
  }catch(error){
   const m=/fixture\.wat:(\d+):(\d+): error: ([^\r\n]+)/.exec(String(error.message));
   const rows=source.split('\n'),line=Number(m?.[1]),column=Number(m?.[2]);
   if(!m||line<1||line>rows.length||column<1||column>rows[line-1].length+1||m[3].length>1024)return blocked('NATIVE_REJECTION_UNCONFIRMED');
   return {status:'NATIVE_VALIDATION_REJECTED',scope,diagnostics:[{path,line,column,message:m[3]}],...flags};
  }
  const binary=module.toBinary({log:false,write_debug_names:false}).buffer;
  if(!WebAssembly.validate(binary))return blocked('ENGINE_VALIDATION_MISMATCH');
  const native=new WebAssembly.Module(binary),imports=WebAssembly.Module.imports(native),exports=WebAssembly.Module.exports(native);
  if(imports.length||exports.length!==1||exports[0].name!=='probe'||exports[0].kind!=='function')return blocked('ENGINE_INTERFACE_MISMATCH');
  const observation=decoder(binary,expected);
  if((await registerWasmControlFlow()).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  return {status:'CONTROL_FLOW_OBSERVED',scope,binarySha256:hash(binary),observation,observationSha256:hash(JSON.stringify(observation)),...flags,limitations:['Actual WABT-assembled V8-validated core binary structured instruction offsets, branch label resolution and static edges; source positions from verified instruction sequence','No instantiation, execution, dynamic reachability, termination or whole-module proof']};
 }catch{return blocked('OBSERVATION_UNCONFIRMED');}finally{module?.destroy();}
}
