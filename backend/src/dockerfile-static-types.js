import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {readFile,realpath,lstat} from 'node:fs/promises';
import {dirname,join} from 'node:path';
const require=createRequire(import.meta.url),{DockerfileParser}=require('dockerfile-ast');
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,builtImage:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
export async function registerDockerfileStaticTypeToolchain(){
 const entry=await realpath(require.resolve('dockerfile-ast'));let root=dirname(entry),pkg=null;
 for(let i=0;i<6;i++){try{const p=JSON.parse(await readFile(join(root,'package.json'),'utf8'));if(p.name==='dockerfile-ast'){pkg=p;break;}}catch{}root=dirname(root);}
 if(pkg?.version!=='0.7.1')throw Error('Unregistered Dockerfile parser');
 const components=[];
 for(const path of [entry,join(root,'package.json')]){
  const s=await lstat(path);if(!s.isFile()||s.size<1||s.size>4*1024*1024)throw Error('Parser artifact budget');
  components.push({role:path===entry?'entry':'package',sha256:hash(await readFile(path))});
 }
 const identity={schemaVersion:1,version:pkg.version,components};return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
const keys=new Set(['source','path','sourceSha256','revisionSha256','expectedToolchainSha256','signal']);
function dirPath(value){
 return typeof value==='string'&&value.length<=128&&/^\/(?:[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*)?$/.test(value);
}
function number(value,max,min=0){
 if(!/^\d{1,10}$/.test(value))return null;
 const n=Number(value);return Number.isSafeInteger(n)&&n>=min&&n<=max?n:null;
}
export async function observeDockerfileStaticTypes(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||input.path!=='Dockerfile'||typeof input.source!=='string'||input.source.length<1||input.source.length>8192||!/^([\x0a\x20-\x7e])*$/.test(input.source)||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input;
 if(signal?.aborted)return blocked('CANCELLED');
 const rows=source.split('\n');if(rows.at(-1)==='')rows.pop();
 if(rows[0]!=='FROM scratch'||rows.length<2||rows.length>32||rows.some(r=>!r||r.length>240))return blocked('SOURCE_ADMISSION_REJECTED');
 const allowed=new Set(['FROM','ARG','ENV','EXPOSE','USER','WORKDIR','VOLUME','STOPSIGNAL']);
 if(rows.some((r,i)=>!allowed.has(r.split(' ')[0])||(i>0&&r.startsWith('FROM '))||/[\\$\x60]/.test(r)))return blocked('SOURCE_ADMISSION_REJECTED');
 let pin;try{pin=await registerDockerfileStaticTypeToolchain();}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(pin.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const scope={path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash('dockerfile-scratch-static-typed-domains-v1')};
 try{
  const instructions=DockerfileParser.parse(source).getInstructions(),starts=[];let offset=0;
  for(const row of rows){starts.push(offset);offset+=row.length+1;}
  if(instructions.length!==rows.length)throw Error('Native instruction count mismatch');
  const fields=[],diagnostics=[],declared=new Set();
  const span=r=>{if(!r||r.start.line!==r.end.line||r.start.line<0||r.start.line>=rows.length||r.start.character<0||r.end.character<=r.start.character||r.end.character>rows[r.start.line].length)throw Error('Native range');return {path,startByte:starts[r.start.line]+r.start.character,endByte:starts[r.end.line]+r.end.character};};
  const observe=(instruction,domain,typedValue,range,issue)=>{const raw=source.slice(range.startByte,range.endByte);if(issue)diagnostics.push({code:issue,instruction,range,raw});else fields.push({instruction,domain,typedValue,range,raw});};
  for(const [i,ins] of instructions.entries()){
   const kind=ins.getKeyword(),ir=span(ins.getRange());
   if(source.slice(ir.startByte,ir.endByte)!==rows[i]||!allowed.has(kind)||kind!==rows[i].split(' ')[0])throw Error('Native instruction binding mismatch');
   const args=ins.getArguments().map(arg=>({value:arg.getValue(),range:span(arg.getRange())}));
   if(args.some(x=>source.slice(x.range.startByte,x.range.endByte)!==x.value))throw Error('Native argument range mismatch');
   if(kind==='FROM'){if(args.length!==1||args[0].value!=='scratch')throw Error('External image');continue;}
   if(kind==='ARG'||kind==='ENV'){
    if(args.length!==1)throw Error('Outside single exact label');
    const a=args[0],m=/^([A-Z][A-Z0-9_]{0,31})=([A-Za-z0-9_.-]{1,64})$/.exec(a.value);
    if(!m){observe(kind,'declared-string',null,a.range,'INVALID_DECLARED_STRING');continue;}
    if(declared.has(kind+':'+m[1])){observe(kind,'declared-string',null,a.range,'DUPLICATE_DECLARATION');continue;}
    declared.add(kind+':'+m[1]);observe(kind,'declared-string',{name:m[1],value:m[2]},a.range);continue;
   }
   if(kind==='EXPOSE'){
    if(args.length<1||args.length>8)throw Error('Port arity');
    for(const a of args){const m=/^(\d{1,10})(?:\/(tcp|udp))?$/.exec(a.value),port=m?number(m[1],65535,1):null;
     observe(kind,'port-protocol',port===null?null:{port,protocol:m[2]??'tcp'},a.range,port===null?'INVALID_EXPOSE_PORT':undefined);
    }continue;
   }
   if(kind==='VOLUME'){
    if(typeof ins.getJSONStrings!=='function'||!ins.getOpeningBracket())throw Error('Outside JSON volume');
    const native=ins.getJSONStrings().map(x=>({raw:x.getValue(),range:span(x.getRange())}));
    let values;try{values=JSON.parse(rows[i].slice('VOLUME '.length));}catch{throw Error('Volume native JSON unconfirmed');}
    if(!Array.isArray(values)||values.length<1||values.length>8||native.length!==values.length)throw Error('Volume arity');
    for(const [j,n] of native.entries()){
     if(source.slice(n.range.startByte,n.range.endByte)!==n.raw||JSON.parse(n.raw)!==values[j])throw Error('Native JSON binding mismatch');
     observe(kind,'absolute-volume-path',values[j],n.range,!dirPath(values[j])?'INVALID_VOLUME_PATH':undefined);
    }continue;
   }
   if(args.length!==1)throw Error('Instruction arity');
   const a=args[0];
   if(kind==='USER'){
    const m=/^(\d{1,10}):(\d{1,10})$/.exec(a.value),uid=m?number(m[1],4294967294):null,gid=m?number(m[2],4294967294):null;
    observe(kind,'numeric-user-group',uid===null||gid===null?null:{uid,gid},a.range,uid===null||gid===null?'INVALID_USER_GROUP':undefined);
   }else if(kind==='WORKDIR')observe(kind,'absolute-workdir',a.value,a.range,!dirPath(a.value)?'INVALID_WORKDIR':undefined);
   else if(kind==='STOPSIGNAL'){
    const n=number(a.value,64,1),name=['SIGTERM','SIGINT','SIGHUP','SIGQUIT'].includes(a.value);
    observe(kind,'signal',name?a.value:n,a.range,!name&&n===null?'INVALID_STOP_SIGNAL':undefined);
   }
  }
  if(signal?.aborted||(await registerDockerfileStaticTypeToolchain()).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  const observation={fields,diagnostics};
  return {status:diagnostics.length?'STATIC_TYPE_DIAGNOSTICS':'STATIC_TYPES_OBSERVED',scope,observation,diagnostics,observationSha256:hash(JSON.stringify(observation)),...flags,
   limitations:['Actual dockerfile-ast parsed source operands with closed declared string, port/protocol, numeric user/group, absolute path and signal domain checks; no generalized Dockerfile type system','No daemon, image access, build, execution, external context or variable expansion']};
 }catch{return blocked('SOURCE_OR_OBSERVATION_UNCONFIRMED');}
}
