import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,readFile,realpath,mkdtemp,mkdir,rm,writeFile} from 'node:fs/promises';
import {dirname,isAbsolute,join} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {registerPythonIntervalToolchain} from './python-interval-analysis.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const helper=fileURLToPath(new URL('../tools/python-bytecode-provenance.py',import.meta.url));
export const FIXED_PYTHON_BYTECODE_SOURCE=`def branch(x):
    if x > 0:
        return x + 1
    return x - 1

def loop(n):
    total = 0
    for x in range(n):
        total += x
    return total

def safe_div(x):
    try:
        return 8 // x
    except ZeroDivisionError:
        return 0
`;
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF',scope:'FIXED_CPYTHON_3128_BYTECODE_PROVENANCE'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=x=>x.status==='COMMAND_SUCCEEDED'&&x.exitCode===0&&x.terminationConfirmed&&!x.outputTruncated;
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Path pin required');
 const resolved=await realpath(path),st=await lstat(resolved);if(!st.isFile()||st.size<1||st.size>512*1024*1024)throw Error('Pin budget');
 let bytes=0;const h=createHash('sha256');for await(const b of createReadStream(resolved)){bytes+=b.length;if(bytes>512*1024*1024)throw Error('Pin budget');h.update(b);}
 const after=await lstat(resolved);if(bytes!==st.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>st[k]!==after[k]))throw Error('Pin changed');
 return {path:resolved,sha256:h.digest('hex')};
}
export function inspectFixedPythonPycHeader(bytes,expectedMagic,expectedSourceHash){
 if(!(bytes instanceof Uint8Array)||bytes.length<17||bytes.length>32768||!/^[a-f0-9]{8}$/.test(expectedMagic??'')||!/^[a-f0-9]{16}$/.test(expectedSourceHash??''))throw Error('Invalid pyc header request');
 const b=Buffer.from(bytes),magic=b.subarray(0,4).toString('hex'),flags=b.readUInt32LE(4),sourceHash=b.subarray(8,16).toString('hex');
 if(magic!==expectedMagic||flags!==3||sourceHash!==expectedSourceHash)throw Error('Fixed checked-hash pyc header mismatch');
 return {magic,flags,sourceHash,artifactSha256:hash(b),payloadSha256:hash(b.subarray(16)),artifactBytes:b.length};
}
export async function registerFixedPythonBytecodeToolchain({signal,pythonPath}={}){
 const base=await registerPythonIntervalToolchain({signal,pythonPath}),worker=await pin(helper);
 const native=await runBoundedProcess({binary:base.python.path,args:['-I','-S','-B',worker.path,'--pins'],signal,timeoutMs:5000,outputLimit:32000});
 if(!good(native))throw Error('Native bytecode tooling unavailable');
 const info=JSON.parse(native.output);
 if(!/^[a-f0-9]{8}$/.test(info.magic??'')||! /^[a-f0-9]{16}$/.test(info.sourceHash??'')||!Array.isArray(info.paths)||info.paths.length!==6||new Set(info.paths).size!==info.paths.length)throw Error('Invalid native module inventory');
 const root=dirname(dirname(base.python.path)),modules=[];
 for(const path of info.paths){if(path!==base.python.path&&!path.startsWith(root+'/lib/'))throw Error('Unenrolled Python bytecode module');modules.push(await pin(path));}
 if(!modules.some(p=>p.path===base.python.path&&p.sha256===base.python.sha256))throw Error('Runtime mismatch');
 const identity={base,worker,modules,magic:info.magic,sourceHash:info.sourceHash,sourceSha256:hash(FIXED_PYTHON_BYTECODE_SOURCE),configuration:'CPYTHON_3128_FIXED_CHECKED_HASH_PYC_OPT_0_NO_EXECUTION'};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
const boundedInt=(x,max=32768)=>Number.isSafeInteger(x)&&x>=0&&x<=max;
const nullableInt=x=>x===null||boundedInt(x);
function validateCode(code){
 if(!Array.isArray(code)||code.length!==4||JSON.stringify(code.map(c=>c.name))!==JSON.stringify(['<module>','branch','loop','safe_div']))throw Error('Invalid code structure');
 for(const c of code){
  if(c.name!==c.qualname||!boundedInt(c.args,1)||!boundedInt(c.firstLine,100)||!sha.test(c.codeSha256??'')||!Array.isArray(c.instructions)||!c.instructions.length||c.instructions.length>256||!Array.isArray(c.branches)||!Array.isArray(c.exceptions)||!Array.isArray(c.lines)||c.branches.length>256||c.exceptions.length>256||c.lines.length>1024)throw Error('Code budget');
  let prev=-1;const offsets=new Set();
  for(const i of c.instructions){
   if(!boundedInt(i.offset,4096)||i.offset<=prev||!boundedInt(i.opcode,255)||!/^[_A-Z0-9]{1,64}$/.test(i.opname??'')||![i.line,i.endLine,i.column,i.endColumn].every(nullableInt))throw Error('Invalid instruction');
   offsets.add(i.offset);prev=i.offset;
  }
  if(!offsets.has(0)||c.branches.some(e=>!offsets.has(e.source)||!offsets.has(e.target))||c.exceptions.some(e=>!offsets.has(e.start)||!offsets.has(e.target)||!boundedInt(e.end,4096)||e.end<=e.start||!boundedInt(e.depth,64)||typeof e.lasti!=='boolean'))throw Error('Invalid control boundaries');
  let cursor=0;for(const l of c.lines){if(l.start!==cursor||!boundedInt(l.end,4096)||l.end<l.start||!nullableInt(l.line))throw Error('Invalid line coverage');cursor=l.end;}
  if(cursor<=prev||c.exceptions.some(e=>e.end!==cursor&&!offsets.has(e.end)))throw Error('Invalid code extent');
 }
 if(!code[1].branches.length||!code[2].branches.some(b=>b.target<b.source)||!code[3].exceptions.length)throw Error('Expected fixed controls absent');
 return code;
}
async function observeOne(tool,cwd,signal){
 const source=join(cwd,'fixture.py'),out=join(cwd,'fixture.pyc');
 await writeFile(source,FIXED_PYTHON_BYTECODE_SOURCE,{mode:0o600,flag:'wx'});
 const r=await runBoundedProcess({binary:tool.base.python.path,args:['-I','-S','-B',tool.worker.path,source,out],cwd,signal,timeoutMs:10000,outputLimit:131072});
 if(!good(r))throw Error('Native inspection unconfirmed');
 const observed=JSON.parse(r.output),st=await lstat(out);
 if(observed.status!=='FIXED_PYTHON_BYTECODE_MATCHED'||!st.isFile()||st.nlink!==1||st.size<17||st.size>32768)throw Error('Invalid native report');
 const a=await readFile(out),header=inspectFixedPythonPycHeader(a,tool.magic,tool.sourceHash);
 for(const [k,v] of Object.entries(header))if(observed[k]!==v)throw Error('Native artifact mismatch');
 if((await pin(out)).sha256!==header.artifactSha256||hash(await readFile(source))!==tool.sourceSha256)throw Error('Artifact changed');
 const code=validateCode(observed.code);
 return {header,code,projectionSha256:hash(JSON.stringify(code))};
}
export async function observeFixedPythonBytecode(input={},options={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return blocked('INVALID_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerFixedPythonBytecodeToolchain({...options,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const root=await mkdtemp(join(tmpdir(),'testlab-python-bytecode-'));
 try{
  const a=join(root,'first'),b=join(root,'second');await mkdir(a,{mode:0o700});await mkdir(b,{mode:0o700});
  const first=await observeOne(tool,a,signal),second=await observeOne(tool,b,signal);
  if(signal?.aborted||JSON.stringify(first)!==JSON.stringify(second)||(await registerFixedPythonBytecodeToolchain({...options,signal})).toolchainSha256!==expectedToolchainSha256)return blocked('REPRODUCTION_UNCONFIRMED');
  return {status:'FIXED_PYTHON_BYTECODE_MATCHED',revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,...first,reproducedArtifactSha256:second.header.artifactSha256,...flags};
 }catch{return blocked('BYTECODE_PROVENANCE_UNCONFIRMED');}finally{await rm(root,{recursive:true,force:true});}
}
export function createFixedPythonBytecodeSampleAdapter(options={}){
 if(Object.keys(options).sort().join(',')!=='binary,expectedToolchainSha256'||typeof options.binary!=='string'||!isAbsolute(options.binary)||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned Python bytecode toolchain required');
 const {binary,expectedToolchainSha256}=options;
 const bind=sample=>{
  if(sample?.path!=='fixture.py'||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||!Buffer.from(sample.source).equals(Buffer.from(FIXED_PYTHON_BYTECODE_SOURCE)))throw Error('Exact fixed Python bytecode sample required');
  return {path:sample.path,source:Buffer.from(sample.source),sourceSha256:hash(sample.source),revisionSha256:sample.revisionSha256};
 };
 const evidence=(bound,status,artifactSha256,projectionSha256)=>({schemaVersion:1,status,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,artifactSha256,projectionSha256,...flags});
 return {id:'isolated-fixed-python-bytecode',language:'python',mode:'fixed-bytecode-provenance',toolchain:'python-bytecode:'+expectedToolchainSha256,passingStatuses:Object.freeze(['PYTHON_BYTECODE_MATCHED']),bind,
  canonicalize(report,bound){if(!report||!['PYTHON_BYTECODE_MATCHED','BLOCKED'].includes(report.status))return null;const d=[report.artifactSha256,report.projectionSha256];if(report.status==='BLOCKED'?d.some(x=>x!==null):d.some(x=>typeof x!=='string'||!sha.test(x)))return null;const r=evidence(bound,report.status,...d);return JSON.stringify(r)===JSON.stringify(report)?r:null;},
  async observe(bound){const r=await observeFixedPythonBytecode({revisionSha256:bound.revisionSha256,expectedToolchainSha256},{pythonPath:binary});if(r.status!=='FIXED_PYTHON_BYTECODE_MATCHED')return evidence(bound,'BLOCKED',null,null);if(r.sourceSha256!==bound.sourceSha256||r.revisionSha256!==bound.revisionSha256||r.toolchainSha256!==expectedToolchainSha256||r.header.artifactSha256!==r.reproducedArtifactSha256)throw Error('Unbound Python bytecode observation');return evidence(bound,'PYTHON_BYTECODE_MATCHED',r.header.artifactSha256,r.projectionSha256);}
 };
}
