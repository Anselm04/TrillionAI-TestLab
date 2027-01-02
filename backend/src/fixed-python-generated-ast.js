import {createHash} from 'node:crypto';
import {lstat,readFile,realpath,mkdtemp,mkdir,rm,writeFile} from 'node:fs/promises';
import {dirname,isAbsolute,join} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {registerFixedPythonBytecodeToolchain} from './fixed-python-bytecode.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const helper=fileURLToPath(new URL('../tools/python-fixed-generated-ast.py',import.meta.url));
export const FIXED_PYTHON_GENERATED_SOURCE='def transform(x):\n    return (x + 2) * 3\n';
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Path required');
 const resolved=await realpath(path),before=await lstat(resolved,{bigint:true});
 if(!before.isFile()||before.size<1n||before.size>2n*1024n*1024n)throw Error('Pin budget');
 const data=await readFile(resolved),after=await lstat(resolved,{bigint:true});
 if(BigInt(data.length)!==before.size||['dev','ino','size','mtimeNs','ctimeNs'].some(k=>before[k]!==after[k]))throw Error('Pin changed');
 return {path:resolved,sha256:hash(data)};
}
export async function registerFixedPythonGeneratedToolchain({signal,pythonPath}={}){
 const native=await registerFixedPythonBytecodeToolchain({signal,pythonPath}),worker=await pin(helper);
 const r=await runBoundedProcess({binary:native.base.python.path,args:['-I','-S','-B',worker.path,'--pins'],signal,timeoutMs:5000,outputLimit:4096});
 if(!good(r))throw Error('Native AST module unavailable');
 const {astPath}=JSON.parse(r.output),root=dirname(dirname(native.base.python.path));
 if(typeof astPath!=='string'||!astPath.startsWith(root+'/lib/'))throw Error('Unenrolled AST module');
 const ast=await pin(astPath);
 const identity={native,worker,ast,sourceSha256:hash(FIXED_PYTHON_GENERATED_SOURCE),configuration:'FIXED_CPYTHON_AST_ORIGIN_AND_SYNTHETIC_SOURCE_NO_EXECUTION'};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
const eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
export function validFixedPythonGeneratedProjection(v){
 return v&&Object.keys(v).sort().join(',')==='codeDigests,emittedCallSpan,generatedSha256,mutationSpan,nativeCallSpan,nativeShapeSha256,originalSpan,syntheticHelperLine'&&
 eq(v.originalSpan,[2,2,16,17])&&eq(v.nativeCallSpan,v.originalSpan)&&eq(v.emittedCallSpan,[2,2,16,32])&&v.syntheticHelperLine===101&&eq(v.mutationSpan,[2,2,17,18])&&
 [v.generatedSha256,v.nativeShapeSha256].every(x=>typeof x==='string'&&sha.test(x))&&Array.isArray(v.codeDigests)&&v.codeDigests.length===2&&v.codeDigests.every(x=>typeof x==='string'&&sha.test(x));
}
async function run(tool,cwd,signal){
 const path=join(cwd,'fixture.py');await writeFile(path,FIXED_PYTHON_GENERATED_SOURCE,{mode:0o600,flag:'wx'});
 const r=await runBoundedProcess({binary:tool.native.base.python.path,args:['-I','-S','-B',tool.worker.path,path],cwd,signal,timeoutMs:10000,outputLimit:16384});
 if(!good(r)||hash(await readFile(path))!==tool.sourceSha256)throw Error('Native generation unconfirmed');
 const projection=JSON.parse(r.output);if(!validFixedPythonGeneratedProjection(projection))throw Error('Invalid generated origin');
 return projection;
}
export async function observeFixedPythonGenerated(input={},options={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return blocked('INVALID_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerFixedPythonGeneratedToolchain({...options,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const root=await mkdtemp(join(tmpdir(),'testlab-python-generated-'));
 try{
  const a=join(root,'first'),b=join(root,'second');await mkdir(a,{mode:0o700});await mkdir(b,{mode:0o700});
  const first=await run(tool,a,signal),second=await run(tool,b,signal);
  if(!eq(first,second)||(await registerFixedPythonGeneratedToolchain({...options,signal})).toolchainSha256!==expectedToolchainSha256||signal?.aborted)return blocked('REPRODUCTION_UNCONFIRMED');
  return {status:'PYTHON_GENERATED_ORIGIN_MATCHED',revisionSha256,sourceSha256:tool.sourceSha256,toolchainSha256:expectedToolchainSha256,projection:first,projectionSha256:hash(JSON.stringify(first)),...flags};
 }catch{return blocked('GENERATED_ORIGIN_UNCONFIRMED');}finally{await rm(root,{recursive:true,force:true});}
}
export function createFixedPythonGeneratedSampleAdapter(options={}){
 if(Object.keys(options).sort().join(',')!=='binary,expectedToolchainSha256'||typeof options.binary!=='string'||!isAbsolute(options.binary)||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned generated AST toolchain required');
 const {binary,expectedToolchainSha256}=options;
 const bind=sample=>{
  if(sample?.path!=='fixture.py'||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||!Buffer.from(sample.source).equals(Buffer.from(FIXED_PYTHON_GENERATED_SOURCE)))throw Error('Exact fixed generated AST fixture required');
  return {path:sample.path,source:Buffer.from(sample.source),sourceSha256:hash(sample.source),revisionSha256:sample.revisionSha256};
 };
 const evidence=(bound,status,projection,projectionSha256)=>({schemaVersion:1,status,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,projection,projectionSha256,...flags});
 return {id:'isolated-fixed-python-generated-ast',language:'python',mode:'fixed-generated-ast-origin',toolchain:'python-generated:'+expectedToolchainSha256,passingStatuses:Object.freeze(['PYTHON_GENERATED_ORIGIN_MATCHED']),bind,
  canonicalize(report,bound){if(!report||!['PYTHON_GENERATED_ORIGIN_MATCHED','BLOCKED'].includes(report.status))return null;if(report.status==='BLOCKED'?(report.projection!==null||report.projectionSha256!==null):(!validFixedPythonGeneratedProjection(report.projection)||hash(JSON.stringify(report.projection))!==report.projectionSha256))return null;const r=evidence(bound,report.status,report.projection,report.projectionSha256);return eq(r,report)?r:null;},
  async observe(bound){const r=await observeFixedPythonGenerated({revisionSha256:bound.revisionSha256,expectedToolchainSha256},{pythonPath:binary});if(r.status!=='PYTHON_GENERATED_ORIGIN_MATCHED')return evidence(bound,'BLOCKED',null,null);if(r.sourceSha256!==bound.sourceSha256||r.revisionSha256!==bound.revisionSha256||r.toolchainSha256!==expectedToolchainSha256)throw Error('Unbound generated observation');return evidence(bound,r.status,r.projection,r.projectionSha256);}
 };
}
