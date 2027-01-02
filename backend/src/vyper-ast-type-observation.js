import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {isAbsolute,join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const ids=new Set(['uint256','bool','type-error']);
const keys=new Set(['fixtureId','revisionSha256','expectedToolchainSha256','signal']);
const flags={executed:false,executedCustomerSource:false,realChainUsed:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const version='0.4.3+commit.bff19ea2';
const filename='fixture.vy';
function fixture(id){
 if(!ids.has(id))throw Error('Unknown Vyper fixture');
 const t=id==='bool'?'bool':'uint256';
 return '# pragma version 0.4.3\n\n@internal\n@pure\ndef pick(a: '+t+') -> '+t+':\n    return '+(t==='bool'?'not a':'a + 1')+'\n\n@external\n@pure\ndef caller(x: '+t+') -> '+t+':\n    local: '+t+' = self.pick('+(id==='type-error'?'True':'x')+')\n    return local\n';
}
export const registeredVyperFixtureSource=id=>fixture(id);

async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Absolute enrolled Python required');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>128*1024*1024)throw Error('Artifact budget');
 const digest=createHash('sha256');let size=0;
 for await(const chunk of createReadStream(resolved)){size+=chunk.length;if(size>128*1024*1024)throw Error('Artifact budget');digest.update(chunk);}
 const after=await lstat(resolved);
 if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:digest.digest('hex')};
}
// Fixed, non-customer helper identifies installed Vyper package content and
// dependency versions. Package contents are hashed, external dependency
// binaries are not claimed as independently pinned or fully qualified.
const packageProbe=`
import hashlib, importlib.metadata as m, json, pathlib, vyper
assert m.version("vyper") == "0.4.3"
root=pathlib.Path(vyper.__file__).resolve().parent
h=hashlib.sha256(); total=0; count=0
for f in sorted(root.rglob("*")):
 if "__pycache__" in f.parts or not f.is_file(): continue
 assert not f.is_symlink()
 count+=1; total+=f.stat().st_size
 assert count<=1500 and total<=20*1024*1024
 h.update(str(f.relative_to(root)).encode()+b"\\0"+hashlib.sha256(f.read_bytes()).digest())
assert count>0
print(json.dumps({"packageSha256":h.hexdigest(),"files":count,"dependencies":sorted((x.metadata["Name"].lower(),x.version) for x in m.distributions())},sort_keys=True,separators=(",",":")))`;
export async function registerVyperAstToolchain({signal}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Vyper unavailable');
 const launcher=process.env.TESTLAB_EVM_PYTHON;
 const binary=await pin(launcher);
 // Preserve the original venv invocation path rather than dereferencing it
 // to the system interpreter, and pin its environment configuration too.
 const venv=await pin(join(dirname(dirname(launcher)),'pyvenv.cfg'));
 const cwd=await mkdtemp(join(tmpdir(),'testlab-vyper-identity-'));
 try{
  const v=await runBoundedProcess({binary:launcher,args:['-I','-B','-m','vyper','--version'],cwd,signal,timeoutMs:8000,outputLimit:4000});
  if(!good(v)||v.output.trim()!==version)throw Error('Vyper version mismatch');
  const p=await runBoundedProcess({binary:launcher,args:['-I','-B','-c',packageProbe],cwd,signal,timeoutMs:10000,outputLimit:32000});
  if(!good(p))throw Error('Package observation unavailable');
  const manifest=JSON.parse(p.output);
  if(!sha.test(manifest.packageSha256)||!Number.isInteger(manifest.files)||manifest.files<1||manifest.files>1500||!Array.isArray(manifest.dependencies))throw Error('Package observation invalid');
  const identity={schemaVersion:1,compiler:'vyper',version,launcher,binary,venv,packageSha256:manifest.packageSha256,distributionVersionsSha256:hash(JSON.stringify(manifest.dependencies))};
  return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
 }finally{await rm(cwd,{recursive:true,force:true});}
}
const expect=(condition,message)=>{if(!condition)throw Error(message);};
function span(node,source){
 const m=/^(0|[1-9]\d*):([1-9]\d*):0$/.exec(node?.src??'');
 expect(m,'Source range missing');const startByte=Number(m[1]),endByte=startByte+Number(m[2]);
 expect(Number.isSafeInteger(startByte)&&Number.isSafeInteger(endByte)&&endByte<=source.length,'Invalid source span');
 return {startByte,endByte};
}
function scalar(node){
 const t=node?.type;
 expect(t?.name==='bool'||t?.name==='uint256'&&t.typeclass==='integer'&&t.bits===256&&t.is_signed===false,'Missing attributed scalar type');
 return t.name;
}
function annotation(node,source){
 const range=span(node,source),type=node.id;
 expect(node.ast_type==='Name'&&['bool','uint256'].includes(type)&&source.slice(range.startByte,range.endByte)===type,'Invalid type annotation');
 return {type,...range};
}
function declPointer(pointer,id){return pointer?.node_id===id&&pointer.source_id===0;}
function reference(node,target,source){
 const range=span(node,source);
 expect(node.ast_type==='Name'&&node.id===target.name&&scalar(node)===target.type&&source.slice(range.startByte,range.endByte)===target.name,'Identifier source/type mismatch');
 const reads=node.variable_reads;
 expect(Array.isArray(reads)&&reads.length===1&&reads[0].name===target.name&&declPointer(reads[0].decl_node,target.declarationId)&&reads[0].access_path?.length===0,'Compiler declaration reference mismatch');
 return {name:target.name,type:target.type,declarationId:target.declarationId,...range};
}
// Only one enrolled two-function module shape, no imported or arbitrary AST.
// Vyper annotated_ast contains physical spans and explicit decl_node/type_decl_node
// pointers. Resolve them rather than infer a target from a spelling.
export function parseRegisteredVyperAst(raw,fixtureId,{expectedResolvedPath}={}){
 expect(fixtureId==='uint256'||fixtureId==='bool','Unregistered successful fixture');
 expect(typeof raw==='string'&&Buffer.byteLength(raw)<=65536,'AST budget');
 const document=JSON.parse(raw),root=document.ast,source=fixture(fixtureId);
 expect(document.contract_name===filename&&Array.isArray(document.imports)&&document.imports.length===0&&root?.ast_type==='Module'&&root.source_id===0&&root.path===filename&&root.source_sha256sum===hash(source),'Source inventory mismatch');
 if(expectedResolvedPath!==undefined)expect(root.resolved_path===expectedResolvedPath,'Resolved source path mismatch');
 const seen=new Set(),stack=[root];let visits=0;
 while(stack.length){
  const v=stack.pop();if(!v||typeof v!=='object')continue;
  expect(++visits<=2000,'AST budget');
  if(v.ast_type){expect(Number.isSafeInteger(v.node_id)&&v.node_id>=0&&!seen.has(v.node_id),'Duplicate AST declaration');seen.add(v.node_id);}
  for(const item of Object.values(v))if(item&&typeof item==='object')stack.push(item);
 }
 expect(root.body?.length===2&&root.body.every(f=>f.ast_type==='FunctionDef'),'Unexpected function inventory');
 const [pick,caller]=root.body;
 const functions=root.body.map((fn,index)=>{
  const name=index===0?'pick':'caller',argument=index===0?'a':'x',decorator=index===0?'internal':'external';
  expect(fn.name===name&&fn.decorator_list?.length===2&&fn.decorator_list[0].id===decorator&&fn.decorator_list[1].id==='pure','Unexpected function shape');
  expect(fn.args?.args?.length===1&&fn.args.defaults?.length===0&&fn.args.default===null,'Unexpected parameter inventory');
  const param=fn.args.args[0];
  const paramType=annotation(param.annotation,source),result=annotation(fn.returns,source);
  expect(param.ast_type==='arg'&&param.arg===argument&&paramType.type===fixtureId&&result.type===fixtureId,'Signature mismatch');
  return {name,declarationId:fn.node_id,visibility:decorator,parameter:{name:argument,declarationId:param.node_id,type:fixtureId,...span(param,source)},result,...span(fn,source)};
 });
 expect(pick.body?.length===1&&pick.body[0].ast_type==='Return','Unexpected pick body');
 const expression=pick.body[0].value;expect(scalar(expression)===fixtureId,'Pick return type mismatch');
 if(fixtureId==='uint256'){
  expect(expression.ast_type==='BinOp'&&expression.op?.ast_type==='Add'&&expression.right?.ast_type==='Int'&&expression.right.value===1&&scalar(expression.right)==='uint256','Expected attributed addition');
  functions[0].bodyReference=reference(expression.left,functions[0].parameter,source);
 }else{
  expect(expression.ast_type==='UnaryOp'&&expression.op?.ast_type==='Not','Expected attributed negation');
  functions[0].bodyReference=reference(expression.operand,functions[0].parameter,source);
 }
 expect(caller.body?.length===2&&caller.body[0].ast_type==='AnnAssign'&&caller.body[1].ast_type==='Return','Unexpected caller body');
 const [assigned,returned]=caller.body;
 const localAnnotation=annotation(assigned.annotation,source);
 expect(localAnnotation.type===fixtureId,'Local declared type mismatch');
 const local={name:'local',type:fixtureId,declarationId:assigned.node_id,...span(assigned,source)};
 const localReference=reference(assigned.target,local,source);
 const call=assigned.value,selector=call?.func;
 expect(call?.ast_type==='Call'&&call.args?.length===1&&call.keywords?.length===0&&scalar(call)===fixtureId,'Unexpected call result');
 expect(selector?.ast_type==='Attribute'&&selector.attr==='pick'&&selector.value?.ast_type==='Name'&&selector.value.id==='self'&&selector.type?.typeclass==='contract_function'&&selector.type.name==='pick'&&declPointer(selector.type.type_decl_node,pick.node_id),'Compiler direct function binding mismatch');
 const selectorRange=span(selector,source);expect(source.slice(selectorRange.startByte,selectorRange.endByte)==='self.pick','Call target source mismatch');
 const argumentReference=reference(call.args[0],functions[1].parameter,source),returnReference=reference(returned.value,local,source);
 return {functions,local,localReference,calls:[{callerDeclarationId:caller.node_id,targetDeclarationId:pick.node_id,argumentReference,resultType:scalar(call),selectorRange,...span(call,source)}],returnReference};
}
export async function observeRegisteredVyperAst(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||!ids.has(input.fixtureId)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {fixtureId,revisionSha256,expectedToolchainSha256,signal}=input;
 if(signal?.aborted)return blocked('CANCELLED');
 let tool;try{tool=await registerVyperAstToolchain({signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const source=fixture(fixtureId),cwd=await mkdtemp(join(tmpdir(),'testlab-vyper-ast-')),args=['-I','-B','-m','vyper','-f','annotated_ast',filename];
 const scope={revisionSha256,sourceSha256:hash(source),configurationSha256:hash(JSON.stringify(args)),toolchainSha256:expectedToolchainSha256};
 try{
  const path=join(cwd,filename);await writeFile(path,source,{mode:0o600,flag:'wx'});
  const r=await runBoundedProcess({binary:tool.launcher,args,cwd,signal,timeoutMs:15000,outputLimit:65536});
  if(signal?.aborted)return blocked('CANCELLED');
  if(hash(await readFile(path))!==scope.sourceSha256||(await registerVyperAstToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  if(!good(r)){
   if(fixtureId==='type-error'&&r.status==='COMMAND_FAILED'&&r.exitCode!==0&&r.terminationConfirmed&&!r.outputTruncated&&r.output.includes('vyper.exceptions.TypeMismatch: Expected uint256 but literal can only be cast as bool.')&&r.output.includes('contract "fixture.vy:11"'))return {status:'COMPILER_TYPE_REJECTED',scope,diagnostic:'BOOL_TO_UINT256',...flags};
   return blocked('COMPILER_UNCONFIRMED');
  }
  if(fixtureId==='type-error')return blocked('NEGATIVE_ACCEPTED');
  const observation=parseRegisteredVyperAst(r.output,fixtureId,{expectedResolvedPath:await realpath(path)});
  return {status:'TYPES_OBSERVED',scope,artifactSha256:hash(r.output),observationSha256:hash(JSON.stringify(observation)),observation,...flags,limitations:['Enrolled two-function Vyper annotated AST only','Local interpreter, package bytes and dependency version observations; not full independent dependency custody','No submitted source, arbitrary name resolution, bytecode execution, real chain, deployment or proof']};
 }catch{return blocked('OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
