import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {isAbsolute,join} from 'node:path';
import {tmpdir} from 'node:os';
import {runBoundedProcess} from './bounded-process.js';

const SHA=/^[a-f0-9]{64}$/;
const SOLC_SHA='f3e987dc6ecebd4bd350c48edcbc320b46cf9e3109bd3fc3d88f1acaf4c428f7';
const SOLC_VERSION='0.8.30+commit.73712a01.Linux.g++';
const filename='Fixture.sol';
const ids=new Set(['uint256','bool','type-error']);
const acceptedKeys=new Set(['fixtureId','revisionSha256','expectedToolchainSha256','signal']);
const hash=v=>createHash('sha256').update(v).digest('hex');
const flags={executed:false,executedCustomerSource:false,realChainUsed:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const completed=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;

function fixture(id){
 if(!ids.has(id))throw Error('Unregistered Solidity fixture');
 const type=id==='bool'?'bool':'uint256';
 return '// SPDX-License-Identifier: MIT\npragma solidity 0.8.30;\ncontract Fixture {\n function pick(uint256 a) internal pure returns (uint256) { return a + 1; }\n function pick(bool flag) internal pure returns (bool) { return !flag; }\n function caller('+type+' x) external pure returns ('+type+') {\n   '+type+' local = pick('+(id==='type-error'?'false':'x')+');\n   return local;\n }\n}\n';
}

export const registeredSolidityFixtureSource=id=>fixture(id);

async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Enrolled compiler path missing');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>64*1024*1024)throw Error('Compiler budget');
 const digest=createHash('sha256');let size=0;
 for await(const chunk of createReadStream(resolved)){size+=chunk.length;if(size>64*1024*1024)throw Error('Compiler budget');digest.update(chunk);}
 const after=await lstat(resolved);
 if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Compiler changed');
 const sha256=digest.digest('hex');
 if(sha256!==SOLC_SHA)throw Error('Compiler pin mismatch');
 return {path:resolved,sha256};
}

export async function registerSolidityAstToolchain({signal}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Solidity compiler unavailable');
 const binary=await pin(process.env.TESTLAB_SOLC_BIN);
 const r=await runBoundedProcess({binary:binary.path,args:['--version'],timeoutMs:5000,outputLimit:4000,signal});
 if(!completed(r)||!r.output.split(/\r?\n/).includes('Version: '+SOLC_VERSION))throw Error('Compiler version mismatch');
 const identity={schemaVersion:1,compiler:'solc',binary,version:SOLC_VERSION};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}

function expect(condition,message){if(!condition)throw Error(message);}
function span(node,source){
 const m=/^(0|[1-9]\d*):([1-9]\d*):0$/.exec(node?.src??'');
 expect(m,'Missing fixture source range');
 const startByte=Number(m[1]),length=Number(m[2]),endByte=startByte+length;
 expect(Number.isSafeInteger(startByte)&&Number.isSafeInteger(endByte)&&endByte<=source.length,'Invalid fixture source range');
 return {startByte,endByte};
}
function type(node){
 const value=node?.typeDescriptions?.typeString;
 expect(['uint256','bool'].includes(value)&&node.typeDescriptions.typeIdentifier==='t_'+value,'Unrecognized compiler scalar type');
 return value;
}
function list(array,kind,count){
 expect(Array.isArray(array)&&array.length===count&&array.every(n=>n?.nodeType===kind),'Unexpected '+kind+' inventory');
 return array;
}
function nameRange(node,source){
 const range=span({src:node.nameLocation},source);
 expect(source.slice(range.startByte,range.endByte)===node.name,'Declaration name range mismatch');
 return range;
}
function declaration(node,source){
 expect(node?.nodeType==='VariableDeclaration'&&node.stateVariable===false&&Number.isSafeInteger(node.id),'Unexpected declaration');
 const declaredType=type(node);
 expect(node.typeName?.nodeType==='ElementaryTypeName'&&type(node.typeName)===declaredType,'Type node disagreement');
 return {declarationId:node.id,name:node.name,type:declaredType,...span(node,source),...(node.name?{nameRange:nameRange(node,source)}:{})};
}
function reference(node,target,source){
 expect(node?.nodeType==='Identifier'&&node.referencedDeclaration===target.declarationId&&node.name===target.name&&type(node)===target.type,'Identifier declaration or type mismatch');
 const range=span(node,source);
 expect(source.slice(range.startByte,range.endByte)===target.name,'Identifier source mismatch');
 return {declarationId:node.referencedDeclaration,name:node.name,type:type(node),...range};
}

// Accept only the registered contract's complete AST shape. The observed
// declaration IDs, attributed types and physical source spans come from solc,
// not from a source-token guess. Unknown or altered artifact shapes fail closed.
export function parseRegisteredSolidityAst(raw,fixtureId){
 expect(fixtureId==='uint256'||fixtureId==='bool','Unregistered successful AST fixture');
 expect(typeof raw==='string'&&Buffer.byteLength(raw)<=65536,'AST budget');
 const source=fixture(fixtureId),document=JSON.parse(raw);
 expect(typeof document.version==='string'&&document.version===SOLC_VERSION&&Array.isArray(document.sourceList)&&document.sourceList.length===1&&document.sourceList[0]===filename,'Unexpected compiler/source inventory');
 expect(document.sources&&Object.keys(document.sources).length===1&&document.sources[filename]?.id===0,'Unexpected source map');
 const root=document.sources[filename].AST;
 expect(root?.nodeType==='SourceUnit'&&root.absolutePath===filename,'Unexpected source unit');
 // Prevent duplicate node IDs and over-budget artifacts before using IDs as references.
 const nodeIds=new Set(),stack=[root];let visited=0;
 while(stack.length){
  const value=stack.pop();if(!value||typeof value!=='object')continue;
  expect(++visited<=2000,'AST node budget');
  if(value.nodeType){
   expect(Number.isSafeInteger(value.id)&&value.id>0&&!nodeIds.has(value.id),'Duplicate or invalid AST node ID');
   nodeIds.add(value.id);
  }
  for(const entry of Object.values(value))if(entry&&typeof entry==='object')stack.push(entry);
 }
 expect(Array.isArray(root.nodes)&&root.nodes.length===2&&root.nodes[0]?.nodeType==='PragmaDirective','Unexpected top-level nodes');
 const contract=root.nodes[1];
 expect(contract?.nodeType==='ContractDefinition'&&contract.name==='Fixture'&&contract.contractKind==='contract'&&contract.baseContracts?.length===0,'Unexpected contract');
 const funcs=list(contract.nodes,'FunctionDefinition',3);
 const declarations=funcs.map(fn=>{
  expect(fn.kind==='function'&&fn.stateMutability==='pure'&&fn.implemented===true&&fn.body?.nodeType==='Block','Unexpected function declaration');
  const [param]=list(fn.parameters?.parameters,'VariableDeclaration',1),[result]=list(fn.returnParameters?.parameters,'VariableDeclaration',1);
  expect(param.scope===fn.id&&result.scope===fn.id,'Parameter scope mismatch');
  return {declarationId:fn.id,name:fn.name,visibility:fn.visibility,parameter:declaration(param,source),result:declaration(result,source),...span(fn,source),nameRange:nameRange(fn,source)};
 });
 const [uintPick,boolPick,caller]=declarations;
 for(const [index,expected,paramName,operator] of [[0,'uint256','a','+'],[1,'bool','flag','!']]){
  const fn=funcs[index],decl=declarations[index];
  expect(decl.name==='pick'&&decl.visibility==='internal'&&decl.parameter.name===paramName&&decl.parameter.type===expected&&decl.result.type===expected,'Overload signature mismatch');
  const [returned]=list(fn.body.statements,'Return',1);
  expect(returned.functionReturnParameters===fn.returnParameters.id,'Return scope mismatch');
  const expression=returned.expression;
  expect(type(expression)===expected&&expression.operator===operator,'Overload body type mismatch');
  if(index===0){
   expect(expression.nodeType==='BinaryOperation'&&expression.rightExpression?.nodeType==='Literal'&&expression.rightExpression.value==='1'&&expression.rightExpression.typeDescriptions?.typeString==='int_const 1','Expected typed addition');
   decl.bodyReference=reference(expression.leftExpression,decl.parameter,source);
  }else{
   expect(expression.nodeType==='UnaryOperation'&&expression.prefix===true,'Expected typed negation');
   decl.bodyReference=reference(expression.subExpression,decl.parameter,source);
  }
 }
 expect(caller.name==='caller'&&caller.visibility==='external'&&caller.parameter.name==='x'&&caller.parameter.type===fixtureId&&caller.result.type===fixtureId,'Caller signature mismatch');
 const [assigned,returned]=funcs[2].body.statements??[];
 expect(funcs[2].body.statements.length===2&&assigned?.nodeType==='VariableDeclarationStatement'&&returned?.nodeType==='Return','Unexpected caller body');
 const [variable]=list(assigned.declarations,'VariableDeclaration',1),local=declaration(variable,source);
 expect(local.name==='local'&&local.type===fixtureId&&variable.scope===funcs[2].body.id&&assigned.assignments?.length===1&&assigned.assignments[0]===local.declarationId,'Local binding mismatch');
 const call=assigned.initialValue,selector=call?.expression,target=fixtureId==='uint256'?uintPick:boolPick;
 expect(call?.nodeType==='FunctionCall'&&call.kind==='functionCall'&&type(call)===fixtureId&&selector?.nodeType==='Identifier'&&selector.name==='pick'&&selector.referencedDeclaration===target.declarationId,'Overload target mismatch');
 expect(selector.overloadedDeclarations?.length===2&&selector.overloadedDeclarations.includes(uintPick.declarationId)&&selector.overloadedDeclarations.includes(boolPick.declarationId),'Overload candidates mismatch');
 const [argument]=list(call.arguments,'Identifier',1);
 const argumentReference=reference(argument,caller.parameter,source);
 expect(selector.argumentTypes?.length===1&&selector.argumentTypes[0]?.typeString===fixtureId,'Compiler call argument type mismatch');
 const selectorRange=span(selector,source);
 expect(source.slice(selectorRange.startByte,selectorRange.endByte)==='pick','Call selector source mismatch');
 expect(returned.functionReturnParameters===funcs[2].returnParameters.id,'Caller return scope mismatch');
 const returnReference=reference(returned.expression,local,source);
 return {contract:'Fixture',functions:declarations,local,calls:[{callerDeclarationId:caller.declarationId,targetDeclarationId:target.declarationId,argumentReference,resultType:type(call),selectorRange,...span(call,source)}],returnReference};
}

export async function observeRegisteredSolidityAst(input={}){
 if(!input||Object.keys(input).some(k=>!acceptedKeys.has(k))||!ids.has(input.fixtureId)||typeof input.revisionSha256!=='string'||!SHA.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!SHA.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {fixtureId,revisionSha256,expectedToolchainSha256,signal}=input;
 if(signal?.aborted)return blocked('CANCELLED');
 let tool;try{tool=await registerSolidityAstToolchain({signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const source=fixture(fixtureId),cwd=await mkdtemp(join(tmpdir(),'testlab-solidity-ast-'));
 const args=['--combined-json','ast',filename];
 const scope={revisionSha256,sourceSha256:hash(source),configurationSha256:hash(JSON.stringify(args)),toolchainSha256:expectedToolchainSha256};
 try{
  const path=join(cwd,filename);await writeFile(path,source,{mode:0o600,flag:'wx'});
  const result=await runBoundedProcess({binary:tool.binary.path,args,cwd,timeoutMs:15000,outputLimit:65536,signal});
  if(signal?.aborted)return blocked('CANCELLED');
  if(hash(await readFile(path))!==scope.sourceSha256||(await registerSolidityAstToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  if(!completed(result)){
   if(fixtureId==='type-error'&&result.status==='COMMAND_FAILED'&&result.exitCode!==0&&result.terminationConfirmed&&!result.outputTruncated&&result.output.includes('Type bool is not implicitly convertible to expected type uint256.')&&result.output.includes(filename+':'))return {status:'COMPILER_TYPE_REJECTED',scope,diagnostic:'BOOL_TO_UINT256',...flags};
   return blocked('COMPILER_UNCONFIRMED');
  }
  if(fixtureId==='type-error')return blocked('NEGATIVE_ACCEPTED');
  const observation=parseRegisteredSolidityAst(result.output,fixtureId);
  return {status:'TYPES_OBSERVED',scope,artifactSha256:hash(result.output),observation,...flags,limitations:['Pinned Solidity 0.8.30 fixed scalar contract AST; no general submitted source or type resolution','No bytecode execution, deployment, real chain or proof']};
 }catch{return blocked('OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
