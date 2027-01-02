import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const keys=new Set(['source','path','sourceSha256','revisionSha256','expectedToolchainSha256','signal']);
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags}),good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Unenrolled artifact');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>512*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const bytes of createReadStream(resolved)){size+=bytes.length;if(size>512*1024*1024)throw Error('Artifact budget');h.update(bytes);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','ctimeMs','mtimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
const run=(binary,library,args,cwd,signal,outputLimit=262144)=>runBoundedProcess({binary:'/usr/bin/env',args:[...(library?['LD_LIBRARY_PATH='+library]:[]),binary,...args],cwd,signal,timeoutMs:20000,outputLimit});
export async function registerObjectiveCClosedToolchain({signal,compilerPath=process.env.TESTLAB_OBJC_CLANG_BIN??'/usr/bin/clang',libraryPath=process.env.TESTLAB_OBJC_CLANG_LIBRARY}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Native tool unavailable');
 const compiler=await pin(compilerPath),library=libraryPath?await realpath(libraryPath):null;
 const query=await run(compiler.path,library,['--version'],undefined,signal,8192);
 if(!good(query)||!/clang version (?:14|15|16|17|18|19|20)\.\d+\.\d+/.test(query.output))throw Error('Native version mismatch');
 const linked=await run('/usr/bin/ldd',library,[compiler.path],undefined,signal,16384);
 if(!good(linked)||linked.output.includes('not found'))throw Error('Native dependency query');
 const primary=[...linked.output.matchAll(/^\s*(?:libclang-cpp[^\s]*|libLLVM[^\s]*)\s*=>\s*(\/[^\s]+)\s/gm)].map(m=>m[1]).sort();
 if(primary.length>8)throw Error('Native dependency budget');
 const artifacts=await Promise.all(primary.map(pin)),identity={schemaVersion:1,compiler,library,artifacts,version:query.output.split('\n')[0]};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
const range=(a,b)=>({path:'fixture.m',startByte:a,endByte:b});
function admit(source){
 // Closed single root-class declaration, matching two-int class method, and one
 // two-int wrapper sending that exact selector. No imports or external code.
 const rows=source.split('\n');if(rows.at(-1)==='')rows.pop();
 if(rows.length!==8||rows[0]!=='__attribute__((objc_root_class))'||rows[3]!=='@end'||rows[6]!=='@end')return null;
 const starts=[0];for(let i=0;i<rows.length-1;i++)starts.push(starts[i]+rows[i].length+1);
 const iface=/^@interface ([A-Z][A-Za-z0-9]*)$/d.exec(rows[1]),impl=/^@implementation ([A-Z][A-Za-z0-9]*)$/d.exec(rows[4]);
 const declaration=/^\+ \(int\)([a-z][a-z0-9]*):\(int\)([a-z][a-z0-9]*) ([a-z][a-z0-9]*):\(int\)([a-z][a-z0-9]*);$/d.exec(rows[2]);
 const method=/^\+ \(int\)([a-z][a-z0-9]*):\(int\)([a-z][a-z0-9]*) ([a-z][a-z0-9]*):\(int\)([a-z][a-z0-9]*) \{ return (.+); \}$/d.exec(rows[5]);
 const wrapper=/^int ([a-z][a-z0-9]*)\(int ([a-z][a-z0-9]*), int ([a-z][a-z0-9]*)\) \{ return \[([A-Z][A-Za-z0-9]*) ([a-z][a-z0-9]*):([a-z][a-z0-9]*) ([a-z][a-z0-9]*):([a-z][a-z0-9]*)\]; \}$/d.exec(rows[7]);
 if(!iface||!impl||!declaration||!method||!wrapper||iface[1]!==impl[1]||iface[1]!==wrapper[4]||
    declaration[1]!==method[1]||declaration[3]!==method[3]||wrapper[5]!==method[1]||wrapper[7]!==method[3]||
    declaration[2]===declaration[4]||method[2]===method[4]||wrapper[2]===wrapper[3]||![wrapper[2],wrapper[3]].includes(wrapper[6])||![wrapper[2],wrapper[3]].includes(wrapper[8]))return null;
 const expr=/^([a-z][a-z0-9]*) ([+-]) ([a-z][a-z0-9]*)$/d.exec(method[5]);
 if(method[5]!=='@"bad"'&&(!expr||![method[2],method[4]].includes(expr[1])||![method[2],method[4]].includes(expr[3])))return null;
 const tok=(m,g,line)=>range(starts[line]+m.indices[g][0],starts[line]+m.indices[g][1]);
 const id=r=>'fixture.m:'+r.startByte+':'+r.endByte;
 const symbol=(kind,name,r,extra={})=>({id:id(r),kind,name,range:r,...extra});
 const interfaceSymbol=symbol('CLASS_INTERFACE',iface[1],tok(iface,1,1));
 const implementationSymbol=symbol('CLASS_IMPLEMENTATION',impl[1],tok(impl,1,4),{interfaceId:interfaceSymbol.id});
 const selector=method[1]+':'+method[3]+':';
 const sig=(m,line,kind)=>symbol(kind,selector,tok(m,1,line),{secondSelectorRange:tok(m,3,line),returnType:'int',parameterTypes:['int','int'],classId:interfaceSymbol.id});
 const decl=sig(declaration,2,'METHOD_DECLARATION'),def=sig(method,5,'METHOD_IMPLEMENTATION');
 const fn=symbol('FUNCTION',wrapper[1],tok(wrapper,1,7),{nativeType:'int (int, int)'});
 const params=(m,groups,line,owner)=>groups.map(g=>symbol('PARAMETER',m[g],tok(m,g,line),{ownerId:owner.id,type:'int'}));
 const declarationParams=params(declaration,[2,4],2,decl),implementationParams=params(method,[2,4],5,def),wrapperParams=params(wrapper,[2,3],7,fn);
 const refs=[];
 const ref=(name,r,p)=>{const target=p.find(x=>x.name===name);refs.push({name,range:r,targetId:target.id,type:'int'});};
 if(expr)for(const g of [1,3])ref(expr[g],range(starts[5]+method.indices[5][0]+expr.indices[g][0],starts[5]+method.indices[5][0]+expr.indices[g][1]),implementationParams);
 for(const g of [6,8])ref(wrapper[g],tok(wrapper,g,7),wrapperParams);
 const bracket=rows[7].indexOf('['),end=rows[7].indexOf(']')+1;
 const message={selector,className:iface[1],classId:interfaceSymbol.id,staticMethodDeclarationId:decl.id,range:range(starts[7]+bracket,starts[7]+end),firstSelectorRange:tok(wrapper,5,7),secondSelectorRange:tok(wrapper,7,7),returnType:'int',argumentTypes:['int','int']};
 return {interfaceSymbol,implementationSymbol,decl,def,fn,declarationParams,implementationParams,wrapperParams,refs,message,rows,starts};
}
function actualRange(node){
 const a=node.range?.begin,b=node.range?.end;
 if(!Number.isInteger(a?.offset)||!Number.isInteger(b?.offset)||!Number.isInteger(b?.tokLen))throw Error('Native range missing');
 return range(a.offset,b.offset+b.tokLen);
}
const same=(a,b)=>a?.startByte===b?.startByte&&a?.endByte===b?.endByte;
function observe(ast,a,source){
 if(ast.kind!=='TranslationUnitDecl'||!Array.isArray(ast.inner))throw Error('Native AST shape');
 const root=ast.inner.filter(n=>!n.isImplicit&&Number.isInteger(n.loc?.offset));
 const iface=root.find(n=>n.kind==='ObjCInterfaceDecl'),impl=root.find(n=>n.kind==='ObjCImplementationDecl'),fn=root.find(n=>n.kind==='FunctionDecl');
 if(root.length!==3||!iface||!impl||!fn||iface.name!==a.interfaceSymbol.name||impl.name!==iface.name||impl.interface?.id!==iface.id||iface.implementation?.id!==impl.id||fn.name!==a.fn.name||fn.type?.qualType!==a.fn.nativeType)throw Error('Native class linkage mismatch');
 const span=n=>range(n.loc.offset,n.loc.offset+n.loc.tokLen);
 if(!same(span(iface),a.interfaceSymbol.range)||!same(span(impl),a.implementationSymbol.range)||!same(span(fn),a.fn.range))throw Error('Native declaration position');
 const md=iface.inner?.filter(x=>x.kind==='ObjCMethodDecl')??[],mi=impl.inner?.filter(x=>x.kind==='ObjCMethodDecl')??[];
 if(md.length!==1||mi.length!==1||md[0].name!==a.decl.name||mi[0].name!==a.def.name||md[0].instance!==false||mi[0].instance!==false||md[0].returnType?.qualType!=='int'||mi[0].returnType?.qualType!=='int'||md[0].mangledName!==mi[0].mangledName)throw Error('Native selector mismatch');
 for(const [n,d] of [[md[0],a.decl],[mi[0],a.def]]){
  const r=actualRange(n),parts=d.name.split(':');if(!r||d.range.startByte<r.startByte||d.secondSelectorRange.endByte>r.endByte||source.slice(d.range.startByte,d.range.endByte)!==parts[0]||source.slice(d.secondSelectorRange.startByte,d.secondSelectorRange.endByte)!==parts[1])throw Error('Selector source mismatch');
 }
 const native=new Map();
 for(const [owner,params] of [[md[0],a.declarationParams],[mi[0],a.implementationParams],[fn,a.wrapperParams]]){
  const children=owner.inner?.filter(x=>x.kind==='ParmVarDecl'&&!x.isImplicit)??[];
  if(children.length!==params.length)throw Error('Native parameter inventory');
  for(let i=0;i<params.length;i++){
   const n=children[i],d=params[i];
   if(n.name!==d.name||n.type?.qualType!==d.type||!same(span(n),d.range)||native.has(n.id))throw Error('Native parameter binding');native.set(n.id,d);
  }
 }
 const refs=[],messages=[];let visited=0;
 const walk=n=>{
  if(++visited>512)throw Error('Native AST budget');
  if(n.kind==='DeclRefExpr'){
   const target=native.get(n.referencedDecl?.id),r=actualRange(n),expected=a.refs.find(x=>x.targetId===target?.id&&same(x.range,r));
   if(!expected||n.type?.qualType!=='int'||n.referencedDecl?.name!==expected.name||source.slice(r.startByte,r.endByte)!==expected.name||refs.some(x=>same(x.range,r)))throw Error('Native reference mismatch');refs.push(expected);
  }
  if(n.kind==='ObjCMessageExpr'){
   if(n.selector!==a.message.selector||n.receiverKind!=='class'||n.classType?.qualType!==iface.name||n.type?.qualType!=='int'||!same(actualRange(n),a.message.range)||!Array.isArray(n.inner)||n.inner.length!==2||n.inner.some(x=>x.type?.qualType!=='int'))throw Error('Native message mismatch');messages.push(a.message);
  }
  for(const child of n.inner??[])walk(child);
 };
 walk(mi[0]);walk(fn);
 if(refs.length!==a.refs.length||messages.length!==1)throw Error('Incomplete native reference evidence');
 return {declarations:[a.interfaceSymbol,a.decl,...a.declarationParams,a.implementationSymbol,a.def,...a.implementationParams,a.fn,...a.wrapperParams],references:refs.sort((x,y)=>x.range.startByte-y.range.startByte),messages};
}
function diagnostics(raw,a){
 const result=[];
 for(const m of raw.matchAll(/^fixture\.m:(\d+):(\d+): (?:fatal )?error: (.+)$/gm)){
  const line=Number(m[1]),column=Number(m[2]);if(line<1||line>a.rows.length||column<1||column>a.rows[line-1].length||m[3].length>2048)continue;
  result.push({path:'fixture.m',line,column,message:m[3]});
 }
 if(!result.length||result.length>32)throw Error('Native rejection unconfirmed');return result;
}
export async function observeClosedObjectiveCAst(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||input.path!=='fixture.m'||typeof input.source!=='string'||input.source.length<1||input.source.length>4096||!/^([\x0a\x20-\x7e])*$/.test(input.source)||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input,a=admit(source);
 if(!a)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerObjectiveCClosedToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const args=['-x','objective-c','-fobjc-runtime=gcc','-nostdinc','-fsyntax-only','-Werror','-fno-color-diagnostics','-Xclang','-ast-dump=json',path],scope={path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify(args))};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-objc-closed-'));
 try{
  await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const r=await run(tool.compiler.path,tool.library,args,cwd,signal,524288);
  if(signal?.aborted)return blocked('CANCELLED');
  if(hash(await readFile(join(cwd,path)))!==sourceSha256||(await registerObjectiveCClosedToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  if(r.status==='COMMAND_FAILED'&&r.exitCode===1&&r.terminationConfirmed&&!r.outputTruncated)return {status:'COMPILER_REJECTED',scope,diagnostics:diagnostics(r.output,a),...flags};
  if(!good(r))return blocked('ANALYSIS_UNCONFIRMED');
  const observation=observe(JSON.parse(r.output),a,source);
  return {status:'TYPED_BINDINGS_OBSERVED',scope,observation,observationSha256:hash(JSON.stringify(observation)),...flags,limitations:['Actual Clang AST native class interface/implementation linkage, typed scoped parameter IDs and static class receiver/selector; static candidate declaration only, not dynamic dispatch','No arbitrary imports, Objective-C runtime, build, execution or generalized proof']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
