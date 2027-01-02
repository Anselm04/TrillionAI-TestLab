// Fixed native Dart analysis-server protocol client, no submitted code run.
import {spawn} from 'node:child_process';
import {readFile,realpath} from 'node:fs/promises';
import {resolve,join,relative} from 'node:path';
import {createInterface} from 'node:readline';
import assert from 'node:assert/strict';
const [runner,snapshot,sdk,workspace,requestPath,home,mode]=process.argv.slice(2);
const files=JSON.parse(await readFile(requestPath,'utf8'));
const byPath=new Map(files.map(f=>[join(workspace,f.path),f]));
const byRelative=new Map(files.map(f=>[f.path,f]));
const supported=new Set(['FUNCTION','PARAMETER','LOCAL_VARIABLE']);
const asyncProfile=mode==='--future';
const future=s=>typeof s==='string'&&/^Future<(?:int|double|num|bool|String|void)>$/.test(s);
const primitives=new Set(['int','double','num','bool','String','void','var']);
const operators=new Set(['+','-','*','/','~/','%','==','!=','<','<=','>','>=','&&','||','!']);
const scalar=s=>typeof s==='string'&&(primitives.has(s)&&s!=='var'&&s!=='void'||asyncProfile&&future(s));
const child=spawn(runner,[snapshot,'--protocol=analyzer','--dart-sdk='+sdk,'--cache='+join(home,'cache'),'--packages='+join(workspace,'.dart_tool','package_config.json')],
 {cwd:workspace,env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8',HOME:home,DART_SUPPRESS_ANALYTICS:'1',PUB_CACHE:join(home,'pub')},stdio:['pipe','pipe','pipe']});
let failure=null,bytes=0,stderrBytes=0,seq=0,closed=false;
const pending=new Map();
function fail(reason){failure??=Error(reason);for(const p of pending.values())p.reject(failure);pending.clear();if(!closed)child.kill('SIGKILL');}
const close=new Promise(resolveClose=>{child.once('close',code=>{closed=true;resolveClose(code);if(pending.size)fail('Server closed');});});
child.once('error',()=>fail('Server spawn failed'));child.stdin.on('error',()=>fail('Server pipe failed'));
child.stderr.on('data',chunk=>{stderrBytes+=chunk.length;if(stderrBytes>32768)fail('Stderr budget');});
child.stdout.on('data',chunk=>{bytes+=chunk.length;if(bytes>4*1024*1024)fail('Protocol budget');});
createInterface({input:child.stdout}).on('line',line=>{
 if(line.length>512*1024){fail('Protocol line budget');return;}
 try{
  const d=JSON.parse(line);
  if(d.event==='server.error'&&d.params?.isFatal){fail('Fatal analysis error');return;}
  if(Object.hasOwn(d,'id')){
   const request=pending.get(d.id);if(!request){fail('Unexpected response');return;}
   pending.delete(d.id);if(d.error)request.reject(Error('Analysis request rejected'));else request.resolve(d.result);
  }
 }catch{fail('Invalid protocol');}
});
function request(method,params={}){
 if(failure||closed)return Promise.reject(failure??Error('Server closed'));
 if(++seq>2048)return Promise.reject(Error('Request budget'));
 const id=String(seq);
 return new Promise((resolveRequest,reject)=>{pending.set(id,{resolve:resolveRequest,reject});child.stdin.write(JSON.stringify({id,method,params})+'\n');});
}
const span=(path,offset,length,allowEmpty=false)=>{
 const f=byRelative.get(path);assert(f&&Number.isSafeInteger(offset)&&Number.isSafeInteger(length)&&offset>=0&&(allowEmpty?length>=0:length>0)&&offset+length<=f.source.length);
 return {path,startByte:offset,endByte:offset+length};
};
const text=(range)=>byRelative.get(range.path).source.slice(range.startByte,range.endByte);
const id=r=>r.path+':'+r.startByte+':'+r.endByte;
const sort=(a,b)=>a.range.path<b.range.path?-1:a.range.path>b.range.path?1:a.range.startByte-b.range.startByte;
const ensure=(condition)=>{if(!condition)throw Error('Unconfirmed analyzer output');};
const outside=()=>{const e=Error('Unsupported source');e.unsupported=true;throw e;};
function signature(description,name){
 const match=(asyncProfile?/^(int|double|num|bool|String|void|Future<(?:int|double|num|bool|String|void)>) ([A-Za-z_][A-Za-z0-9_]*)\(([^()]*)\)$/:/^(int|double|num|bool|String|void) ([A-Za-z_][A-Za-z0-9_]*)\(([^()]*)\)$/).exec(description??'');
 if(!match||match[2]!==name)outside();
 const parameters=match[3]===''?[]:match[3].split(', ').map(s=>{
  const p=/^(int|double|num|bool|String) [A-Za-z_][A-Za-z0-9_]*$/.exec(s);if(!p)outside();return p[1];
 });
 return {type:match[1],parameters,staticType:match[1]+' Function('+parameters.join(', ')+')'};
}
const hoverCache=new Map();
async function hover(range){
 const key=id(range);if(hoverCache.has(key))return hoverCache.get(key);
 const result=await request('analysis.getHover',{file:join(workspace,range.path),offset:range.startByte});
 ensure(result?.hovers?.length===1);
 const observed=result.hovers[0];ensure(observed.offset===range.startByte&&observed.length===range.endByte-range.startByte);
 hoverCache.set(key,observed);return observed;
}
async function observe(){
 await request('analysis.setAnalysisRoots',{included:[workspace],excluded:[]});
 const diagnostics=[],findings=[];
 for(const file of files){
  const r=await request('analysis.getErrors',{file:join(workspace,file.path)});
  ensure(Array.isArray(r?.errors)&&r.errors.length<=64);
  if(asyncProfile)for(const e of r.errors.filter(e=>['UNAWAITED_FUTURES','DISCARDED_FUTURES'].includes(e.code.toUpperCase()))){
   ensure(e.location?.file===join(workspace,file.path));
   findings.push({code:e.code.toUpperCase(),range:span(file.path,e.location.offset,e.location.length)});
  }
  for(const e of r.errors.filter(e=>e.severity==='ERROR')){
   ensure(e.location?.file===join(workspace,file.path)&&/^[A-Z_][A-Z0-9_]*$/.test(e.code.toUpperCase()));
   diagnostics.push({code:e.code.toUpperCase(),range:span(file.path,e.location.offset,e.location.length,true)});
  }
 }
 if(diagnostics.length){ensure(diagnostics.length<=128);return {status:'COMPILER_REJECTED',diagnostics:diagnostics.sort(sort)};}
 const declarations=new Map(),references=[],edges=new Map(),pendingRefs=[];
 for(const file of files){
  const r=await request('analysis.getNavigation',{file:join(workspace,file.path),offset:0,length:file.source.length});
  ensure(Array.isArray(r?.regions)&&Array.isArray(r?.targets)&&Array.isArray(r?.files)&&r.regions.length<=1024&&r.targets.length<=1024&&r.files.length<=128);
  for(const region of r.regions){
   const range=span(file.path,region.offset,region.length),name=text(range);
   ensure(region.targets?.length===1&&Number.isInteger(region.targets[0]));
   const target=r.targets[region.targets[0]];
   ensure(target&&Number.isInteger(target.fileIndex)&&typeof r.files[target.fileIndex]==='string');
   const path=r.files[target.fileIndex];
   if(!byPath.has(path)){
    // Implicit dart:core primitive type references and arithmetic operators
    // are supported; external SDK members and all other outside targets aren't.
    if(!path.startsWith(join(sdk,'lib')+'/')||!(primitives.has(name)&&target.kind==='CLASS'||operators.has(name)&&target.kind==='METHOD'||asyncProfile&&name==='Future'&&target.kind==='CLASS'&&path===join(sdk,'lib','async','future.dart')))outside();
    continue;
   }
   const targetPath=byPath.get(path).path;
   if(target.kind==='LIBRARY'){
    ensure(target.offset===0&&target.length===0&&file.imports.some(i=>i.path===targetPath&&i.startByte===range.startByte&&i.endByte===range.endByte));
    edges.set(file.path+'\0'+targetPath+'\0'+'IMPORT',{from:file.path,to:targetPath,kind:'IMPORT'});
    continue;
   }
   if(!supported.has(target.kind))outside();
   const targetRange=span(targetPath,target.offset,target.length);
   ensure(/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)&&text(targetRange)===name);
   const targetId=id(targetRange);
   if(!declarations.has(targetId)){
    const h=await hover(targetRange);ensure(h.containingLibraryPath===path);
    let actual;
    if(target.kind==='FUNCTION'){
     ensure(h.elementKind==='function');actual=signature(h.elementDescription,name);
    }else{
     ensure(h.elementKind===(target.kind==='PARAMETER'?'parameter':'local variable'));
     if(!scalar(h.staticType))outside();
     ensure(h.elementDescription===h.staticType+' '+name);
     actual={type:h.staticType,parameters:null,staticType:h.staticType};
    }
    ensure(declarations.size<512);
    declarations.set(targetId,{id:targetId,kind:target.kind,name,...actual,range:targetRange});
   }
   if(id(range)!==targetId)pendingRefs.push({targetId,range});
  }
 }
 for(const {targetId,range} of pendingRefs){
  const d=declarations.get(targetId),h=await hover(range);
  ensure(h.containingLibraryPath===join(workspace,d.range.path)&&h.staticType===d.staticType);
  const file=byRelative.get(range.path);
  let kind='REFERENCE';
  if(d.kind==='FUNCTION'){
   // This lexical distinction only classifies a compiler-resolved reference
   // as direct invocation; the target and function type are compiler evidence.
   if(!/^\s*\(/.test(file.source.slice(range.endByte)))outside();
   kind='DIRECT_CALL';
   if(range.path!==d.range.path)edges.set(range.path+'\0'+d.range.path+'\0CALL',{from:range.path,to:d.range.path,kind:'CALL'});
  }
  ensure(references.length<1024);
  references.push({declarationId:targetId,kind,staticType:h.staticType,range});
 }
 ensure(declarations.size>0&&files.every(file=>file.imports.every(i=>edges.has(file.path+'\0'+i.path+'\0IMPORT'))));
 if(asyncProfile){
  const futureCalls=[];
  for(const ref of references){
   const d=declarations.get(ref.declarationId);
   if(ref.kind!=='DIRECT_CALL'||!future(d.type))continue;
   const lint=findings.find(f=>id(f.range)===id(ref.range));
   futureCalls.push({range:ref.range,targetRange:d.range,staticType:ref.staticType,disposition:lint?.code??'NO_LINT_REPORTED'});
  }
  ensure(futureCalls.length<=256&&findings.length<=128);
  const matched=findings.every(f=>futureCalls.some(c=>id(c.range)===id(f.range)&&c.disposition===f.code));
  return {status:futureCalls.length&&matched?'FUTURES_OBSERVED':'FUTURES_PARTIAL',futureCalls:futureCalls.sort((a,b)=>sort({range:a.range},{range:b.range})),findings:findings.sort(sort)};
 }
 return {status:'SEMANTICS_OBSERVED',declarations:[...declarations.values()].sort(sort),references:references.sort(sort),dependencies:[...edges.values()].sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)))};
}
try{
 const report=await observe();
 await request('server.shutdown');child.stdin.end();
 if(await close!==0||failure)throw Error('Shutdown unconfirmed');
 console.log(JSON.stringify(report));
}catch(e){
 if(!closed){child.kill('SIGKILL');await close;}
 console.log(JSON.stringify({status:e.unsupported?'UNSUPPORTED_SOURCE':'OBSERVATION_UNCONFIRMED'}));
}
