import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,invokedCustomerFunctions:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags}),good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const configs={
 php:{path:'fixture.php',env:'TESTLAB_PHP_STATIC_BIN',bin:'/usr/bin/php',version:['-n','--version'],match:/^PHP 8\.[34]\.\d+/},
 ruby:{path:'fixture.rb',env:'TESTLAB_RUBY_STATIC_BIN',bin:'/usr/bin/ruby',version:['--disable-gems','--version'],match:/^ruby 3\.[23]\.\d+/},
 lua:{path:'fixture.lua',env:'TESTLAB_LUAC_STATIC_BIN',bin:'/usr/bin/luac5.4',version:['-v'],match:/^Lua 5\.4\.\d+/},
 matlab:{path:'fixture.m',env:'TESTLAB_OCTAVE_STATIC_BIN',bin:'/usr/bin/octave-cli',version:['--version'],match:/^GNU Octave, version (?:8|9)\.\d+\.\d+/},
};
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Unregistered toolchain artifact');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>512*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let count=0;
 for await(const bytes of createReadStream(resolved)){count+=bytes.length;if(count>512*1024*1024)throw Error('Artifact budget');h.update(bytes);}
 const after=await lstat(resolved);if(count!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
function environment(language,cwd){
 const root=process.env.TESTLAB_DYNAMIC_NATIVE_ROOT;
 const env=['HOME='+cwd,'XDG_CACHE_HOME='+join(cwd,'cache')];
 if(root!==undefined){
  if(!isAbsolute(root)||root.includes(':'))throw Error('Unregistered local toolchain root');
  const dirs=[join(root,'usr/lib/x86_64-linux-gnu'),join(root,'usr/lib')];
  if(language==='matlab'){dirs.push(join(root,'usr/lib/x86_64-linux-gnu/octave/9.4.0'));env.push('OCTAVE_HOME='+join(root,'usr'),'OCTAVE_EXEC_HOME='+join(root,'usr'));}
  env.push('LD_LIBRARY_PATH='+dirs.join(':'));
 }
 return env;
}
function run(language,binary,args,cwd,signal,outputLimit=131072){
 return runBoundedProcess({binary:'/usr/bin/env',args:[...environment(language,cwd),binary,...args],cwd,signal,timeoutMs:30000,outputLimit});
}
export async function registerDynamicNativeStaticToolchain({language,signal,binaryPath}={}){
 const c=Object.hasOwn(configs,language)?configs[language]:null;if(!c||process.platform!=='linux'||process.arch!=='x64'||signal?.aborted)throw Error('Native toolchain unavailable');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-dynamic-enroll-'));
 try{
  const binary=await pin(binaryPath??process.env[c.env]??c.bin),q=await run(language,binary.path,c.version,cwd,signal,8192);
  if(!good(q)||!c.match.test(q.output))throw Error('Unsupported native version');
  let opcache=null;
  if(language==='php'){
   let ext=process.env.TESTLAB_PHP_OPCACHE;
   if(ext===undefined){
    const query=await run(language,binary.path,['-n','-r','echo ini_get("extension_dir");'],cwd,signal,8192);
    if(!good(query)||!isAbsolute(query.output.trim()))throw Error('OPcache directory unconfirmed');
    ext=join(query.output.trim(),'opcache.so');
   }
   opcache=await pin(ext);
  }
  const native=[binary,...(opcache?[opcache]:[])],paths=new Set(native.map(x=>x.path));
  for(const artifact of native){
   const linked=await run(language,'/usr/bin/ldd',[artifact.path],cwd,signal,65536);
   if(!good(linked)||linked.output.includes('not found'))throw Error('Native dependency closure unavailable');
   for(const line of linked.output.split('\n')){
    const m=/(?:=>\s*)?(\/[^\s]+)\s+\(0x[0-9a-f]+\)/i.exec(line);
    if(m)paths.add(await realpath(m[1]));
   }
  }
  if(paths.size<2||paths.size>160)throw Error('Native dependency budget');
  const components=[];for(const path of [...paths].sort())components.push(await pin(path));
  const identity={schemaVersion:1,language,binary,opcache,version:q.output.split('\n')[0],components,environment:environment(language,'<private-fixture>')};
  if(signal?.aborted)throw Error('Cancelled');
  return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
 }finally{await rm(cwd,{recursive:true,force:true});}
}
const ident='[a-z][a-z0-9_]{0,31}',nameRe=new RegExp('^'+ident+'$');
const literal='(?:[0-9]{1,6}(?:\\.[0-9]{1,4})?|"[A-Za-z0-9 ]{1,32}"|true|false)';
const kindOf=s=>/^\d+$/.test(s)?'integer':/^\d+\.\d+$/.test(s)?'float':s.startsWith('"')?'string':'boolean';
const begin=(source)=>{const rows=source.split('\n');if(rows.at(-1)==='')rows.pop();const offsets=[];let pos=0;for(const row of rows){offsets.push(pos);pos+=row.length+1;}return {rows,offsets};};
const span=(path,offsets,line,start,end)=>({path,startByte:offsets[line-1]+start,endByte:offsets[line-1]+end});
function admit(language,source){
 if(typeof source!=='string'||source.length<1||source.length>4096||!/^([\x0a\x20-\x7e])*$/.test(source))return null;
 const {rows,offsets}=begin(source),path=configs[language].path;
 if(rows.length<2||rows.length>24||rows.some(r=>!r||r.length>180))return null;
 if(language==='php'){
  if(rows[0]!=='<?php')return null;
  const funcs=[];
  for(let i=1;i<rows.length;i++){
   const m=new RegExp('^function ('+ident+')\\((int|float) \\$('+ident+')\\): (int|float|void) \\{ (?:(?:\\$('+ident+') = \\$\\3 \\+ ([0-9]{1,6}(?:\\.[0-9]{1,4})?); return \\$\\5;)|return \\$\\3 \\+ ([0-9]{1,6}(?:\\.[0-9]{1,4})?);) \\}$','d').exec(rows[i]);
   if(!m||funcs.some(f=>f.name===m[1]))return null;
   const value=m[6]??m[7],valueIndex=m.indices[m[6]!==undefined?6:7];
   funcs.push({name:m[1],parameter:m[3],parameterType:m[2],returnType:m[4],local:m[5]??null,literal:value,literalType:kindOf(value),line:i+1,
    declarationRange:span(path,offsets,i+1,...m.indices[1]),parameterRange:span(path,offsets,i+1,...m.indices[3]),literalRange:span(path,offsets,i+1,...valueIndex)});
  }
  return {funcs,rows,offsets};
 }
 if(language==='matlab'){
  const head=new RegExp('^function ('+ident+') = fixture\\(('+ident+'),('+ident+')\\)$','d').exec(rows[0]);
  if(!head||rows.at(-1)!=='endfunction'||head[2]===head[3])return null;
  const assign=new RegExp('^  ('+ident+') = (?:(?:'+ident+'|[0-9]{1,6})(?: \\+ (?:'+ident+'|[0-9]{1,6}))?)?;$');
  if(rows.slice(1,-1).some(r=>!assign.test(r)))return null;
  return {functionName:'fixture',inputArity:2,outputArity:1,declarationRange:span(path,offsets,1,rows[0].indexOf('fixture'),rows[0].indexOf('fixture')+7),rows,offsets};
 }
 const ruby=language==='ruby',first=ruby?1:0,last=ruby?rows.length-2:rows.length-1;
 const param=ruby?new RegExp('^def fixture\\(('+ident+')\\)$').exec(rows[0]):null;
 if(ruby&&(!param||rows.at(-1)!=='end'))return null;
 const locals=[],references=[];
 const known=new Set(param?[param[1]]:[]);
 for(let i=first;i<last;i++){
  const r=rows[i],m=new RegExp('^'+(ruby?'  ':'local ')+'('+ident+') = ('+literal+'|'+ident+' \\+ (?:'+ident+'|[0-9]{1,6})'+(ruby?'|7 8':'|')+')$','d').exec(r);
  if(!m||known.has(m[1]))return null;
  const value=m[2],expression=value.includes(' + ');
  if(expression&&value.split(' + ').some(n=>nameRe.test(n)&&!known.has(n)))return null;
  const entry={name:m[1],line:i+1,range:span(path,offsets,i+1,...m.indices[1]),valueRange:span(path,offsets,i+1,...m.indices[2]),value,
   literalType:!value||expression||value==='7 8'?null:kindOf(value)};
  if(expression){const start=m.indices[2][0];for(const ref of value.matchAll(new RegExp(ident,'g')))references.push({name:ref[0],range:span(path,offsets,i+1,start+ref.index,start+ref.index+ref[0].length)});}
  known.add(m[1]);locals.push(entry);
 }
 const tail=new RegExp('^'+(ruby?'  ':'return ')+'('+ident+')$','d').exec(rows[last]);
 if(!tail||!known.has(tail[1])||!locals.length)return null;
 references.push({name:tail[1],range:span(path,offsets,last+1,...tail.indices[1])});
 return {parameter:param?.[1]??null,locals,references,rows,offsets,returnName:tail[1]};
}
const rubyWorker=`begin
 root=RubyVM::AbstractSyntaxTree.parse(File.read("fixture.rb"))
 def visit(n)
  return unless n.is_a?(RubyVM::AbstractSyntaxTree::Node)
  k=n.type.to_s
  c=n.children
  v=case k
    when "DEFN","LASGN","LVAR" then c[0].to_s
    when "LIT" then c[0].class.to_s
    when "STR" then "String"
    when "TRUE","FALSE" then "Boolean"
    when "SCOPE" then c[0].join(",")
    when "OPCALL" then c[1].to_s
    else ""
  end
  puts [k,n.first_lineno,n.first_column,n.last_lineno,n.last_column,v].join("\\t")
  c.each{|x|visit(x)}
 end
 visit(root)
rescue SyntaxError
 puts "NATIVE_SYNTAX_REJECTED"
 exit 1
end`;
const octaveWorker='__parse_file__("fixture.m"); f=@fixture; s=functions(f); printf("FUNCTION:%s\\nFILE:%s\\nINPUTS:%d\\nOUTPUTS:%d\\n",s.function,s.file,nargin(f),nargout(f));';
function compileArgs(language,pin){
 if(language==='php')return ['-n','-d','zend_extension='+pin.opcache.path,'-d','opcache.enable_cli=1','-d','opcache.opt_debug_level=0x10000','-d','opcache.file_update_protection=0','-d','opcache.jit=0','-r','if (!opcache_compile_file("fixture.php")) exit(1); echo "COMPILE_OK\\n";'];
 if(language==='ruby')return ['--disable-gems','-e',rubyWorker];
 if(language==='lua')return ['-l','-l','-p','fixture.lua'];
 return ['--quiet','--no-init-file','--no-site-file','--no-history','--eval',octaveWorker];
}
function phpObservation(output,a,cwd){
 if(!output.includes('COMPILE_OK'))throw Error('Native opcode confirmation missing');
 const rows=output.replaceAll(cwd+'/', '').split('\n');
 const functions=[];
 for(const f of a.funcs){
  const at=rows.indexOf(f.name+':');if(at<0)throw Error('Native function missing');
  const ops=[];for(let i=at+1;i<rows.length;i++){if(/^[A-Za-z_][A-Za-z0-9_]*:$/.test(rows[i])&&rows[i]!=='LIVE RANGES:')break;if(/^\d{4} /.test(rows[i]))ops.push(rows[i].slice(5));}
  const recv=ops.find(x=>new RegExp('^CV\\d+\\(\\$'+f.parameter+'\\) = RECV 1$').test(x));
  const nativeLiteral=f.literalType==='integer'?'int('+f.literal+')':'float('+f.literal+')';
  if(!recv||!ops.some(x=>x.includes(' = ADD CV')&&x.endsWith(nativeLiteral))||
    !ops.some(x=>x.startsWith('VERIFY_RETURN_TYPE '))||!ops.some(x=>x.startsWith('RETURN '))||
    (f.local!==null&&!ops.some(x=>new RegExp('^ASSIGN CV\\d+\\(\\$'+f.local+'\\) ').test(x))))throw Error('Native opcode mismatch');
  functions.push({...f,nativeArgumentBinding:'RECV',nativeLiteralType:f.literalType,nativeReturnCheck:'VERIFY_RETURN_TYPE',nativeLocalBinding:f.local===null?null:'ASSIGN'});
 }
 return {functions};
}
function rubyObservation(output,a){
 const rows=output.trim().split('\n').map(line=>{const m=/^([A-Z_]+)\t(\d+)\t(\d+)\t(\d+)\t(\d+)\t([A-Za-z0-9_,+]*)$/.exec(line);if(!m)throw Error('Native AST row mismatch');return {kind:m[1],line:Number(m[2]),start:Number(m[3]),endLine:Number(m[4]),end:Number(m[5]),value:m[6]};});
 if(!rows.some(r=>r.kind==='DEFN'&&r.value==='fixture')||!rows.some(r=>r.kind==='SCOPE'&&r.value===[a.parameter,...a.locals.map(l=>l.name)].join(',')))throw Error('Native scope mismatch');
 const bindings=[],literals=[],operators=[];
 for(const l of a.locals){
  if(!rows.some(r=>r.kind==='LASGN'&&r.value===l.name&&r.line===l.line&&r.endLine===l.line&&r.start===l.range.startByte-a.offsets[l.line-1]&&r.end===l.valueRange.endByte-a.offsets[l.line-1]))throw Error('Native assignment mismatch');
  bindings.push({name:l.name,range:l.range,nativeKind:'LASGN'});
  if(l.value.includes(' + ')){if(!rows.some(r=>r.kind==='OPCALL'&&r.value==='+'&&r.line===l.line&&r.endLine===l.line&&r.start===l.valueRange.startByte-a.offsets[l.line-1]&&r.end===l.valueRange.endByte-a.offsets[l.line-1]))throw Error('Native Ruby operator mismatch');operators.push({name:'+',range:l.valueRange,nativeKind:'OPCALL'});}
  if(l.literalType){
   const native={integer:'Integer',float:'Float',string:'String',boolean:'Boolean'}[l.literalType];
   if(!rows.some(r=>r.value===native&&r.line===l.line&&r.endLine===l.line&&r.start===l.valueRange.startByte-a.offsets[l.line-1]&&r.end===l.valueRange.endByte-a.offsets[l.line-1]))throw Error('Native literal mismatch');
   literals.push({name:l.name,type:l.literalType,nativeType:native,range:l.valueRange});
  }
 }
 for(const r of a.references){const line=a.offsets.findLastIndex(x=>x<=r.range.startByte)+1;
  if(!rows.some(x=>x.kind==='LVAR'&&x.value===r.name&&x.line===line&&x.start===r.range.startByte-a.offsets[line-1]&&x.end===r.range.endByte-a.offsets[line-1]))throw Error('Native reference mismatch');
 }
 return {bindings,literals,references:a.references,operators};
}
function luaObservation(output,a){
 const locals=/locals \((\d+)\) for 0x[0-9a-f]+:\r?\n([\s\S]*?)upvalues \(/.exec(output);
 if(!locals||Number(locals[1])!==a.locals.length)throw Error('Native locals mismatch');
 const constantTable=/constants \((\d+)\) for 0x[0-9a-f]+:\r?\n([\s\S]*?)locals \(/.exec(output);
 if(!constantTable)throw Error('Native constant inventory missing');
 const constants=new Map(constantTable[2].trim().split('\n').filter(Boolean).map(line=>{const m=/^\s*(\d+)\s+([A-Z])\s+(.+)$/.exec(line);if(!m)throw Error('Native constant row');return [Number(m[1]),{kind:m[2],value:m[3]}];}));
 if(constants.size!==Number(constantTable[1]))throw Error('Native constant count mismatch');
 const native=locals[2].trimEnd().split('\n').filter(Boolean).map(line=>{const m=/^\s*(\d+)\s+([a-z][a-z0-9_]*)\s+(\d+)\s+(\d+)\s*$/.exec(line);if(!m)throw Error('Native local record');return {register:Number(m[1]),name:m[2],startInstruction:Number(m[3]),endInstruction:Number(m[4])};});
 const instructions=output.split('\n').map(line=>/^\s*(\d+)\s+\[(\d+)\]\s+([A-Z]+)\s+(\d+)(.*)$/.exec(line)).filter(Boolean);
 const bindings=[],literals=[];
 for(const [index,l] of a.locals.entries()){
  const n=native[index];if(n.name!==l.name||n.register!==index||n.endInstruction<=n.startInstruction)throw Error('Native lexical visibility mismatch');
  const matches=instructions.filter(m=>Number(m[2])===l.line&&Number(m[4])===index);
  const add=l.literalType?null:l.value.split(' + ');
  const required=l.literalType==='integer'?'LOADI':l.literalType==='float'||l.literalType==='string'?'LOADK':l.literalType==='boolean'?(l.value==='true'?'LOADTRUE':'LOADFALSE'):nameRe.test(add?.[1]??'')?'ADD':'ADDI';
  const op=matches.find(m=>m[3]===required);if(!op)throw Error('Native opcode mismatch');
  if(l.literalType==='integer'&&op[5].trim()!==l.value)throw Error('Native integer mismatch');
  let nativeConstantKind=null;
  if(l.literalType&&['float','string'].includes(l.literalType)){const m=/^\s*(\d+)\s*; (.+)$/.exec(op[5]),constant=m?constants.get(Number(m[1])):null;
   if(!constant||m[2]!==l.value||constant.value!==l.value||constant.kind!==(l.literalType==='float'?'F':'S'))throw Error('Native constant mismatch');nativeConstantKind=constant.kind;
  }
  if(add){const lhs=native.find(x=>x.name===add[0]),rhs=nameRe.test(add[1])?native.find(x=>x.name===add[1])?.register:Number(add[1]);if(!lhs||!Number.isInteger(rhs)||op[5].trim()!==lhs.register+' '+rhs)throw Error('Native Lua operand binding mismatch');}
  bindings.push({...n,range:l.range,opcode:required});
  if(l.literalType)literals.push({name:l.name,type:l.literalType,nativeOpcode:required,nativeConstantKind,range:l.valueRange});
 }
 const returned=native.find(x=>x.name===a.returnName);if(!returned||!instructions.some(m=>m[3]==='RETURN'&&Number(m[2])===a.rows.length&&Number(m[4])===returned.register))throw Error('Native Lua return binding mismatch');
 return {bindings,literals,returnName:a.returnName,nativeReturnRegister:returned.register};
}
function octaveObservation(output,a,cwd){
 const expected='FUNCTION:fixture\nFILE:'+cwd+'/fixture.m\nINPUTS:2\nOUTPUTS:1\n';
 if(output.trim()!==expected.trim())throw Error('Native function identity or arity mismatch');
 return {functionName:a.functionName,inputArity:2,outputArity:1,declarationRange:a.declarationRange,nativeBinding:'PARSED_FUNCTION_HANDLE',compatibilityRuntime:'GNU_OCTAVE_NOT_PROPRIETARY_MATLAB'};
}
export async function observeDynamicNativeStatic(input={}){
 if(!input||Object.keys(input).some(k=>!['language','path','source','sourceSha256','revisionSha256','expectedToolchainSha256','signal'].includes(k))||!Object.hasOwn(configs,input.language)||
 input.path!==configs[input.language].path||typeof input.source!=='string'||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {language,path,source,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input,a=admit(language,source);
 if(!a)return blocked('SOURCE_ADMISSION_REJECTED');
 let pin;try{pin=await registerDynamicNativeStaticToolchain({language,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(pin.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-dynamic-native-'));
 const args=compileArgs(language,pin),scope={language,path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify({args,environment:pin.environment}))};
 try{
  await writeFile(join(cwd,path),source,{flag:'wx',mode:0o600});
  const r=await run(language,pin.binary.path,args,cwd,signal);
  if(signal?.aborted||!r.terminationConfirmed||r.outputTruncated||hash(await readFile(join(cwd,path)))!==sourceSha256||
     (await registerDynamicNativeStaticToolchain({language,signal})).toolchainSha256!==expectedToolchainSha256)return blocked('NATIVE_UNCONFIRMED');
  if(!good(r)){
   const diagnostic=language==='php'&&/void function must not return a value/i.test(r.output)?'NATIVE_VOID_RETURN':
    language==='ruby'&&r.output.trim()==='NATIVE_SYNTAX_REJECTED'?'NATIVE_SYNTAX':
    language==='lua'&&/fixture\.lua:\d+:.*(?:unexpected symbol|expected)/i.test(r.output)?'NATIVE_SYNTAX':
    language==='matlab'&&/parse error/i.test(r.output)&&r.output.includes('fixture.m')?'NATIVE_SYNTAX':null;
   return diagnostic&&r.status==='COMMAND_FAILED'&&Number.isInteger(r.exitCode)&&r.exitCode!==0?{status:'NATIVE_REJECTED',scope,diagnostics:[{code:diagnostic}],...flags}:blocked('NATIVE_UNCONFIRMED');
  }
  const observation=language==='php'?phpObservation(r.output,a,cwd):language==='ruby'?rubyObservation(r.output,a):language==='lua'?luaObservation(r.output,a):octaveObservation(r.output,a,cwd);
  return {status:'STATIC_NATIVE_OBSERVED',scope,observation,observationSha256:hash(JSON.stringify(observation)),...flags,
   limitations:['Closed native compiler/parser observations only; literal or declared scalar types are not general dynamic inference','No body invocation, external dependencies, customer execution or universal language proof',...(language==='matlab'?['GNU Octave function identity and arity only, no proprietary MATLAB or inferred variable types']:[])]};
 }catch{return blocked('SOURCE_OR_OBSERVATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}

// Registered repository-owned type fixture, distinct from the static adapter.
// No caller source can be supplied; only this generated fixture is executed
// in the disposable qualification process.
const octaveTypesSource=`values = {7, int32(7), single(2.5), true, "abc", [1, 2]};
for k = 1:numel(values)
  v = values{k};
  printf("TYPE:%d:%s:%d:%d:%d\\n", k, class(v), rows(v), columns(v), isscalar(v));
endfor
`;
const octaveTypesExpected=[
 {index:1,nativeType:'double',rows:1,columns:1,scalar:true},
 {index:2,nativeType:'int32',rows:1,columns:1,scalar:true},
 {index:3,nativeType:'single',rows:1,columns:1,scalar:true},
 {index:4,nativeType:'logical',rows:1,columns:1,scalar:true},
 {index:5,nativeType:'char',rows:1,columns:3,scalar:false},
 {index:6,nativeType:'double',rows:1,columns:2,scalar:false},
];
export async function observeFixedOctaveTypeFixture(input={}){
 if(!input||Object.keys(input).some(k=>!['fixtureId','revisionSha256','expectedToolchainSha256','signal'].includes(k))||
    !['scalar-types-v1','wrong-oracle-v1'].includes(input.fixtureId)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||
    typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_FIXED_FIXTURE');
 const {fixtureId,revisionSha256,expectedToolchainSha256,signal}=input;
 const language='matlab';let pin;
 try{pin=await registerDynamicNativeStaticToolchain({language,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(pin.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const path='fixed-types.m',cwd=await mkdtemp(join(tmpdir(),'testlab-octave-types-')),args=['--quiet','--no-init-file','--no-site-file','--no-history',path];
 const oracle=structuredClone(octaveTypesExpected);if(fixtureId==='wrong-oracle-v1')oracle[1].nativeType='double';
 const scope={fixtureId,path,revisionSha256,sourceSha256:hash(octaveTypesSource),toolchainSha256:expectedToolchainSha256,
  configurationSha256:hash(JSON.stringify({args,environment:pin.environment})),oracleSha256:hash(JSON.stringify(oracle))};
 try{
  await writeFile(join(cwd,path),octaveTypesSource,{mode:0o600,flag:'wx'});
  const runResult=await run(language,pin.binary.path,args,cwd,signal);
  if(signal?.aborted||!good(runResult)||hash(await readFile(join(cwd,path)))!==scope.sourceSha256||
     (await registerDynamicNativeStaticToolchain({language,signal})).toolchainSha256!==expectedToolchainSha256)return blocked('NATIVE_UNCONFIRMED');
  const lines=runResult.output.replace(/^error: ignoring const execution_exception& while preparing to exit\r?\n$/m,'').trim().split('\n');
  const observations=lines.map((line,i)=>{const m=/^TYPE:([1-6]):(double|int32|single|logical|char):([1-3]):([1-3]):([01])$/.exec(line);if(!m||Number(m[1])!==i+1)throw Error('Native type fixture output');return {index:Number(m[1]),nativeType:m[2],rows:Number(m[3]),columns:Number(m[4]),scalar:m[5]==='1'};});
  if(observations.length!==6)throw Error('Incomplete native type fixture');
  const observation={observations,compatibilityRuntime:'GNU_OCTAVE_NOT_PROPRIETARY_MATLAB'};
  return {status:hash(JSON.stringify(observations))===scope.oracleSha256?'FIXED_TYPE_ORACLE_MATCHED':'FIXED_TYPE_ORACLE_MISMATCH',scope,observation,observationSha256:hash(JSON.stringify(observation)),
   ...flags,executed:true,executedTrustedFixture:true,limitations:['Only six immutable repository-owned scalar/vector values were evaluated by GNU Octave','Observed runtime classes and dimensions, not inferred submitted MATLAB source types or general MATLAB compatibility']};
 }catch{return blocked('NATIVE_OBSERVATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
