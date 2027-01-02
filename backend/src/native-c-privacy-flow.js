import {createHash} from 'node:crypto';
import {mkdtemp,rm,writeFile,readFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,isAbsolute} from 'node:path';
import {registerNativeCIntervalToolchain} from './native-c-interval-analysis.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/,name=/^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const languages=['c','cpp'],flags={executed:false,executedCustomerSource:false,sourceProved:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,flows:[],...flags});
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===k;
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
function policyOf(p){
 if(!exact(p,'entryFunction,sensitiveParameters,sinks')||typeof p.entryFunction!=='string'||!name.test(p.entryFunction)||!Array.isArray(p.sensitiveParameters)||!p.sensitiveParameters.length||p.sensitiveParameters.length>16||p.sensitiveParameters.some(i=>!Number.isInteger(i)||i<0||i>15)||new Set(p.sensitiveParameters).size!==p.sensitiveParameters.length||!Array.isArray(p.sinks)||!p.sinks.length||p.sinks.length>16)throw Error('INVALID_POLICY');
 const seen=new Set();for(const s of p.sinks){if(!exact(s,'authorized,function')||typeof s.function!=='string'||!name.test(s.function)||s.function===p.entryFunction||seen.has(s.function)||typeof s.authorized!=='boolean')throw Error('INVALID_POLICY');seen.add(s.function);}
 return {entryFunction:p.entryFunction,sensitiveParameters:[...p.sensitiveParameters].sort((a,b)=>a-b),sinks:p.sinks.map(s=>({...s})).sort((a,b)=>a.function.localeCompare(b.function,'en'))};
}
// Preflight prevents directives, named attributes, literals with side effects,
// foreign includes, comments, pointer syntax outside scalar operations and
// complex C/C++ language constructs before invoking the trusted compiler.
function lexical(source){
 return /^[A-Za-z0-9_ \t\n{}();,+*\-=]*$/.test(source)&&
 !/\b(?:asm|typedef|template|class|struct|union|static|extern|inline|constexpr|consteval|goto|switch|if|else|while|for|do|sizeof|alignof|typeof|namespace|using|new|delete|throw|try|catch|operator|auto|volatile|unsigned|register|restrict)\b|\b__\w*/.test(source);
}
export async function registerNativeCPrivacyToolchain(language,options={}){
 if(!languages.includes(language))throw Error('UNREGISTERED_LANGUAGE');
 const native=await registerNativeCIntervalToolchain({...options,language}),identity={native,configuration:'CLOSED_NATIVE_SIGNED_SCALAR_DIRECT_INFORMATION_FLOW_V1',implementationSha256:hash(await readFile(new URL(import.meta.url)))};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
function analyze(ast,source,policy){
 if(ast?.kind!=='TranslationUnitDecl'||!Array.isArray(ast.inner))throw Error('NATIVE_AST_UNCONFIRMED');
 const root=ast.inner.filter(n=>!n.isImplicit&&Number.isInteger(n.loc?.offset));
 if(!root.length||root.length>32||root.some(n=>n.kind!=='FunctionDecl'||!name.test(n.name??'')||typeof n.id!=='string'||n.storageClass||n.variadic))throw Error('OUTSIDE_CLOSED_SOURCE');
 const bytes=Buffer.from(source),span=n=>{
  const a=n.range?.begin,b=n.range?.end,startByte=a?.offset,endByte=b?.offset+b?.tokLen;
  if(!Number.isInteger(startByte)||!Number.isInteger(endByte)||startByte<0||endByte<=startByte||endByte>bytes.length||a.expansionLoc||b.expansionLoc||a.spellingLoc||b.spellingLoc)throw Error('NATIVE_RANGE_UNCONFIRMED');
  return {startByte,endByte};
 },part=r=>bytes.subarray(r.startByte,r.endByte).toString('utf8'),declaration=n=>{
  const startByte=n.loc?.offset,endByte=startByte+n.loc?.tokLen,r={startByte,endByte};
  if(!Number.isInteger(startByte)||!Number.isInteger(endByte)||startByte<0||endByte>bytes.length||part(r)!==n.name)throw Error('NATIVE_DECLARATION_UNCONFIRMED');
  return r;
 };
 const byId=new Map(),byName=new Map(),used=new Set(),flows=[];let budget=0;
 for(const fn of root){
  const params=fn.inner?.slice(0,-1),body=fn.inner?.at(-1),type=fn.type?.qualType??'';
  if(byId.has(fn.id)||byName.has(fn.name)||!Array.isArray(params)||params.length>16||body?.kind!=='CompoundStmt'||
    !['void','long long'].some(t=>type===t+' ('+(params.length?params.map(()=> 'long long').join(', '):'void')+')'||params.length===0&&type===t+' ()')||
    params.some(p=>p.kind!=='ParmVarDecl'||p.type?.qualType!=='long long'||!name.test(p.name??'')||typeof p.id!=='string'||p.inner?.length)||new Set(params.map(p=>p.name)).size!==params.length)throw Error('OUTSIDE_CLOSED_DECLARATIONS');
  const f={node:fn,params,body,returns:type.startsWith('void')?'void':'long long'};byId.set(fn.id,f);byName.set(fn.name,f);
 }
 const entry=byName.get(policy.entryFunction),sinks=new Map();
 if(!entry||entry.returns!=='void'||policy.sensitiveParameters.some(i=>i>=entry.params.length))throw Error('ENTRY_POLICY_MISMATCH');
 for(const s of policy.sinks){const f=byName.get(s.function);if(!f||f.returns!=='void'||!f.params.length||f.body.inner?.length)throw Error('SINK_POLICY_MISMATCH');sinks.set(f.node.id,s);}
 const step=()=>{if(++budget>4096)throw Error('ANALYSIS_BUDGET');};
 const merged=(v,range)=>{const map=new Map();for(const x of v)for(const r of x.trail)map.set(r.startByte+':'+r.endByte,r);map.set(range.startByte+':'+range.endByte,range);const trail=[...map.values()];if(trail.length>64)throw Error('TRAIL_BUDGET');return {sensitive:v.some(x=>x.sensitive),trail};};
 const invoke=(fn,args,stack)=>{
  step();if(stack.includes(fn.node.id)||stack.length>=16||args.length!==fn.params.length)throw Error('RECURSION_OR_ARITY');
  used.add(fn.node.id);const next=[...stack,fn.node.id],env=new Map(),names=new Set();
  fn.params.forEach((p,i)=>{names.add(p.name);env.set(p.id,merged([args[i]],declaration(p)));});
  function target(n){
   if(n?.kind!=='CallExpr'||!Array.isArray(n.inner)||!n.inner.length)throw Error('DIRECT_CALL_REQUIRED');
   const cast=n.inner[0],ref=cast?.inner?.[0],callee=byId.get(ref?.referencedDecl?.id);
   if(cast?.kind!=='ImplicitCastExpr'||cast.castKind!=='FunctionToPointerDecay'||cast.inner.length!==1||ref?.kind!=='DeclRefExpr'||!callee||part(span(ref))!==callee.node.name||callee===entry)throw Error('DIRECT_CALL_REQUIRED');
   return {callee,args:n.inner.slice(1).map(expr)};
  }
  function expr(n){
   step();if(!n)throw Error('INVALID_EXPRESSION');
   const t=n.type?.qualType;
   if(n.kind==='ParenExpr'&&n.inner?.length===1)return merged([expr(n.inner[0])],span(n));
   if(n.kind==='ImplicitCastExpr'&&n.inner?.length===1&&['LValueToRValue','IntegralCast'].includes(n.castKind)&&['long long','int'].includes(t))return expr(n.inner[0]);
   if(n.kind==='DeclRefExpr'&&t==='long long'){
    const x=env.get(n.referencedDecl?.id);if(!x||part(span(n))!==n.referencedDecl.name)throw Error('UNBOUND_REFERENCE');return merged([x],span(n));
   }
   if(n.kind==='IntegerLiteral'&&['int','long long'].includes(t)&&/^\d{1,18}$/.test(n.value??''))return {sensitive:false,trail:[span(n)]};
   if(n.kind==='UnaryOperator'&&['+','-'].includes(n.opcode)&&n.inner?.length===1&&['long long','int'].includes(t))return merged([expr(n.inner[0])],span(n));
   if(n.kind==='BinaryOperator'&&['+','-','*'].includes(n.opcode)&&n.inner?.length===2&&['long long','int'].includes(t))return merged(n.inner.map(expr),span(n));
   if(n.kind==='CallExpr'){
    const {callee,args}=target(n);if(callee.returns!=='long long'||sinks.has(callee.node.id))throw Error('NONSCALAR_EXPRESSION_CALL');
    return merged([invoke(callee,args,next)],span(n));
   }
   throw Error('OUTSIDE_CLOSED_EXPRESSION');
  }
  const rows=fn.body.inner??[];let returned=false,value=null;
  if(rows.length>128)throw Error('STATEMENT_BUDGET');
  for(const statement of rows){
   step();if(returned)throw Error('UNREACHABLE_STATEMENT');
   if(statement.kind==='DeclStmt'&&statement.inner?.length===1){
    const v=statement.inner[0];if(v.kind!=='VarDecl'||v.type?.qualType!=='long long'||v.inner?.length!==1||!name.test(v.name??'')||names.has(v.name)||env.has(v.id)||env.size>=128)throw Error('OUTSIDE_IMMUTABLE_LOCAL');
    const evaluated=expr(v.inner[0]);names.add(v.name);env.set(v.id,merged([evaluated],declaration(v)));
   }else if(statement.kind==='CallExpr'){
    const {callee,args}=target(statement),sink=sinks.get(callee.node.id);
    if(!sink||fn.returns!=='void'||args.length!==callee.params.length)throw Error('UNDECLARED_SINK_OR_STATEMENT_CALL');
    used.add(callee.node.id);
    for(const [i,arg] of args.entries()){
     if(flows.length>=128)throw Error('FLOW_BUDGET');
     flows.push({sink:sink.function,argumentIndex:i,authorization:sink.authorized,origin:arg.sensitive?'SENSITIVE':'PUBLIC',classification:arg.sensitive?(sink.authorized?'AUTHORIZED':'LEAK'):'PUBLIC',callRange:span(statement),argumentRange:span(statement.inner[i+1]),sinkDeclarationRange:declaration(callee.node),trail:arg.trail});
    }
   }else if(statement.kind==='ReturnStmt'&&fn.returns==='long long'&&statement.inner?.length===1){value=expr(statement.inner[0]);returned=true;}
   else throw Error('OUTSIDE_CLOSED_STATEMENT');
  }
  if(fn.returns==='long long'&&!returned)throw Error('MISSING_RETURN');
  return value;
 };
 invoke(entry,entry.params.map((p,i)=>({sensitive:policy.sensitiveParameters.includes(i),trail:[declaration(p)]})),[]);
 if(!flows.length||[...byId.keys()].some(id=>!used.has(id)&&!sinks.has(id)))throw Error('UNMODELED_FUNCTION_OR_NO_FLOW');
 return flows;
}
const pathFor=(language,path)=>typeof path==='string'&&path.length<=256&&new RegExp('^(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\\.'+language+'$').test(path);
function canonicalFlows(flows,source,policy){
 if(!Array.isArray(flows)||flows.length>128)return null;
 const bytes=Buffer.from(source),span=s=>exact(s,'endByte,startByte')&&Number.isInteger(s.startByte)&&Number.isInteger(s.endByte)&&s.startByte>=0&&s.endByte>s.startByte&&s.endByte<=bytes.length,part=r=>bytes.subarray(r.startByte,r.endByte).toString('utf8');
 const result=[];
 for(const f of flows){
  if(!exact(f,'argumentIndex,argumentRange,authorization,callRange,classification,origin,sink,sinkDeclarationRange,trail'))return null;
  const s=policy.sinks.find(x=>x.function===f.sink);
  if(!s||f.authorization!==s.authorized||!['PUBLIC','SENSITIVE'].includes(f.origin)||f.classification!==(f.origin==='PUBLIC'?'PUBLIC':s.authorized?'AUTHORIZED':'LEAK')||!Number.isInteger(f.argumentIndex)||f.argumentIndex<0||f.argumentIndex>15||![f.callRange,f.argumentRange,f.sinkDeclarationRange].every(span)||part(f.sinkDeclarationRange)!==f.sink||f.argumentRange.startByte<f.callRange.startByte||f.argumentRange.endByte>f.callRange.endByte||!Array.isArray(f.trail)||!f.trail.length||f.trail.length>64||!f.trail.every(span))return null;
  result.push({sink:f.sink,argumentIndex:f.argumentIndex,authorization:f.authorization,origin:f.origin,classification:f.classification,callRange:f.callRange,argumentRange:f.argumentRange,sinkDeclarationRange:f.sinkDeclarationRange,trail:f.trail});
 }
 return result;
}
export async function observeNativeCPrivacyFlow(language,input={},options={}){
 if(!languages.includes(language)||!input||Object.keys(input).some(k=>!['source','sourceSha256','revisionSha256','path','expectedToolchainSha256','policy','signal'].includes(k))||typeof input.source!=='string'||!input.source.length||Buffer.byteLength(input.source)>32768||!input.source.isWellFormed()||!pathFor(language,input.path)||![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(x=>typeof x==='string'&&sha.test(x))||hash(input.source)!==input.sourceSha256||input.signal?.aborted)return blocked('INVALID_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input;let policy,tool;
 try{policy=policyOf(input.policy);}catch{return blocked('INVALID_POLICY');}
 if(!lexical(source))return blocked('OUTSIDE_CLOSED_SOURCE');
 try{tool=await registerNativeCPrivacyToolchain(language,{...options,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-native-privacy-'));
 try{
  const file='fixture.'+language,full=join(cwd,file);await writeFile(full,source,{mode:0o600,flag:'wx'});
  const n=tool.native.native;
  const r=await runBoundedProcess({binary:'/usr/bin/env',args:[...(n.library?['LD_LIBRARY_PATH='+n.library]:[]),n.compiler.path,'-x',language==='c'?'c':'c++','-std='+tool.native.configuration.standard,'-target','x86_64-unknown-linux-gnu','-nostdinc',...(language==='cpp'?['-nostdinc++']:[]),'-fsyntax-only','-Werror','-fno-color-diagnostics','-Xclang','-ast-dump=json',file],cwd,signal,timeoutMs:20000,outputLimit:1048576});
  if(!good(r)||hash(await readFile(full))!==sourceSha256)return blocked('NATIVE_TYPE_OR_PARSE_UNCONFIRMED');
  const flows=canonicalFlows(analyze(JSON.parse(r.output),source,policy),source,policy);
  if(!flows?.length||(await registerNativeCPrivacyToolchain(language,{...options,signal})).toolchainSha256!==expectedToolchainSha256||signal?.aborted)return blocked('FLOW_EVIDENCE_UNCONFIRMED');
  return {status:flows.some(f=>f.classification==='LEAK')?'LEAK_OBSERVED':'SCOPED_FLOW_RECORDED',reason:null,scope:{language,path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,policySha256:hash(JSON.stringify(policy))},flows,...flags};
 }catch(e){return blocked(/^[A-Z][A-Z0-9_]{0,79}$/.test(e.message??'')?e.message:'FLOW_OBSERVATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
export function createNativeCPrivacyFlowSampleAdapter(language,options={}){
 if(!languages.includes(language)||Object.keys(options).some(k=>!['binary','libraryPath','expectedToolchainSha256','policy'].includes(k))||typeof options.binary!=='string'||!isAbsolute(options.binary)||options.libraryPath!==undefined&&(typeof options.libraryPath!=='string'||!isAbsolute(options.libraryPath))||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned privacy toolchain required');
 const {binary,libraryPath,expectedToolchainSha256}=options,policy=policyOf(options.policy),policySha256=hash(JSON.stringify(policy));
 const bind=sample=>{
  if(!sample||!pathFor(language,sample.path)||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||!sample.source.length||sample.source.length>32768)throw Error('Immutable native privacy source required');
  const source=Buffer.from(sample.source);if(!Buffer.from(source.toString('utf8')).equals(source))throw Error('Invalid source UTF-8');return {path:sample.path,source,sourceSha256:hash(source),revisionSha256:sample.revisionSha256};
 };
 const evidence=(bound,status,flows,reason)=>({schemaVersion:1,status,language,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,policySha256,flows,reason,...flags});
 return {id:'isolated-'+language+'-native-privacy-flow',language,mode:'closed-native-privacy-flow',toolchain:language+'-privacy:'+hash(JSON.stringify([expectedToolchainSha256,policySha256])),passingStatuses:Object.freeze(['SCOPED_FLOW_RECORDED']),bind,
  canonicalize(report,bound){
   if(!report||!['SCOPED_FLOW_RECORDED','LEAK_OBSERVED','BLOCKED'].includes(report.status))return null;
   const flows=canonicalFlows(report.flows,bound.source,policy),positive=report.status!=='BLOCKED';
   if(!flows||(positive?(report.reason!==null||!flows.length||flows.some(f=>f.classification==='LEAK')!==(report.status==='LEAK_OBSERVED')):flows.length||!(/^[A-Z][A-Z0-9_]{0,79}$/.test(report.reason??''))))return null;
   const canonical=evidence(bound,report.status,flows,report.reason);return JSON.stringify(canonical)===JSON.stringify(report)?canonical:null;
  },
  async observe(bound){
   const r=await observeNativeCPrivacyFlow(language,{path:bound.path,source:bound.source.toString('utf8'),sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,expectedToolchainSha256,policy},{compilerPath:binary,libraryPath});
   if(!r.scope)return evidence(bound,'BLOCKED',[],r.reason??'FLOW_UNCONFIRMED');
   if(r.scope.language!==language||r.scope.path!==bound.path||r.scope.sourceSha256!==bound.sourceSha256||r.scope.revisionSha256!==bound.revisionSha256||r.scope.toolchainSha256!==expectedToolchainSha256||r.scope.policySha256!==policySha256)throw Error('Unbound native privacy flow');
   return evidence(bound,r.status,r.flows,r.reason);
  }
 };
}
