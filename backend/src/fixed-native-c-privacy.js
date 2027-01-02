import {createHash} from 'node:crypto';
import {mkdtemp,mkdir,rm,writeFile,readFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,isAbsolute} from 'node:path';
import {registerNativeCIntervalToolchain} from './native-c-interval-analysis.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const languages=['c','cpp'];
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
export const FIXED_NATIVE_C_PRIVACY_SOURCE=`long long relay(long long value) { return value; }
void public_sink(long long value) {}
void private_sink(long long value) {}
void entry(long long secret, long long public_value) {
    long long alias = relay(secret);
    public_sink(alias);
    private_sink(alias);
    public_sink(public_value);
}
`;
const variant=FIXED_NATIVE_C_PRIVACY_SOURCE.replace('relay(secret)','relay(public_value)');
const namePattern=/^[A-Za-z_][A-Za-z0-9_]*$/;
export async function registerFixedNativeCPrivacyToolchain(language,options={}){
 if(!languages.includes(language))throw Error('Unsupported fixed native privacy language');
 const native=await registerNativeCIntervalToolchain({...options,language});
 const identity={native,sourceSha256:hash(FIXED_NATIVE_C_PRIVACY_SOURCE),variantSha256:hash(variant),configuration:'CLOSED_NATIVE_SCALAR_DIRECT_FLOW_FIXED_NO_EXECUTION'};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
function projection(ast,source){
 const root=ast?.inner?.filter(n=>!n.isImplicit&&Number.isSafeInteger(n.loc?.offset));
 if(ast?.kind!=='TranslationUnitDecl'||!Array.isArray(root)||JSON.stringify(root.map(n=>n.name))!==JSON.stringify(['relay','public_sink','private_sink','entry'])||root.some(n=>n.kind!=='FunctionDecl'||typeof n.id!=='string'||n.storageClass||n.variadic))throw Error('Fixed functions required');
 const data=Buffer.from(source),range=n=>{
  const a=n.range?.begin,b=n.range?.end,startByte=a?.offset,endByte=b?.offset+b?.tokLen;
  if(!Number.isInteger(startByte)||!Number.isInteger(endByte)||startByte<0||endByte<=startByte||endByte>data.length||a.expansionLoc||b.expansionLoc||a.spellingLoc||b.spellingLoc)throw Error('Unconfirmed native range');
  return {startByte,endByte};
 },part=r=>data.subarray(r.startByte,r.endByte).toString('utf8'),decl=n=>{
  if(!Number.isInteger(n.loc?.offset)||!Number.isInteger(n.loc?.tokLen))throw Error('Unconfirmed declaration');
  const r={startByte:n.loc.offset,endByte:n.loc.offset+n.loc.tokLen};if(part(r)!==n.name)throw Error('Declaration mismatch');return r;
 };
 function unpack(fn,type,arity){
  const args=fn.inner?.slice(0,-1),body=fn.inner?.at(-1);
  if(fn.type?.qualType!==type||args?.length!==arity||body?.kind!=='CompoundStmt'||args.some(p=>p.kind!=='ParmVarDecl'||p.type?.qualType!=='long long'||!namePattern.test(p.name)||typeof p.id!=='string'||p.inner?.length))throw Error('Fixed declarations required');
  return {fn,args,body};
 }
 const relay=unpack(root[0],'long long (long long)',1),pub=unpack(root[1],'void (long long)',1),priv=unpack(root[2],'void (long long)',1),entry=unpack(root[3],'void (long long, long long)',2);
 if(pub.body.inner?.length||priv.body.inner?.length||relay.body.inner?.length!==1||relay.body.inner[0].kind!=='ReturnStmt'||relay.body.inner[0].inner?.length!==1)throw Error('Fixed function bodies required');
 const cast=(node,kind)=>{if(node?.kind!=='ImplicitCastExpr'||node.castKind!==kind||node.inner?.length!==1)throw Error('Unconfirmed native conversion');return node.inner[0];};
 const ref=(node,kind,id)=>{const a=cast(node,kind);if(a.kind!=='DeclRefExpr'||a.referencedDecl?.id!==id||a.inner?.length)throw Error('Unconfirmed native binding');return a;};
 ref(relay.body.inner[0].inner[0],'LValueToRValue',relay.args[0].id);
 const statements=entry.body.inner;
 if(statements?.length!==4||statements[0].kind!=='DeclStmt'||statements[0].inner?.length!==1)throw Error('Fixed entry body required');
 const alias=statements[0].inner[0];
 if(alias.kind!=='VarDecl'||alias.name!=='alias'||alias.type?.qualType!=='long long'||alias.inner?.length!==1)throw Error('Fixed local required');
 function call(node,callee){
  if(node?.kind!=='CallExpr'||node.inner?.length!==2)throw Error('Direct single argument call required');
  const target=ref(node.inner[0],'FunctionToPointerDecay',callee.fn.id);
  if(part(range(target))!==callee.fn.name)throw Error('Call target mismatch');
  return node.inner[1];
 }
 const initializer=call(alias.inner[0],relay),origin=cast(initializer,'LValueToRValue'),sourceParam=entry.args.find(a=>a.id===origin.referencedDecl?.id);
 if(origin.kind!=='DeclRefExpr'||!sourceParam||part(range(origin))!==sourceParam.name)throw Error('Origin binding missing');
 const sensitive=sourceParam.id===entry.args[0].id;
 const sinks=[pub,priv,pub],flows=[];
 for(let i=0;i<3;i++){
  const sink=sinks[i],node=statements[i+1],expected=i<2?alias:entry.args[1],arg=ref(call(node,sink),'LValueToRValue',expected.id);
  const isSensitive=i<2&&sensitive,authorized=sink===priv;
  if(part(range(arg))!==expected.name)throw Error('Argument binding mismatch');
  flows.push({sink:sink.fn.name,authorization:authorized,classification:isSensitive?(authorized?'AUTHORIZED':'LEAK'):'PUBLIC',callRange:range(node),argumentRange:range(arg),sinkDeclarationRange:decl(sink.fn),trail:i<2?[decl(sourceParam),range(origin),decl(relay.fn),decl(alias),range(arg)]:[decl(expected),range(arg)]});
 }
 return flows;
}
async function observeOne(language,tool,source,cwd,signal){
 const file='fixture.'+language,path=join(cwd,file);await writeFile(path,source,{mode:0o600,flag:'wx'});
 const n=tool.native.native;
 const result=await runBoundedProcess({binary:'/usr/bin/env',args:[...(n.library?['LD_LIBRARY_PATH='+n.library]:[]),n.compiler.path,'-x',language==='c'?'c':'c++','-std='+tool.native.configuration.standard,'-target','x86_64-unknown-linux-gnu','-nostdinc',...(language==='cpp'?['-nostdinc++']:[]),'-fsyntax-only','-Werror','-fno-color-diagnostics','-Xclang','-ast-dump=json',file],cwd,signal,timeoutMs:20000,outputLimit:1048576});
 if(!good(result)||hash(await readFile(path))!==hash(source))throw Error('Native privacy parse failed');
 return projection(JSON.parse(result.output),source);
}
export async function observeFixedNativeCPrivacy(language,input={},options={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return blocked('INVALID_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerFixedNativeCPrivacyToolchain(language,{...options,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const root=await mkdtemp(join(tmpdir(),'testlab-native-c-privacy-'));
 try{
  const a=join(root,'first'),b=join(root,'second'),c=join(root,'mutation');for(const p of [a,b,c])await mkdir(p,{mode:0o700});
  const first=await observeOne(language,tool,FIXED_NATIVE_C_PRIVACY_SOURCE,a,signal),second=await observeOne(language,tool,FIXED_NATIVE_C_PRIVACY_SOURCE,b,signal),mutant=await observeOne(language,tool,variant,c,signal);
  if(JSON.stringify(first)!==JSON.stringify(second)||JSON.stringify(first.map(f=>f.classification))!==JSON.stringify(['LEAK','AUTHORIZED','PUBLIC'])||mutant.some(f=>f.classification!=='PUBLIC')||(await registerFixedNativeCPrivacyToolchain(language,{...options,signal})).toolchainSha256!==expectedToolchainSha256||signal?.aborted)return blocked('PRIVACY_CONTROLS_UNCONFIRMED');
  return {status:'FIXED_C_PRIVACY_MATCHED',language,revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,flows:first,mutationFlows:mutant,projectionSha256:hash(JSON.stringify([first,mutant])),...flags};
 }catch{return blocked('PRIVACY_OBSERVATION_UNCONFIRMED');}finally{await rm(root,{recursive:true,force:true});}
}
export function createFixedNativeCPrivacySampleAdapter(language,options={}){
 if(!languages.includes(language)||Object.keys(options).some(k=>!['binary','libraryPath','expectedToolchainSha256'].includes(k))||typeof options.binary!=='string'||!isAbsolute(options.binary)||options.libraryPath!==undefined&&(typeof options.libraryPath!=='string'||!isAbsolute(options.libraryPath))||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned native privacy toolchain required');
 const {binary,libraryPath,expectedToolchainSha256}=options;
 const bind=sample=>{
  if(sample?.path!=='fixture.'+language||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||!Buffer.from(sample.source).equals(Buffer.from(FIXED_NATIVE_C_PRIVACY_SOURCE)))throw Error('Exact fixed native privacy fixture required');
  return {path:sample.path,source:Buffer.from(sample.source),sourceSha256:hash(sample.source),revisionSha256:sample.revisionSha256};
 };
 const evidence=(bound,status,projectionSha256)=>({schemaVersion:1,status,language,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,projectionSha256,...flags});
 return {id:'isolated-fixed-'+language+'-privacy',language,mode:'fixed-native-privacy-controls',toolchain:language+'-privacy:'+expectedToolchainSha256,passingStatuses:Object.freeze(['FIXED_C_PRIVACY_MATCHED']),bind,
  canonicalize(report,bound){if(!report||!['FIXED_C_PRIVACY_MATCHED','BLOCKED'].includes(report.status)||(report.status==='BLOCKED'?report.projectionSha256!==null:typeof report.projectionSha256!=='string'||!sha.test(report.projectionSha256)))return null;const r=evidence(bound,report.status,report.projectionSha256);return JSON.stringify(r)===JSON.stringify(report)?r:null;},
  async observe(bound){const r=await observeFixedNativeCPrivacy(language,{revisionSha256:bound.revisionSha256,expectedToolchainSha256},{compilerPath:binary,libraryPath});if(r.status!=='FIXED_C_PRIVACY_MATCHED')return evidence(bound,'BLOCKED',null);if(r.language!==language||r.sourceSha256!==bound.sourceSha256||r.revisionSha256!==bound.revisionSha256||r.toolchainSha256!==expectedToolchainSha256)throw Error('Unbound native privacy observation');return evidence(bound,r.status,r.projectionSha256);}
 };
}
