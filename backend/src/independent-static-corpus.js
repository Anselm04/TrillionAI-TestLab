import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {createRequire} from 'node:module';
import {readdir,readFile,lstat,realpath,mkdtemp,mkdir,writeFile,rm} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {tmpdir} from 'node:os';
import {dirname,join,isAbsolute,delimiter} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {observeSubmittedAsyncSemantics} from './typescript-async-semantics.js';
import {analyzeQueryAgainstSchema} from './query-language-frontends.js';
import {validateYamlAgainstDeclaredSchema} from './yaml-declared-schema.js';
import {registerSolidityAstToolchain,observeRegisteredSolidityAst,registeredSolidityFixtureSource} from './solidity-ast-type-observation.js';
import {registerVyperAstToolchain,observeRegisteredVyperAst,registeredVyperFixtureSource} from './vyper-ast-type-observation.js';
import {registerNativeObjectToolchain,observeRegisteredNativeBindings,registeredNativeBindingSource} from './native-object-replay.js';
import {sampleAssuranceAdapter} from './sample-assurance-adapters.js';
import {runBoundedProcess} from './bounded-process.js';
import {analyzeSubmittedScala} from './scala-bounded-syntax.js';
import {analyzeProtobufSchema} from './protobuf-schema-analysis.js';
const require=createRequire(import.meta.url),hash=v=>createHash('sha256').update(v).digest('hex'),digest=x=>hash(JSON.stringify(x)),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,executionAuthorized:false,productionReady:false,deploymentAuthorized:false};
const pyWorker=fileURLToPath(new URL('../tools/python-scalar-types.py',import.meta.url));
const fixtures={
 scala:{path:'Main.scala',source:'def inc(value: Int): Int = value + 1\ndef answer(ok: Boolean): Int = if ok then inc(41) else 0\n'},
 c:{path:'fixture.c',source:registeredNativeBindingSource('c','direct-call')},
 cpp:{path:'fixture.cpp',source:registeredNativeBindingSource('cpp','overload-long')},
 go:{path:'fixture.go',source:'package fixture\nfunc worker(out chan<- int){out<-7;close(out)}\nfunc f(){c:=make(chan int,1);go worker(c);<-c}'},
 python:{path:'fixture.py',source:'def probe(a: int, b: float) -> float:\n    local: float = a + b\n    return local\n'},

 solidity:{path:'Fixture.sol',source:registeredSolidityFixtureSource('uint256')},
 vyper:{path:'fixture.vy',source:registeredVyperFixtureSource('uint256')},
 javascript:{path:'fixture.js',source:'async function load(){ return 7; }\nasync function go(){ const result = await Promise.all([load(),load()]); return result; }\n'},
 typescript:{path:'fixture.ts',source:'async function load(): Promise<number> { return 7; }\nasync function go(): Promise<number> { await load(); load(); return load(); }\n'},
 sql:{path:'query.sql',source:'select SKU as code, quantity from ITEMS where Quantity >= 2'},
 graphql:{path:'query.graphql',source:'query Find { item(sku: "x", count: 2) { quantity sku } }'},
 yaml:{path:'config.yaml',source:'app: probe\nenabled: true\nports: [80,443]\n'},
 protobuf:{path:'fixture.proto',source:'syntax = "proto3";\npackage api; message Item { string sku = 1; int32 quantity = 2; }\n'},
};
export const independentStaticCorpusIds=Object.freeze(Object.keys(fixtures).sort());
export const independentStaticCorpusSource=language=>structuredClone(fixtures[language]);
const deps={javascript:['typescript','6.0.3'],typescript:['typescript','6.0.3'],graphql:['graphql','16.15.0'],yaml:['yaml','2.9.1'],protobuf:['protobufjs','8.8.1']};
async function packageIdentity(name,version){
 let root=dirname(await realpath(require.resolve(name))),meta;
 for(let i=0;i<8;i++){try{const candidate=JSON.parse(await readFile(join(root,'package.json'),'utf8'));if(candidate.name===name){meta=candidate;break;}}catch{}root=dirname(root);}
 if(meta?.version!==version)throw Error('Native corpus package version mismatch');
 const artifacts=[];let size=0;async function walk(dir,relative=''){
  for(const e of (await readdir(dir,{withFileTypes:true})).sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0)){
   if(e.name==='node_modules')continue;
   const path=join(dir,e.name),rel=relative+e.name;
   if(e.isDirectory())await walk(path,rel+'/');
   else if(e.isFile()&&/\.(?:js|cjs|mjs|json|ts)$/.test(e.name)){
    const before=await lstat(path);size+=before.size;if(artifacts.length>=4096||size>64*1024*1024)throw Error('Package artifact budget');
    const content=await readFile(path),after=await lstat(path);
    if(content.length!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Package artifact changed');
    artifacts.push([rel,hash(content)]);
   }else if(e.isSymbolicLink())throw Error('Unexpected package symlink');
  }
 }
 await walk(root);return {name,version,packageSha256:digest(artifacts)};
}
async function pinFile(path,max=128*1024*1024){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Registered absolute tool required');
 const resolved=await realpath(path),before=await lstat(resolved);if(!before.isFile()||before.size<1||before.size>max)throw Error('Tool artifact budget');
 const hasher=createHash('sha256');let size=0;for await(const content of createReadStream(resolved)){size+=content.length;if(size>max)throw Error('Tool artifact budget');hasher.update(content);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Tool artifact changed');
 return {path:resolved,sha256:hasher.digest('hex')};
}
async function registerScala(signal){
 const java=await pinFile(process.env.TESTLAB_SCALA_JAVA),dist=process.env.TESTLAB_SCALA_DISTRIBUTION;
 if(typeof dist!=='string'||!isAbsolute(dist))throw Error('Pinned Scala distribution required');
 const lib=await realpath(join(dist,'lib')),names=(await readdir(lib)).sort();
 const jars=names.filter(n=>n.endsWith('.jar'));
 if(jars.length<2||jars.length>128||!jars.includes('scala3-compiler_3-3.3.8.jar'))throw Error('Unregistered Scala distribution');
 const artifacts=[];for(const n of jars)artifacts.push(await pinFile(join(lib,n)));
 const runtimes=jars.filter(n=>/^scala(?:3-library_3|\-library)-[0-9.]+\.jar$/.test(n)).map(n=>join(lib,n));
 if(runtimes.length!==2)throw Error('Scala runtime closure');
 const jdk=dirname(dirname(java.path)),jvm=[await pinFile(join(jdk,'lib/modules'),512*1024*1024),await pinFile(join(jdk,'lib/server/libjvm.so'))];
 const compiler=['-cp',artifacts.map(a=>a.path).join(delimiter),'dotty.tools.dotc.Main'];
 const version=await runBoundedProcess({binary:java.path,args:[...compiler,'-version'],timeoutMs:15000,signal});
 if(version.status!=='COMMAND_SUCCEEDED'||version.outputTruncated||!version.terminationConfirmed||!/Scala compiler version 3\.3\.8\b/.test(version.output))throw Error('Scala version mismatch');
 return {java,jvm,artifacts,runtimes,compiler,version:'3.3.8'};
}
export async function registerIndependentStaticCorpus({language,signal}={}){
 if(!Object.hasOwn(fixtures,language)||signal?.aborted)throw Error('Unavailable static corpus');
 const dependencies=deps[language]?[await packageIdentity(...deps[language])]:[];
 if(language==='protobuf')dependencies.push(await packageIdentity('long','5.3.2'));
 const native=language==='scala'?await registerScala(signal):['c','cpp'].includes(language)?await registerNativeObjectToolchain(language,{signal}):language==='go'?{binary:await pinFile(process.env.TESTLAB_GO_SYNTAX)}:language==='python'?{binary:await pinFile(process.env.TESTLAB_PYTHON_SCALAR_BIN),worker:await pinFile(pyWorker)}:language==='solidity'?await registerSolidityAstToolchain({signal}):language==='vyper'?await registerVyperAstToolchain({signal}):null;
 const body={schemaVersion:1,language,dependencies,native,node:process.version,sqlite:process.versions.sqlite??null,fixtureSha256:digest(fixtures[language]),lockSha256:hash(await readFile(new URL('../package-lock.json',import.meta.url)))};
 if(signal?.aborted)throw Error('Static corpus cancelled');
 return {...body,toolchainSha256:digest(body)};
}
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
function check(condition){if(!condition)throw Error('Independent static oracle disagreement');}
async function inspect(language,fixture,revisionSha256,tool,signal){
 const {path,source}=fixture;
 if(language==='scala'){
  const results=[];const base='def inc(value: Int): Int = value + 1\n';
  for(const [text,status] of [[source,'ANALYZED'],[base+'def answer(): Int = inc(true)\n','DIAGNOSTICS']]){
   const analysis=analyzeSubmittedScala([{path,source:text}]);check(analysis.status===status&&analysis.executed===false);
   const cwd=await mkdtemp(join(tmpdir(),'testlab-scala-static-'));
   try{
    await mkdir(join(cwd,'classes'),{mode:0o700});await writeFile(join(cwd,path),text,{mode:0o600,flag:'wx'});
    const r=await runBoundedProcess({binary:tool.native.java.path,args:[...tool.native.compiler,'-color:never','-classpath',tool.native.runtimes.join(delimiter),'-d','classes',path],cwd,timeoutMs:45000,outputLimit:16000,signal});
    check(r.terminationConfirmed&&!r.outputTruncated&&hash(await readFile(join(cwd,path)))===hash(text));
    if(status==='ANALYZED')check(r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&(await readdir(join(cwd,'classes'),{recursive:true})).some(n=>n.endsWith('.class')));
    else check(r.status==='COMMAND_FAILED'&&r.exitCode!==0&&r.output.includes('Type Mismatch Error'));
    results.push({analysis,compiler:status==='ANALYZED'?'ACCEPTED':'TYPE_MISMATCH',sourceSha256:hash(text)});
   }finally{await rm(cwd,{recursive:true,force:true});}
  }return {results};
 }
 if(['c','cpp'].includes(language)){
  const ids=language==='c'?['direct-call','invalid-type']:['overload-long','overload-int','invalid-type'],results=[];
  for(const fixtureId of ids){const r=await observeRegisteredNativeBindings({language,fixtureId,revisionSha256,expectedToolchainSha256:tool.native.toolchainSha256,signal});
   check(r.status===(fixtureId==='invalid-type'?'COMPILER_REJECTED':'BINDINGS_OBSERVED')&&r.executed===false&&r.scope?.revisionSha256===revisionSha256);
   results.push({fixtureId,status:r.status,scope:r.scope,...(r.bindings?{bindings:r.bindings}:{reason:r.reason})});
  }
  check(results[0].scope.sourceSha256===hash(source));return {results};
 }
 if(language==='go'){
  const adapter=sampleAssuranceAdapter('go-typed-channel-concurrency',{binary:tool.native.binary.path}),results=[];
  for(const [text,status] of [[source,'OBSERVED'],['package fixture\nfunc wrong(c <-chan int){c<-1}','TYPE_ERRORS'],['package fixture\nfunc worker(){}\nfunc f(){x:=worker;go x()}','PARTIAL']]){
   const bound=adapter.bind({path,revisionSha256,source:Buffer.from(text)}),report=await adapter.observe(bound);
   check(report.status===status&&report.executed===false&&report.sourceSha256===hash(text)&&same(adapter.canonicalize(report,bound),report));results.push(report);
  }return {results};
 }
 if(language==='python'){
  const helper='import sys,json,runpy; assert sys.implementation.name=="cpython" and sys.version_info[:3]==(3,12,8); m=runpy.run_path(sys.argv[1]); print(json.dumps(m["analyze"](json.loads(sys.argv[2])),separators=(",",":")))';
  const results=[];for(const [text,status] of [[source,'CHECKED'],["def probe(a: int) -> str:\n    local: int = 'bad'\n    return a\n",'TYPE_MISMATCH']]){
   const request={schemaVersion:1,path,revisionSha256,sourceSha256:hash(text),sourceBase64:Buffer.from(text).toString('base64')};
   const r=await runBoundedProcess({binary:tool.native.binary.path,args:['-I','-B','-c',helper,tool.native.worker.path,JSON.stringify(request)],timeoutMs:10000,outputLimit:65536,signal});
   check(r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated);
   const report=JSON.parse(r.output);check(report.status===status&&report.executed===false&&report.sourceSha256===hash(text)&&report.revisionSha256===revisionSha256&&report.analyzerSha256===tool.native.worker.sha256);results.push(report);
  }
  check(same(results[0].checks.map(r=>r.inferred),['float','float'])&&same(results[1].checks.map(r=>r.status),['MISMATCH','MISMATCH']));return {results};
 }
 if(['solidity','vyper'].includes(language)){
  const observe=language==='solidity'?observeRegisteredSolidityAst:observeRegisteredVyperAst,results=[];
  for(const fixtureId of ['uint256','bool','type-error']){const r=await observe({fixtureId,revisionSha256,expectedToolchainSha256:tool.native.toolchainSha256,signal});
   check(r.status===(fixtureId==='type-error'?'COMPILER_TYPE_REJECTED':'TYPES_OBSERVED'));
   check(r.executedCustomerSource===false&&r.executed===false&&r.scope?.revisionSha256===revisionSha256);
   results.push({fixtureId,status:r.status,scope:r.scope,...(r.observation?{observation:r.observation}:{diagnostic:r.diagnostic})});
  }
  check(results[0].scope.sourceSha256===hash(source));return {results};
 }
 if(['javascript','typescript'].includes(language)){
  const run=s=>observeSubmittedAsyncSemantics({source:s,path,revisionSha256,sourceSha256:hash(s)});
  const actual=run(source),bad=run('async function load(){return 7;} async function go(){const p=load();}');
  check(actual.status==='ANALYZED'&&bad.status==='PARTIAL'&&bad.calls[0]?.disposition==='STORED_UNRESOLVED');
  const observed=actual.calls.map(c=>c.disposition),expected=language==='javascript'?['AWAITED','JOINED_BY_ALL','JOINED_BY_ALL']:['AWAITED','FLOATING','RETURNED'];
  check(same(observed,expected));return {actual,negative:bad,expected};
 }
 if(language==='sql'){
  const schema=[{name:'Items',columns:['sku','quantity']}],run=s=>analyzeQueryAgainstSchema({language,source:s,path,schema,revisionSha256});
  const actual=run(source),negative=run('select missing from Items'),db=new DatabaseSync(':memory:');
  try{db.exec('CREATE TABLE Items(sku TEXT, quantity INTEGER)');const native=db.prepare(source).columns().map(({name,column})=>({name,sourceColumn:column}));
   let nativeRejected=false;try{db.prepare('select missing from Items');}catch{nativeRejected=true;}
   check(actual.schemaValidation.status==='VALIDATED'&&same(actual.schemaValidation.columns,native)&&same(native,[{name:'code',sourceColumn:'sku'},{name:'quantity',sourceColumn:'quantity'}])&&negative.schemaValidation.status==='INVALID_QUERY'&&nativeRejected);
   return {actual,negative,native,nativeRejected};
  }finally{db.close();}
 }
 if(language==='graphql'){
  const schema='schema { query: Store } type Store { item(sku: ID!, count: Int): Item } type Item { sku: ID!, quantity: Int! }';
  const run=s=>analyzeQueryAgainstSchema({language,source:s,path,schema,revisionSha256}),actual=run(source),negative=run('query { item(sku: "x") { absent } }');
  const binding=actual.schemaValidation.bindings.map(b=>[b.kind,b.returnType??b.inputType]);
  check(actual.schemaValidation.status==='VALIDATED'&&same(binding,[['FIELD','Item'],['ARGUMENT','ID!'],['ARGUMENT','Int'],['FIELD','Int!'],['FIELD','ID!']])&&negative.schemaValidation.status==='INVALID_QUERY');
  return {actual,negative,binding};
 }
 if(language==='yaml'){
  const schema={kind:'mapping',properties:{app:{kind:'string',maxLength:12},enabled:{kind:'boolean'},ports:{kind:'sequence',maxItems:2,items:{kind:'integer'}}},required:['app','enabled']};
  const run=s=>validateYamlAgainstDeclaredSchema({source:s,path,schema,revisionSha256}),actual=run(source),negative=run('app: probe\nenabled: yes\n');
  check(actual.status==='VALIDATED'&&actual.bindings.some(b=>b.field==='$/enabled'&&b.role==='VALUE_TYPE')&&negative.status==='INVALID_CONFIGURATION'&&negative.diagnostics.some(d=>d.code==='TYPE_MISMATCH'));
  return {actual,negative};
 }
 if(language==='protobuf'){
  const actual=analyzeProtobufSchema(path,source),negative=analyzeProtobufSchema(path,'syntax = "proto3"; package api; message Item { string sku = 1; int32 quantity = 1; }');
  const item=actual.declarations.find(d=>d.name==='.api.Item'),fields=item?.fields.map(f=>[f.name,f.number,f.type]);
  check(same(fields,[['sku',1,'string'],['quantity',2,'int32']])&&negative.status==='INVALID');
  return {actual,negative,fields};
 }
 throw Error('Unknown static fixture');
}
export async function observeIndependentStaticCorpus(input={}){
 if(!input||Object.keys(input).some(k=>!['language','path','source','sourceSha256','revisionSha256','expectedToolchainSha256','signal'].includes(k))||!Object.hasOwn(fixtures,input.language)||input.signal?.aborted||
 typeof input.revisionSha256!=='string'||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.revisionSha256)||!sha.test(input.expectedToolchainSha256)||input.path!==fixtures[input.language].path||input.source!==fixtures[input.language].source||input.sourceSha256!==hash(input.source))return {status:'BLOCKED',...flags};
 try{
  const tool=await registerIndependentStaticCorpus(input);if(tool.toolchainSha256!==input.expectedToolchainSha256)return {status:'BLOCKED',...flags};
  const observation=await inspect(input.language,fixtures[input.language],input.revisionSha256,tool,input.signal);
  if(input.signal?.aborted||(await registerIndependentStaticCorpus(input)).toolchainSha256!==tool.toolchainSha256)return {status:'BLOCKED',...flags};
  return {status:'STATIC_CORPUS_MATCHED',scope:{language:input.language,path:input.path,sourceSha256:input.sourceSha256,revisionSha256:input.revisionSha256,toolchainSha256:tool.toolchainSha256,configurationSha256:digest({language:input.language,fixture:fixtures[input.language],oracle:'fixed positive and negative static reference v1'})},observation,observationSha256:digest(observation),...flags};
 }catch{return {status:'BLOCKED',...flags};}
}
