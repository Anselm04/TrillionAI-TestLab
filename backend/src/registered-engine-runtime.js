import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {createRequire} from 'node:module';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {analyzeQueryAgainstSchema} from './query-language-frontends.js';
import {typeCheckTypeScriptFile} from './typescript-syntax.js';
import {validateWasmModule} from './wasm-module-validation.js';
import {runBoundedProcess} from './bounded-process.js';

const require=createRequire(import.meta.url);
const digest=value=>createHash('sha256').update(value).digest('hex');
const sha=/^[a-f0-9]{64}$/;
const allowed=new Set(['language','fixtureId','revisionSha256','expectedToolchainSha256','signal']);
const languages=new Set(['typescript','webassembly','sql','graphql']);
const ids=new Set(['positive','alternate','wrong-oracle','invalid-source']);
const blocked=(reason,executionAttempted=false)=>({status:'BLOCKED',reason,executionAttempted,executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false});
async function fileHash(path){
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>256*1024*1024)throw Error('Engine file budget');
 const h=createHash('sha256');let size=0;
 for await(const chunk of createReadStream(resolved)){size+=chunk.length;if(size>256*1024*1024)throw Error('Engine file budget');h.update(chunk);}
 const after=await lstat(resolved);
 if(size!==before.size||before.ino!==after.ino||before.size!==after.size||before.mtimeMs!==after.mtimeMs)throw Error('Engine file changed');
 return {path:resolved,sha256:h.digest('hex')};
}
export async function registerEngineRuntime(language){
 if(!languages.has(language))throw Error('Unregistered engine');
 const components=[{role:'node',...await fileHash(process.execPath)}];
 const packageName={typescript:'typescript',webassembly:'wabt',graphql:'graphql'}[language];
 if(packageName){
  components.push({role:packageName,...await fileHash(require.resolve(packageName))});
  components.push({role:'package-lock',...await fileHash(new URL('../package-lock.json',import.meta.url).pathname)});
 }
 let version=packageName==='typescript'?require('typescript').version:packageName==='graphql'?require('graphql').version:packageName==='wabt'?'wabt@1.0.39':null;
 if(language==='sql'){const db=new DatabaseSync(':memory:');try{version=db.prepare('SELECT sqlite_version() AS version').get().version;}finally{db.close();}}
 const info={schemaVersion:1,language,node:process.version,v8:process.versions.v8,version,components};
 return {...info,toolchainSha256:digest(JSON.stringify(info))};
}
const querySchema=[{name:'Users',columns:['id','name']},{name:'Orders',columns:['user_id','amount']}];
const queryRows={Users:[[1,'ann'],[2,'bob']],Orders:[[1,10],[2,3]]};
const graphqlSchema='type Query { item(id: ID!): Item } type Item { id: ID!, name: String! }';
const graphqlItems={one:{id:'one',name:'ann'},two:{id:'two',name:'bob'}};
const fixed=(language,id)=>{
 const alternate=id==='alternate',invalid=id==='invalid-source',wrong=id==='wrong-oracle';
 if(language==='typescript'){
  const src='function probe(a:number,b:number):number { return '+(invalid?'a + "bad"':alternate?'a-b':'a+b')+'; }\n';
  return {source:src,expected:wrong?11:alternate?4:10,args:[7,3]};
 }
 if(language==='webassembly'){
  const source='(module (func (export "probe") (param i32 i32) (result i32) local.get 0 local.get 1 '+(invalid?'f32.add':alternate?'i32.sub':'i32.add')+'))';
  return {source,expected:wrong?11:alternate?4:10,args:[7,3]};
 }
 if(language==='sql'){
  const source='SELECT u.'+(invalid?'missing':'name')+' AS customer FROM Users AS u INNER JOIN Orders AS o ON u.id=o.user_id WHERE o.amount '+(alternate?'<':'>=')+' 5';
  return {source,schema:querySchema,rows:queryRows,expected:[{customer:wrong?'wrong':alternate?'bob':'ann'}]};
 }
 const source='query Q($id: ID!) { item(id:$id) { ...Fields } } fragment Fields on Item { '+(invalid?'unknown':'name')+' }';
 return {source,schema:graphqlSchema,items:graphqlItems,variables:{id:alternate?'two':'one'},expected:{item:{name:wrong?'wrong':alternate?'bob':'ann'}}};
};
async function executeFixture(language,id,fixture,signal){
 if(language==='typescript'){
  const checked=typeCheckTypeScriptFile(fixture.source,'fixture.ts');
  if(checked.status!=='CHECKED')return {rejected:'TYPECHECK_REJECTED'};
  const ts=require('typescript');
  const emitted=ts.transpileModule(fixture.source,{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS},reportDiagnostics:true});
  if(emitted.diagnostics?.some(d=>d.category===ts.DiagnosticCategory.Error))return {rejected:'TRANSPILE_REJECTED'};
  const wrapper='\nprocess.stdout.write(String(probe(7,3))+"\\n");\n',source=emitted.outputText+wrapper;
  const directory=await mkdtemp(join(tmpdir(),'testlab-ts-fixed-runtime-'));
  try{
   const path=join(directory,'fixture.cjs');await writeFile(path,source,{mode:0o600,flag:'wx'});
   const r=await runBoundedProcess({binary:process.execPath,args:[path],cwd:directory,timeoutMs:5000,outputLimit:1024,signal});
   if(r.status!=='COMMAND_SUCCEEDED'||r.exitCode!==0||!r.terminationConfirmed||r.outputTruncated||!/^(-?[0-9]+)\n$/.test(r.output)||digest(await readFile(path))!==digest(source))return {blocked:'EXECUTION_UNCONFIRMED'};
   return {observed:Number(r.output.trim()),artifactSha256:digest(source)};
  }finally{await rm(directory,{recursive:true,force:true});}
 }
 if(language==='webassembly'){
  const bytes=Buffer.from(fixture.source),validation=await validateWasmModule('fixture.wat',bytes);
  if(validation.status!=='VALIDATED')return {rejected:'WASM_VALIDATION_REJECTED'};
  const wabt=await require('wabt')();let parsed;
  try{
   parsed=wabt.parseWat('fixture.wat',fixture.source);parsed.resolveNames();parsed.validate();
   const binary=Buffer.from(parsed.toBinary({canonicalize_lebs:true,write_debug_names:false}).buffer);
   if(digest(binary)!==validation.binarySha256||binary.length>1024)return {blocked:'ASSEMBLY_MISMATCH'};
   const module=new WebAssembly.Module(binary);
   if(WebAssembly.Module.imports(module).length||JSON.stringify(WebAssembly.Module.exports(module))!==JSON.stringify([{name:'probe',kind:'function'}]))return {blocked:'WASM_CONTRACT_MISMATCH'};
   const instance=new WebAssembly.Instance(module,{});
   return {observed:instance.exports.probe(...fixture.args),artifactSha256:digest(binary)};
  }finally{parsed?.destroy();}
 }
 if(language==='sql'){
  const checked=analyzeQueryAgainstSchema({language:'sql',path:'fixture.sql',source:fixture.source,schema:fixture.schema,revisionSha256:digest(fixture.source),profile:'joined-select-v1'});
  if(checked.schemaValidation.status!=='VALIDATED')return {rejected:'SCHEMA_REJECTED'};
  const db=new DatabaseSync(':memory:');
  try{
   db.exec('CREATE TABLE Users(id INTEGER,name TEXT); CREATE TABLE Orders(user_id INTEGER,amount INTEGER);');
   for(const row of fixture.rows.Users)db.prepare('INSERT INTO Users VALUES (?,?)').run(...row);
   for(const row of fixture.rows.Orders)db.prepare('INSERT INTO Orders VALUES (?,?)').run(...row);
   const rows=db.prepare(fixture.source).all().map(row=>({...row}));
   return {observed:rows,artifactSha256:null};
  }finally{db.close();}
 }
 const checked=analyzeQueryAgainstSchema({language:'graphql',path:'fixture.graphql',source:fixture.source,schema:fixture.schema,revisionSha256:digest(fixture.source),profile:'graphql-document-v1'});
 if(checked.schemaValidation.status!=='VALIDATED')return {rejected:'SCHEMA_REJECTED'};
 const gql=require('graphql'),schema=gql.buildSchema(fixture.schema);
 const result=await gql.execute({schema,document:gql.parse(fixture.source),variableValues:fixture.variables,rootValue:{item:({id})=>fixture.items[id]??null}});
 if(result.errors?.length||!result.data)return {blocked:'GRAPHQL_EXECUTION_UNCONFIRMED'};
 return {observed:JSON.parse(JSON.stringify(result.data)),artifactSha256:null};
}

/** Execute only in-repository fixed fixtures on the existing toolchains. No
 * customer input, arbitrary resolver, external DB, imports or scripts. */
export async function observeRegisteredEngineRuntime(input={}){
 if(!input||Object.keys(input).some(k=>!allowed.has(k))||!languages.has(input.language)||!ids.has(input.fixtureId)||
    typeof input.revisionSha256!=='string'||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.revisionSha256)||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {language,fixtureId,revisionSha256,expectedToolchainSha256,signal}=input;
 if(signal?.aborted)return blocked('CANCELLED');
 let pin;try{pin=await registerEngineRuntime(language);}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(pin.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 if(signal?.aborted)return blocked('CANCELLED');
 const fixture=fixed(language,fixtureId),{source,expected,...inputs}=fixture;
 const scope={revisionSha256,sourceSha256:digest(source),fixtureInputSha256:digest(JSON.stringify(inputs)),oracleSha256:digest(JSON.stringify(expected)),toolchainSha256:expectedToolchainSha256};
 try{
  const result=await executeFixture(language,fixtureId,fixture,signal);
  if(signal?.aborted)return blocked('CANCELLED',true);
  if((await registerEngineRuntime(language)).toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_CHANGED',true);
  if(result.blocked)return blocked(result.blocked,true);
  if(result.rejected)return {status:'SOURCE_REJECTED',reason:result.rejected,scope,executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
  if(fixtureId==='invalid-source')return blocked('INVALID_SOURCE_ACCEPTED',true);
  const observed=result.observed;
  return {status:JSON.stringify(observed)===JSON.stringify(expected)?'FIXTURE_MATCHED':'FIXTURE_MISMATCHED',language,fixtureId,scope,artifactSha256:result.artifactSha256,
    observed,expected,executed:true,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF',
    limitations:['Fixed local trusted fixture only','No customer code, arbitrary imports, production database/resolver, independent host or deployment qualification']};
 }catch{return blocked('OBSERVATION_UNCONFIRMED',true);}
}
