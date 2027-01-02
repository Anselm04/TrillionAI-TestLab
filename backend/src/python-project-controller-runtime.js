import {mkdir,open,link,rm,realpath,lstat} from 'node:fs/promises';
import {constants} from 'node:fs';
import {isAbsolute,resolve,join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {normalizeProjectExecutionScope,sameProjectExecutionScope} from './project-execution-scope.js';
import {maximumGuestMilliseconds} from './execution-credits.js';
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sha=/^[a-f0-9]{64}$/;
const matches=(value,pattern)=>typeof value==='string'&&pattern.test(value);
const maximumBundle=1024*1024;
const equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b);

// The protected controller accepts enrolled reviewed Python profiles only.
// Role private keys and approved source files stay in the separate services.
// This runtime is scoped to one tenant/project and never authorizes billing
// or exposes an execution endpoint by itself.
export async function createPythonProjectControllerRuntime({scope,profiles,bundleRoot}={}){
 const projectScope=normalizeProjectExecutionScope(scope);
 if(!projectScope||typeof bundleRoot!=='string'||!isAbsolute(bundleRoot)||resolve(bundleRoot)!==bundleRoot||!Array.isArray(profiles)||!profiles.length||profiles.length>32)throw Error('Protected Python controller configuration required');
 const registered=new Map();
 for(const p of profiles){
  if(p?.kind!=='python-runtime-project'||!matches(p.id,id)||registered.has(p.id)||!matches(p.definitionSha256,sha)||!matches(p.revisionSha256,sha)||
     !sameProjectExecutionScope(projectScope,normalizeProjectExecutionScope(p.scope))||[p.execute,p.verify,p.recover].some(fn=>typeof fn!=='function'))throw Error('Invalid scoped Python controller profile');
  registered.set(p.id,Object.freeze({...p}));
 }
 await mkdir(bundleRoot,{recursive:true,mode:0o700});
 const info=await lstat(bundleRoot);
 if(await realpath(bundleRoot)!==bundleRoot||!info.isDirectory()||(info.mode&0o077)!==0||info.uid!==process.getuid?.())throw Error('Private Python controller bundle directory required');
 function contextOf(expected){
  if(!matches(expected?.runId,uuid))throw Error('Invalid reviewed Python run');
  const profile=registered.get(expected.profileId);
  if(!profile||expected.definitionSha256!==profile.definitionSha256||expected.revisionSha256!==profile.revisionSha256)throw Error('Unapproved Python controller context');
  return {profile,context:{runId:expected.runId,profileId:profile.id,definitionSha256:profile.definitionSha256,revisionSha256:profile.revisionSha256}};
 }
 async function readBundle(runId){
  if(!matches(runId,uuid))throw Error('Invalid reviewed Python run');
  const fd=await open(join(bundleRoot,runId+'.json'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{const s=await fd.stat();if(!s.isFile()||s.nlink!==1||(s.mode&0o077)!==0||s.uid!==process.getuid?.()||s.size<1||s.size>maximumBundle)throw Error('Unsafe Python controller bundle');return JSON.parse(await fd.readFile('utf8'));}finally{await fd.close();}
 }
 async function writeBundle(bundle){
  const data=JSON.stringify(bundle);if(Buffer.byteLength(data)>maximumBundle)throw Error('Python controller bundle budget');
  const temporary=join(bundleRoot,'.'+randomUUID()),final=join(bundleRoot,bundle.observation.runId+'.json');let fd;
  try{
   fd=await open(temporary,'wx',0o600);await fd.writeFile(data);await fd.sync();await fd.close();fd=null;
   try{await link(temporary,final);}catch(error){if(error.code!=='EEXIST'||!equal(await readBundle(bundle.observation.runId),bundle))throw Error('Conflicting Python controller bundle');}
  }finally{await fd?.close();await rm(temporary,{force:true});}
  const directory=await open(bundleRoot,'r');try{await directory.sync();}finally{await directory.close();}
 }
 async function canonical(observation,expected){
  const {profile,context}=contextOf(expected);
  if(await profile.verify(observation,context)!==true)throw Error('Unverified Python project observation');
  const report=observation.report,meter=report?.meter,worker=report?.worker?.body,reviewer=report?.reviewer?.body;
  if(!sameProjectExecutionScope(projectScope,normalizeProjectExecutionScope(worker?.projectScope))||!sameProjectExecutionScope(projectScope,normalizeProjectExecutionScope(reviewer?.projectScope))||
     !matches(worker?.reportId,uuid)||meter?.unit!=='guest-millisecond'||meter.billingAuthorized!==false||meter.maximumGuestMilliseconds!==maximumGuestMilliseconds||
     !Number.isSafeInteger(meter.workerGuestMilliseconds)||meter.workerGuestMilliseconds<1||meter.workerGuestMilliseconds>maximumGuestMilliseconds||meter.workerGuestMilliseconds!==worker.guestMilliseconds||
     !Number.isSafeInteger(meter.reviewerGuestMilliseconds)||meter.reviewerGuestMilliseconds<1||meter.reviewerGuestMilliseconds>maximumGuestMilliseconds||meter.reviewerGuestMilliseconds!==reviewer.guestMilliseconds)throw Error('Unverified Python guest meter');
  return {schemaVersion:1,kind:'reviewed-python-project',scope:projectScope,observation:structuredClone(observation),
   settlement:{reportId:worker.reportId,unit:'guest-millisecond',guestMilliseconds:meter.workerGuestMilliseconds,reviewerGuestMilliseconds:meter.reviewerGuestMilliseconds,billingAuthorized:false}};
 }
 async function verifyStored(observation,expected,bundle){
  try{const value=bundle??await readBundle(expected.runId);return equal(value,await canonical(observation,expected));}catch{return false;}
 }
 async function settlementEvidence(observation,expected,bundle){
  try{const value=bundle??await readBundle(expected.runId);return await verifyStored(observation,expected,value)?structuredClone(value.settlement):null;}catch{return null;}
 }
 async function recover(expected,signal){
  try{
   const {profile,context}=contextOf(expected);if(signal?.aborted)return null;
   let bundle;
   try{bundle=await readBundle(context.runId);}catch(error){if(error.code!=='ENOENT')return null;}
   if(bundle){if(!await verifyStored(bundle.observation,context,bundle)||signal?.aborted)return null;return {observation:bundle.observation,bundle};}
   const observation=await profile.recover(context,signal);if(!observation||signal?.aborted)return null;
   bundle=await canonical(observation,context);if(signal?.aborted)return null;await writeBundle(bundle);if(signal?.aborted)return null;
   return {observation,bundle};
  }catch{return null;}
 }
 const wrapped=Array.from(registered.values(),profile=>Object.freeze({...profile,async execute(expected,signal){
  const {context}=contextOf(expected);if(context.profileId!==profile.id)throw Error('Python controller profile mismatch');
  const observation=await profile.execute(context,signal);signal?.throwIfAborted();const bundle=await canonical(observation,context);signal?.throwIfAborted();await writeBundle(bundle);signal?.throwIfAborted();return observation;
 },async verify(observation,expected){return verifyStored(observation,expected);}}));
 return Object.freeze({scope:projectScope,profiles:Object.freeze(wrapped),readBundle,verifyStored,settlementEvidence,recover});
}
