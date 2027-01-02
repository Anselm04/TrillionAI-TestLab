import {NodeReviewJournal} from './node-review-journal.js';
import {createNodeWorkerService,createNodeWorkerClient} from './node-worker-transport.js';
import {normalizeProjectExecutionScope} from './project-execution-scope.js';
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sha=/^[a-f0-9]{64}$/;
const matches=(value,pattern)=>typeof value==='string'&&pattern.test(value);
const endpoint='/python-runtime-role';
const validRole=role=>['worker','reviewer'].includes(role);

// The private service owns its approved source and role key. Only the exact
// immutable run context reaches this endpoint; no source, command, meter or
// path is accepted from the controller. Completed receipts are durable and
// interrupted work is not dispatched again automatically.
export function createDurablePythonRuntimeRole({role,profiles,database}={}){
 if(!validRole(role)||!Array.isArray(profiles)||!profiles.length||profiles.length>32)throw Error('Protected Python runtime role profiles required');
 const registered=new Map();
 for(const profile of profiles){
  if(typeof profile!=='function'||profile.role!==role||!matches(profile.profileId,id)||registered.has(profile.profileId)||
     !matches(profile.revisionSha256,sha)||!matches(profile.definitionSha256,sha)||!normalizeProjectExecutionScope(profile.scope)||typeof profile.validateContext!=='function')throw Error('Invalid scoped Python runtime role enrollment');
  registered.set(profile.profileId,profile);
 }
 const journal=new NodeReviewJournal(database);
 let stopping=false,closed=false;const pending=new Set();
 function bound(expected){
  if(!expected||Object.keys(expected).sort().join()!=='definitionSha256,profileId,revisionSha256,runId'||!matches(expected.runId,uuid))throw Error('Python runtime role context required');
  const profile=registered.get(expected.profileId);
  if(!profile||expected.revisionSha256!==profile.revisionSha256||expected.definitionSha256!==profile.definitionSha256)throw Error('Unapproved Python runtime role context');
  const canonical={runId:expected.runId,profileId:profile.profileId,definitionSha256:profile.definitionSha256,revisionSha256:profile.revisionSha256};
  profile.validateContext(canonical);
  return {profile,request:{expected:canonical}};
 }
 return Object.freeze({role,async execute(expected,signal){
  if(stopping)throw Error('Python runtime role stopping');
  signal?.throwIfAborted();const {profile,request}=bound(expected);
  const operation=journal.review(request,async body=>{const result=await profile(body.expected,signal);signal?.throwIfAborted();return result;});
  pending.add(operation);try{return await operation;}finally{pending.delete(operation);}
 },lookup(expected){if(stopping)throw Error('Python runtime role stopping');const {request}=bound(expected);return journal.lookup(request);},
 async stop(){stopping=true;await Promise.allSettled([...pending]);if(!closed){journal.close();closed=true;}},
 close(){if(pending.size)throw Error('Await active Python runtime role');stopping=true;if(!closed){journal.close();closed=true;}}});
}
export function createPythonRuntimeRoleService({token,role,durable}={}){
 if(!validRole(role)||durable?.role!==role||typeof durable.execute!=='function'||typeof durable.lookup!=='function')throw Error('Protected Python runtime role required');
 return createNodeWorkerService({token,endpoint,execute:(expected,signal)=>durable.execute(expected,signal),lookup:expected=>durable.lookup(expected)});
}
export function createPythonRuntimeRoleClient({port,token,request=fetch}={}){
 return createNodeWorkerClient({port,token,request,endpoint});
}
