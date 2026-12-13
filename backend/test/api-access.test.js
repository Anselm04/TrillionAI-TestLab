import {test} from 'node:test';
import assert from 'node:assert/strict';
import {Readable} from 'node:stream';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createApiAccess,requirePermission} from '../src/api-access.js';
import {ApiResources} from '../src/api-resources.js';
import {readJsonBody} from '../src/http-boundary.js';
const userId='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const claims={sub:userId,iss:'https://identity.example/auth/v1',aud:'authenticated',role:'authenticated',exp:2000000000,aal:'aal2',amr:[{method:'totp',timestamp:1000000000}]};
const token=c=>'Bearer '+Buffer.from('{"alg":"ES256"}').toString('base64url')+'.'+Buffer.from(JSON.stringify(c)).toString('base64url')+'.signature';
const grant={userId,tenantId:'tenant-a',projects:['approved'],permissions:['runs:read','runs:submit'],requireMfa:true};
const options={mode:'identity',identityOrigin:'https://identity.example',publishableKey:'publishable-key-fixture',grants:[grant],now:()=>1000000000000};
const response=(fields={})=>Response.json({id:userId,email:'fixture@example.com',email_confirmed_at:'2026-01-01',user_metadata:{tenantId:'tenant-b',permissions:['farm:read']},...fields});
test('Identity validates the exact token at the pinned authority and ignores user metadata',async()=>{
 let called=0;
 const access=createApiAccess({...options,request:async(url,init)=>{
  called++;assert.equal(url,'https://identity.example/auth/v1/user');assert.equal(init.headers.authorization,token(claims));assert.equal(init.redirect,'error');return response();
 }});
 const principal=await access.authenticate(token(claims));
 assert.equal(called,1);assert.equal(principal.tenantId,'tenant-a');
 requirePermission(principal,'runs:submit','approved');
 assert.throws(()=>requirePermission(principal,'runs:submit','other'));
 assert.throws(()=>requirePermission(principal,'farm:read'));
 principal.permissions.push('farm:read');
 const fresh=await access.authenticate(token(claims));
 assert.throws(()=>requirePermission(fresh,'farm:read'));
});
test('forged, expired, wrong issuer/audience and unconfirmed credentials cannot authenticate',async()=>{
 const access=createApiAccess({...options,request:async()=>new Response('',{status:401})});
 await assert.rejects(access.authenticate(token(claims)),e=>e.status===401);
 for(const malformed of [null,[],1,'invalid'])await assert.rejects(access.authenticate(token(malformed)),e=>e.status===401);
 for(const changed of [{iss:'https://evil.example/auth/v1'},{aud:'other'},{role:'service_role'},{client_id:'third-party-oauth-client'},{is_anonymous:true},{exp:1},{nbf:2000000000},{sub:'bad'}])await assert.rejects(access.authenticate(token({...claims,...changed})),e=>e.status===401);
 await assert.rejects(createApiAccess({...options,request:async()=>Response.json({id:userId,email:'fixture@example.com'})}).authenticate(token(claims)),e=>e.status===401);
 await assert.rejects(createApiAccess({...options,request:async()=>Response.json({id:'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',email:'fixture@example.com',email_confirmed_at:'yes'})}).authenticate(token(claims)),e=>e.status===401);
});
test('MFA and access grants are enforced after provider validation; outages fail closed',async()=>{
 const access=createApiAccess({...options,request:async()=>response()});
 await assert.rejects(access.authenticate(token({...claims,aal:'aal1'})),e=>e.status===403);
 await assert.rejects(createApiAccess({...options,grants:[{...grant,userId:'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'}],request:async()=>response()}).authenticate(token(claims)),e=>e.status===403);
 for(const request of [async()=>{throw Error('offline');},async()=>new Response('',{status:500}),async()=>new Response('x'.repeat(65537))])await assert.rejects(createApiAccess({...options,request}).authenticate(token(claims)),e=>e.status===503);
});
test('Identity requires a permanent account and valid first-party session assurance',async()=>{
 const allowPassword={...grant,requireMfa:false};
 const access=createApiAccess({...options,grants:[allowPassword],request:async()=>response({is_anonymous:false})});
 assert.equal((await access.authenticate(token({...claims,is_anonymous:false}))).userId,userId);
 for(const is_anonymous of [true,null,'false',0]){
  await assert.rejects(access.authenticate(token({...claims,is_anonymous})),error=>error.status===401);
  const rejected=createApiAccess({...options,request:async()=>response({is_anonymous})});
  await assert.rejects(rejected.authenticate(token(claims)),error=>error.status===401);
 }
 for(const aal of [undefined,null,'aal3',1]){
  await assert.rejects(access.authenticate(token({...claims,aal})),error=>error.status===401);
 }
 for(const amr of [undefined,{},[null],[[]],['totp'],Array.from({length:33},()=>({method:'password'}))]){
  await assert.rejects(access.authenticate(token({...claims,amr})),error=>error.status===401);
 }
});
test('provider-verified TOTP requires AAL2 even when the product grant allows AAL1',async()=>{
 const allowPassword={...grant,requireMfa:false};
 const passwordClaims={...claims,aal:'aal1',amr:[{method:'password',timestamp:1000000000}]};
 const factor={id:'verified-totp',factor_type:'totp',status:'verified'};
 const providerAccess=factors=>createApiAccess({...options,grants:[allowPassword],request:async()=>response({factors})});
 assert.equal((await providerAccess(undefined).authenticate(token(passwordClaims))).userId,userId);
 assert.equal((await providerAccess([{...factor,status:'unverified'}]).authenticate(token(passwordClaims))).userId,userId);
 await assert.rejects(providerAccess([factor]).authenticate(token(passwordClaims)),error=>error.status===403);
 assert.equal((await providerAccess([factor]).authenticate(token(claims))).userId,userId);
 await assert.rejects(providerAccess({}).authenticate(token(passwordClaims)),error=>error.status===503);
});
test('authorization uses the current grants and token lifetime after provider I/O',async()=>{
 let time=1000000000000;
 let users=new Map([[userId,grant]]);
 let finish;
 const getUser=()=>new Promise(resolve=>{finish=resolve;});
 const {grants,...identity}=options;
 const access=createApiAccess({...identity,now:()=>time,request:getUser,loadGrants:async()=>users});
 const revoked=access.authenticate(token(claims));
 users=new Map();
 finish(response());
 await assert.rejects(revoked,e=>e.status===403);
 users=new Map([[userId,grant]]);
 const expiring=access.authenticate(token(claims));
 time=claims.exp*1000;
 finish(response());
 await assert.rejects(expiring,e=>e.status===401);
});
test('local bearer is bounded and local mode cannot listen publicly',async()=>{
 const local=createApiAccess({localToken:'a'.repeat(32)});
 assert.equal((await local.authenticate('Bearer '+'a'.repeat(32))).local,true);
 await assert.rejects(local.authenticate('Bearer '+'b'.repeat(32)));
 await assert.rejects(local.authenticate('Bearer '+'a'.repeat(9000)));
 assert.throws(()=>createApiAccess({localToken:'a'.repeat(32),host:'0.0.0.0'}));
 assert.throws(()=>createApiAccess({...options,identityOrigin:'http://identity.example'}));
 assert.throws(()=>createApiAccess({...options,grants:[{...grant,permissions:['admin']}]}));
});
test('durable ownership and hard admission limits remain isolated after restart',async t=>{
 const dir=await mkdtemp(join(tmpdir(),'api-resource-'));t.after(()=>rm(dir,{recursive:true,force:true}));
 const path=join(dir,'resources.sqlite');let store=new ApiResources(path);
 assert.equal(store.owns('run','absent'),false);
 assert.equal(store.owns('run','absent','tenant-a'),false);
 assert.equal(store.owns('run',undefined,'tenant-a'),false);
 store.bind('run','run-a','tenant-a');
 assert.equal(store.owns('run','run-a',null),false);
 assert.equal(store.owns('unsupported','run-a','tenant-a'),false);
 assert.equal(store.owns('run','run-a','tenant-b'),false);
 assert.throws(()=>store.bind('run','run-a','tenant-b'));
 store.admit('tenant-a',{now:1000,limit:1});
 assert.throws(()=>store.admit('tenant-a',{now:1000,limit:1}),e=>e.status===429);
 store.admit('tenant-b',{now:1000,limit:1});store.close();
 store=new ApiResources(path);
 try{
  assert.equal(store.owns('run','run-a','tenant-a'),true);
  assert.throws(()=>store.admit('tenant-a',{now:1000,limit:1}),e=>e.status===429);
  store.admit('tenant-a',{now:60000,limit:1});
 }finally{store.close();}
});
test('HTTP body limits count bytes and reject arrays, malformed and non-JSON requests',async()=>{
 const req=(data,type='application/json')=>Object.assign(Readable.from([Buffer.from(data)]),{headers:{'content-type':type}});
 assert.deepEqual(await readJsonBody(req('{"project":"approved"}')), {project:'approved'});
 for(const value of ['[]','null','{'])await assert.rejects(readJsonBody(req(value)),e=>e.status===400);
 await assert.rejects(readJsonBody(req('{}','text/plain')),e=>e.status===415);
 await assert.rejects(readJsonBody(req('{"x":"éé"}'),{maxBytes:10}),e=>e.status===413);
});

test('provider lifecycle state blocks suspended or deleted accounts without using metadata',async()=>{
 const suspended='2002-01-01T00:00:00Z';
 const elapsed='2000-01-01T00:00:00Z';
 const authenticate=fields=>createApiAccess({...options,request:async()=>response(fields)}).authenticate(token(claims));
 await assert.rejects(authenticate({banned_until:suspended}),error=>error.status===401);
 await assert.rejects(authenticate({deleted_at:elapsed}),error=>error.status===401);
 for(const malformed of [{banned_until:'unknown'},{banned_until:2000000000000},{deleted_at:{}}]){
  await assert.rejects(authenticate(malformed),error=>error.status===503);
 }
 assert.equal((await authenticate({banned_until:elapsed,deleted_at:null})).tenantId,'tenant-a');
 assert.equal((await authenticate({user_metadata:{banned_until:suspended,deleted_at:elapsed}})).tenantId,'tenant-a');
});


test('provider lifecycle timestamps reject normalized invalid dates and preserve fractional ban boundaries',async()=>{
 const authenticate=(fields,now=options.now)=>createApiAccess({...options,now,request:async()=>response(fields)}).authenticate(token(claims));
 for(const value of ['2001-02-29T00:00:00Z','2000-02-30T00:00:00Z','2000-04-31T00:00:00Z','2000-01-01T24:00:00Z','2000-01-01T00:60:00Z','2000-01-01T00:00:00+24:00','0000-01-01T00:00:00Z']){
  for(const key of ['banned_until','deleted_at'])await assert.rejects(authenticate({[key]:value}),e=>e.status===503);
 }
 assert.equal((await authenticate({banned_until:'2000-02-29T00:00:00+13:00'})).userId,userId);
 const boundary=Date.parse('2001-01-01T00:00:00Z');
 await assert.rejects(authenticate({banned_until:'2001-01-01T00:00:00.000001Z'},()=>boundary),e=>e.status===401);
 assert.equal((await authenticate({banned_until:'2001-01-01T00:00:00.000001Z'},()=>boundary+1)).userId,userId);
});
