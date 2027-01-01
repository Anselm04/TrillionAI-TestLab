import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {createAppiumExecutor} from '../src/appium-journey.js';
const journey={id:'welcome',packageName:'com.test.app',steps:[{action:'launch'},{action:'assertVisible',text:'Welcome'},{action:'tapText',text:'Welcome'},{action:'stop'}]};
const input={journey,deviceId:'device-1',packageName:journey.packageName};
function stream(bytes, {ok=true, interrupt=false}={}){
 let offset=0;
 return {ok, body:{getReader(){return {
  async read(){
   if(interrupt)throw Error('socket closed');
   if(offset>=bytes.length)return {done:true,value:undefined};
   const part=bytes.subarray(offset,offset+1024);
   offset+=part.length;
   return {done:false,value:part};
  },
  async cancel(){},
  releaseLock(){},
 };}}};
}
function response(value, options){return stream(Buffer.from(JSON.stringify({value})), options);}
function fixture({empty=false,cleanupFailure=false,body}={}){
 const calls=[];
 const request=async(url,options)=>{
  const path=new URL(url).pathname;calls.push({path,...options});
  if(body)return body(path,options);
  let value=null;
  if(path==='/session')value={sessionId:'session-1'};
  if(path.endsWith('/elements'))value=empty?[]:[{'element-6066-11e4-a52e-4f735466cecf':'element-1'}];
  if(path.endsWith('/displayed'))value=true;
  if(options.method==='DELETE'&&cleanupFailure)return response({error:'unknown'},{ok:false});
  return response(value);
 };
 return {calls,execute:createAppiumExecutor({request})};
}
test('Appium scopes session to explicit device and cleans up',async()=>{
 const f=fixture(),r=await f.execute(input);
 assert.equal(r.exitCode,0);assert.equal(r.sessionCleanupVerified,true);
 assert.equal(JSON.parse(f.calls[0].body).capabilities.alwaysMatch['appium:udid'],'device-1');
 assert.ok(f.calls.some(c=>c.path.endsWith('/click')));
 assert.equal(f.calls.at(-1).method,'DELETE');
});
test('missing element and failed cleanup block success',async()=>{
 const missing=await fixture({empty:true}).execute(input);
 assert.equal(missing.exitCode,1);assert.equal(missing.failureKind,'assertion');
 const dirty=await fixture({cleanupFailure:true}).execute(input);
 assert.equal(dirty.exitCode,1);assert.equal(dirty.failureKind,'cleanup');assert.equal(dirty.sessionCleanupVerified,false);
 assert.throws(()=>createAppiumExecutor({endpoint:'http://example.com:4723'}));
});
test('byte budget stops before decoding and distinguishes transport outcomes',async()=>{
 let reads=0;
 const over=await fixture({body:path=>{
  if(path==='/session')return response({sessionId:'session-1'});
  if(path.endsWith('/session-1'))return response(null);
  return {ok:true,body:{getReader(){return {async read(){reads+=1;return {done:false,value:Buffer.alloc(100000)};},async cancel(){},releaseLock(){}};}}};
 }}).execute(input);
 assert.equal(over.failureKind,'byte-limit');
 assert.equal(over.sessionCleanupVerified,true);
 assert.ok(reads<5);
 const interrupted=await fixture({body:(path,options)=>{
  if(path==='/session')return response({sessionId:'session-1'});
  if(options.method==='DELETE')return response(null);
  return stream(Buffer.from('{"value":'),{interrupt:true});
 }}).execute(input);
 assert.equal(interrupted.failureKind,'transport');
 const partial=await fixture({body:(path,options)=>{
  if(path==='/session')return response({sessionId:'session-1'});
  if(options.method==='DELETE')return response(null);
  return stream(Buffer.from('{"value":'));
 }}).execute(input);
 assert.equal(partial.failureKind,'protocol');
});
test('loopback Appium deadline, over-budget body, and cleanup stay distinct',async()=>{
 const sockets=new Set();
 let mode='over';
 const server=createServer((request,response)=>{
  const url=request.url??'';
  if(request.method==='POST'&&url.endsWith('/session')){response.end(JSON.stringify({value:{sessionId:'session-1'}}));return;}
  if(request.method==='DELETE'){response.end(JSON.stringify({value:null}));return;}
  if(mode==='hang')return;
  response.write('{"value":');
  response.write('x'.repeat(300000));
  response.end();
 });
 server.on('connection',socket=>{sockets.add(socket);socket.on('close',()=>sockets.delete(socket));});
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 const {port}=server.address();
 try{
  const over=await createAppiumExecutor({endpoint:'http://127.0.0.1:'+port+'/'})(input);
  assert.equal(over.failureKind,'byte-limit');
  assert.equal(over.sessionCleanupVerified,true);
  mode='hang';
  const timed=await createAppiumExecutor({endpoint:'http://127.0.0.1:'+port+'/wd/hub',commandTimeoutMs:50,journeyTimeoutMs:200})(input);
  assert.equal(timed.failureKind,'deadline');
  assert.equal(timed.sessionCleanupVerified,true);
 }finally{
  for(const socket of sockets)socket.destroy();
  server.close();
 }
});

test('missing cleanup acknowledgement and malformed visibility never count as success',async()=>{
 const malformed=fixture({body(path,options){
  if(path==='/session')return response({sessionId:'session-1'});
  if(path.endsWith('/elements'))return response([{'element-6066-11e4-a52e-4f735466cecf':'element-1'}]);
  if(path.endsWith('/displayed'))return response('false');
  if(options.method==='DELETE')return stream(Buffer.from('{}'));
  return response(null);
 }});
 const negative={...journey,steps:[journey.steps[0],{action:'assertNotVisible',text:'Blocked'},journey.steps.at(-1)]};
 const observed=await malformed.execute({...input,journey:negative});
 assert.equal(observed.exitCode,1);
 assert.equal(observed.failureKind,'protocol');
 assert.equal(observed.sessionCleanupVerified,false);
 assert.throws(()=>createAppiumExecutor({cleanupTimeoutMs:0}),/deadline/);
});
