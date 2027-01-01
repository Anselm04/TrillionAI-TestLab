import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {compareReviewedAccessibilityRevisions} from '../src/assessment-execution-profiles.js';
import {createBrowserAccessibilityProfile} from '../src/browser-accessibility-profile.js';
import {analyzeWebSource} from '../src/web-static-dependencies.js';
import {DurableExecution} from '../src/durable-execution.js';

const binary=process.env.TESTLAB_CHROMIUM_BINARY;
const environmentId='chromium-offline-fixture';
const targets=[{id:'save',selector:'#save',requiresKeyboard:true}];
const tabOrder=['save'];
const sha=html=>createHash('sha256').update(html).digest('hex');
const passing='<!doctype html><style>button{outline:none}button:focus-visible{outline:3px solid blue}</style><button id="save">Save changes</button>';
const failing='<!doctype html><style>button{outline:none}button:focus-visible{outline:3px solid transparent}</style><button id="save"></button>';

// Fixture-only Chromium launcher. Use a private pipe and a new temporary
// browser profile for each observation and independent review.
async function browser(html,signal) {
 const directory=await mkdtemp(join(tmpdir(),'testlab-ax-chromium-'));
 const args=['--headless','--disable-background-networking','--disable-component-update','--disable-sync',
  '--no-first-run','--remote-debugging-pipe','--user-data-dir='+directory,'about:blank'];
 const child=spawn(binary,args,{detached:true,stdio:['ignore','ignore','ignore','pipe','pipe']});
 const exit=new Promise(resolve=>child.once('close',resolve));
 const pending=new Map();
 let chunks=Buffer.alloc(0),counter=0,closed=false;
 const rejectAll=error=>{for(const reject of pending.values())reject(error);};
 child.on('error',rejectAll);
 child.on('close',()=>rejectAll(Error('Chromium closed')));
 child.stdio[3].on('error',rejectAll);
 child.stdio[4].on('data',data=>{
  chunks=Buffer.concat([chunks,data]);
  if(chunks.length>4*1024*1024){rejectAll(Error('Chromium fixture response too large'));return;}
  for(let end=chunks.indexOf(0);end>=0;end=chunks.indexOf(0)){
   const input=chunks.subarray(0,end);
   chunks=chunks.subarray(end+1);
   const message=JSON.parse(input.toString('utf8'));
   pending.get(message.id)?.(message.error?Error(message.error.message):null,message.result);
  }
 });
 function send(method,params={},stop=signal,sessionId,timeout=6000){
  return new Promise((resolve,reject)=>{
   const id=++counter;
   const time=AbortSignal.timeout(timeout);
   const active=stop?AbortSignal.any([stop,time]):time;
   if(active.aborted){reject(active.reason);return;}
   const cancel=()=>reply(active.reason);
   function reply(error,result){
    pending.delete(id);active.removeEventListener('abort',cancel);
    if(error)reject(error);else resolve(result);
   }
   pending.set(id,reply);
   active.addEventListener('abort',cancel,{once:true});
   child.stdio[3].write(JSON.stringify({id,method,params,sessionId})+'\0');
  });
 }
 async function close(){
  if(closed)return;
  closed=true;
  if(child.pid){
   try{process.kill(-child.pid,'SIGKILL');}catch(error){if(error.code!=='ESRCH')throw error;}
  }
  await exit;
  await rm(directory,{recursive:true,force:true});
 }
 try{
  // Cold start has exceeded a single 15 second command on a loaded runner.
  // Retry only this pipe handshake while the browser process is still alive.
  // Later commands keep the six second limit, and a dead browser is not retried.
  const deadline = Date.now() + 45000;
  let handshakeError;
  let target;
  while (Date.now() < deadline) {
    if (signal?.aborted) throw signal.reason ?? Error('Cancelled');
    if (child.exitCode !== null) throw Error('Chromium exited before the debugging pipe was ready');
    const slice = Math.min(5000, Math.max(1, deadline - Date.now()));
    try {
      target = await send('Target.createTarget', {url: 'about:blank'}, signal, undefined, slice);
      break;
    } catch (error) {
      handshakeError = error;
      if (signal?.aborted || child.exitCode !== null || error?.name !== 'TimeoutError') throw error;
    }
  }
  if (!target) throw handshakeError ?? Error('Chromium debugging pipe was not ready');
  const {targetId} = target;
  const {sessionId}=await send('Target.attachToTarget',{targetId,flatten:true});
  const bound=(method,params,stop)=>send(method,params,stop,sessionId);
  await bound('Page.bringToFront');
  const {frameTree}=await bound('Page.getFrameTree');
  await bound('Page.setDocumentContent',{frameId:frameTree.frame.id,html});
  let ready=false;
  for(let i=0;i<20&&!ready;i++){
   const observed=await bound('Runtime.evaluate',{returnByValue:true,
    expression:"document.readyState === 'complete' && document.querySelector('#save') !== null"});
   ready=observed.result?.value===true;
   if(!ready)await delay(50,undefined,{signal});
  }
  assert.ok(ready,'Expected the local fixture document');
  return {revisionSha256:sha(html),environmentId,send:bound,close};
 }catch(error){await close();throw error;}
}

function profile(html,reviewHtml=html,journey={}){
 return createBrowserAccessibilityProfile({
  profileId:'ax',testId:'declared-tab-order',environmentId,revisionSha256:sha(html),targets,tabOrder,...journey,
  openBrowser:(_scope,signal)=>browser(html,signal),
  openReviewBrowser:(_scope,signal)=>browser(reviewHtml,signal)
 });
}

async function run(html,reviewHtml,journey){
 const root=await mkdtemp(join(tmpdir(),'testlab-ax-journal-'));
 const journal=new DurableExecution(join(root,'runs.sqlite'),{profiles:[profile(html,reviewHtml,journey)]});
 try{
  const queued=journal.submit({profileId:'ax',revisionSha256:sha(html)});
  await journal.runNext({checkCapacity:()=>true,expectedRunId:queued.runId});
  return journal.get(queued.runId);
 }finally{journal.close();await rm(root,{recursive:true,force:true});}
}

test('browser accessibility profile requires bounded declared targets and separate reviewers',()=>{
 const shared=()=>{};
 assert.throws(()=>createBrowserAccessibilityProfile({
  targets,tabOrder,openBrowser:shared,openReviewBrowser:shared
 }),/Separate browser/);
 assert.throws(()=>createBrowserAccessibilityProfile({
  targets,tabOrder:['other'],openBrowser:()=>{},openReviewBrowser:()=>{}
 }),/Incomplete declared keyboard journey/);
});

test('real sandboxed Chromium reports computed names and observed keyboard focus through the durable journal',
 {skip:!binary,timeout:240000},async()=>{
  const success=await run(passing);
  assert.equal(success.state,'VERIFIED', JSON.stringify(success.result));
  assert.equal(success.result.observation.status,'PASSED');
  assert.equal(success.result.observation.report.wcagConformance,'NOT_ESTABLISHED');
  const failure=await run(failing);
  assert.equal(failure.state,'VERIFIED');
  assert.equal(failure.result.observation.status,'FAILED');
  assert.deepEqual(failure.result.observation.report.findings.map(x=>x.rule),
   ['ACCESSIBLE_NAME_MISSING','FOCUS_INDICATOR_NOT_OBSERVED']);
  const comparison=await compareReviewedAccessibilityRevisions({
   before:{profile:profile(failing),record:failure},
   after:{profile:profile(passing),record:success},
  });
  assert.equal(comparison.status,'REVIEWED_COMPARISON');
  assert.deepEqual(comparison.checks,[
   {checkId:'node:save',status:'OBSERVED_FAILURE_CLEARED'},
   {checkId:'step:tab-1',status:'OBSERVED_FAILURE_CLEARED'},
  ]);
  const disagreement=await run(passing,failing);
  assert.equal(disagreement.state,'BLOCKED');
  assert.equal(disagreement.result.observation,undefined);
 });

test('real sandboxed Chromium independently reproduces backward keyboard focus',
 {skip:!binary,timeout:120000},async()=>{
  const html=passing+'<button id="close">Close</button>';
  const journey={
   targets:[...targets,{id:'close',selector:'#close',requiresKeyboard:true}],
   tabOrder:['save','close',{targetId:'save',direction:'backward'}]
  };
  const success=await run(html,html,journey);
  assert.equal(success.state,'VERIFIED');
  assert.equal(success.result.observation.status,'PASSED');
  assert.equal(success.result.observation.report.keyboardStepCount,3);
  const incorrect={...journey,tabOrder:['save','close',{targetId:'close',direction:'backward'}]};
  const failure=await run(html,html,incorrect);
  assert.equal(failure.state,'VERIFIED');
  assert.equal(failure.result.observation.status,'FAILED');
  assert.deepEqual(failure.result.observation.report.findings,
   [{rule:'EXPECTED_FOCUS_NOT_REACHED',stepId:'tab-3'}]);
 });

test('sandboxed Chromium independently checks registered HTML declarations and CSS value grammar',
 {skip:!binary,timeout:60000},async()=>{
  const html = '<!doctype html><title>Web declaration fixture</title>' +
    '<button id="save">Save</button><p id="repeat">First</p><p id="repeat">Second</p>' +
    '<img alt="" src="data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7">';
  const rules = [['display','grid'],['display','pink'],['margin','2px'],['margin','2blorp']];
  const css = rules.map(([property,value]) => `p { ${property}: ${value}; }`).join('\n');
  const htmlReport = analyzeWebSource('fixture.html',html);
  const cssReport = analyzeWebSource('fixture.css',css);
  const local = await browser(html);
  try {
   const {result} = await local.send('Runtime.evaluate',{
    returnByValue:true,
    expression:`({image:document.querySelector('img').getAttribute('src'),
      duplicate:document.querySelectorAll('#repeat').length > 1,
      support:${JSON.stringify(rules)}.map(([property,value]) => CSS.supports(property,value))})`
   });
   assert.equal(htmlReport.references[0].target,result.value.image);
   assert.equal(htmlReport.diagnostics.some(finding => finding.code === 'duplicate-declared-id'),result.value.duplicate);
   assert.deepEqual(result.value.support,[true,false,true,false]);
   const rejected = cssReport.diagnostics.map(finding => [
    finding.property, Buffer.from(css).subarray(finding.startByte,finding.endByte).toString()
   ]);
   assert.deepEqual(rejected,rules.filter((_,index) => !result.value.support[index]));
  } finally { await local.close(); }
 });

test('bound viewport definitions reject unsupported values and close a session cancelled during startup',async()=>{
 const small={width:320,height:640};
 for(const viewport of [null,{width:320}, {...small,width:0},{...small,height:4097},{...small,scale:2}]){
  assert.throws(()=>profile(passing,passing,{viewport}),/viewport/);
 }
 const a=profile(passing,passing,{viewport:small});
 assert.notEqual(a.definitionSha256,profile(passing).definitionSha256);
 assert.notEqual(a.contractSha256,profile(passing,passing,{viewport:{...small,width:800}}).contractSha256);
 const controller=new AbortController();
 let closed=0;
 const checked=createBrowserAccessibilityProfile({
  profileId:'ax',testId:'declared-tab-order',environmentId,revisionSha256:sha(passing),targets,tabOrder,
  viewport:small,openReviewBrowser:async()=>{throw Error('Review after abort');},openBrowser:async()=>{
  controller.abort();
  return {close:async()=>{closed++;}};
 }});
 await assert.rejects(checked.execute({profileId:'ax',runId:'cancelled',revisionSha256:sha(passing),
  definitionSha256:checked.definitionSha256},controller.signal));
 assert.equal(controller.signal.aborted,true);
 assert.equal(closed,1);
});

test('sandboxed Chromium reproduces an overflowing narrow layout and distinguishes its wide layout',
 {skip:!binary,timeout:240000},async()=>{
  const page=passing.replace('<style>','<style>button{width:480px}');
  const small={viewport:{width:320,height:640}};
  const wide={viewport:{width:1024,height:720}};
  const narrow=await run(page,page,small);
  assert.equal(narrow.state,'VERIFIED',JSON.stringify(narrow.result));
  const failed=narrow.result.observation;
  assert.equal(failed.status,'FAILED');
  assert.equal(failed.report.layout.width,320);
  assert.ok(failed.report.layout.scrollWidth>failed.report.layout.clientWidth);
  assert.deepEqual(failed.report.findings,[{rule:'DOCUMENT_HORIZONTAL_OVERFLOW'},{rule:'TARGET_OUTSIDE_VIEWPORT',nodeId:'save'}]);
  // :focus may move a formerly visible control completely off screen
  // without changing the document dimensions.
  const moved=passing.replace('<style>','<style>button:focus{transform:translateX(-200vw)}');
  const offscreen=await run(moved,moved,small);
  assert.equal(offscreen.state,'VERIFIED',JSON.stringify(offscreen.result));
  assert.equal(offscreen.result.observation.status,'FAILED');
  assert.deepEqual(offscreen.result.observation.report.layout.outside,[]);
  assert.deepEqual(offscreen.result.observation.report.findings,
   [{rule:'FOCUS_INDICATOR_NOT_OBSERVED',wcag:'2.4.7',stepId:'tab-1'}]);
  const desktop=await run(page,page,wide);
  assert.equal(desktop.state,'VERIFIED',JSON.stringify(desktop.result));
  assert.equal(desktop.result.observation.status,'PASSED');
  assert.equal(desktop.result.observation.report.layout.width,1024);
  assert.equal(desktop.result.observation.report.wcagConformance,'NOT_ESTABLISHED');
  const comparison=await compareReviewedAccessibilityRevisions({
   before:{profile:profile(page,page,small),record:narrow},after:{profile:profile(page,page,wide),record:desktop}
  });
  assert.equal(comparison.status,'CONTRACT_MISMATCH');
});
