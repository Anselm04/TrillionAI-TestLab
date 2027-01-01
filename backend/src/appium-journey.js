import {validateJourney} from './mobile-journey.js';
const elementKey='element-6066-11e4-a52e-4f735466cecf';
const id=/^[A-Za-z0-9._:-]{1,128}$/;
const responseByteLimit=262144;

function fail(kind,message){
 const error=Error(message);
 error.kind=kind;
 throw error;
}

// Count bytes before decoding and stop the reader at the budget.
async function readLimited(response,limit){
 if(typeof response?.body?.getReader!=='function')fail('transport','Appium response stream required');
 const reader=response.body.getReader();
 const chunks=[];
 let size=0,failure=null;
 try{
  while(!failure){
   let next;
   try{next=await reader.read();}
   catch(error){failure=Error('Appium response interrupted');failure.kind='transport';failure.cause=error;break;}
   if(next.done)break;
   const part=Buffer.from(next.value??new Uint8Array());
   if(size+part.length>limit){failure=Error('Response exceeds limit');failure.kind='byte-limit';break;}
   chunks.push(part);
   size+=part.length;
  }
 }finally{
  await reader.cancel().catch(()=>{});
  try{reader.releaseLock();}catch{}
 }
 if(failure)throw failure;
 return Buffer.concat(chunks).toString('utf8');
}

// Trusted, dedicated loopback Appium server; no customer-controlled endpoint.
export function createAppiumExecutor({endpoint='http://127.0.0.1:4723',request=fetch,commandTimeoutMs=15000,journeyTimeoutMs=210000,cleanupTimeoutMs=15000}={}){
 const url=new URL(endpoint);
 if(url.protocol!=='http:'||url.hostname!=='127.0.0.1'||url.username||url.password||url.search||url.hash||!['/','/wd/hub','/wd/hub/'].includes(url.pathname))throw Error('Dedicated loopback Appium required');
 if(!Number.isInteger(cleanupTimeoutMs)||cleanupTimeoutMs<10||cleanupTimeoutMs>60000||!Number.isInteger(commandTimeoutMs)||commandTimeoutMs<10||commandTimeoutMs>60000||!Number.isInteger(journeyTimeoutMs)||journeyTimeoutMs<commandTimeoutMs||journeyTimeoutMs>600000)throw Error('Invalid Appium deadline');
 const base=url.href.replace(/\/$/,'');
 return async ({journey,deviceId,packageName,signal})=>{
  const plan=validateJourney(journey);
  if(!id.test(deviceId)||plan.packageName!==packageName)throw Error('Invalid Appium context');
  let session,failed=false,cleanup=false,failureKind=null;const observations=[];
  const deadline=Date.now()+journeyTimeoutMs;
  async function call(method,path,body,closing=false){
   // A cancelled or timed-out action must still get a bounded attempt to
   // close its session. Cleanup has its own deadline and requires a reply.
   const remaining=closing?cleanupTimeoutMs:Math.min(commandTimeoutMs,deadline-Date.now());
   if(remaining<=0)fail('deadline','Journey deadline exceeded');
   if(!closing&&signal?.aborted)fail('cancelled','Journey cancelled');
   const deadlineSignal=AbortSignal.timeout(remaining);
   const requestSignal=!closing&&signal?AbortSignal.any([deadlineSignal,signal]):deadlineSignal;
   let response;
   try{response=await request(base+path,{method,redirect:'error',signal:requestSignal,headers:{'content-type':'application/json'},...(body===undefined?{}:{body:JSON.stringify(body)})});}
   catch(error){
    if(!closing&&signal?.aborted)fail('cancelled','Journey cancelled');
    if(deadlineSignal.aborted||error?.name==='TimeoutError'||error?.name==='AbortError')fail('deadline','Journey deadline exceeded');
    fail('transport','Appium transport failed');
   }
   let raw;
   try{raw=await readLimited(response,responseByteLimit);}
   catch(error){
    if(!closing&&signal?.aborted)fail('cancelled','Journey cancelled');
    if(deadlineSignal.aborted)fail('deadline','Journey deadline exceeded');
    throw error;
   }
   if(!closing&&signal?.aborted)fail('cancelled','Journey cancelled');
   if(deadlineSignal.aborted)fail('deadline','Journey deadline exceeded');
   let parsed;
   try{parsed=JSON.parse(raw);}catch{fail('protocol','Appium response was not JSON');}
   const value=parsed?.value;
   if(!response.ok||value===undefined||value?.error||(closing&&value!==null))fail(closing?'cleanup':'protocol','Appium command failed');
   return value;
  }
  try{
   const created=await call('POST','/session',{capabilities:{alwaysMatch:{platformName:'Android','appium:automationName':'UiAutomator2','appium:udid':deviceId,'appium:appPackage':packageName,'appium:noReset':true,'appium:autoLaunch':false,'appium:newCommandTimeout':30},firstMatch:[{}]}});
   session=created?.sessionId;if(typeof session!=='string'||!id.test(session))fail('protocol','Invalid session');
   const root='/session/'+encodeURIComponent(session);
   for(const step of plan.steps){
    if(signal?.aborted)fail('cancelled','Journey cancelled');
    if(step.action==='launch'||step.action==='stop')await call('POST',root+'/appium/device/'+(step.action==='launch'?'activate_app':'terminate_app'),{appId:packageName});
    else{
     // JSON string literal escapes the text for the UiSelector expression.
     const elements=await call('POST',root+'/elements',{using:'-android uiautomator',value:'new UiSelector().text('+JSON.stringify(step.text)+')'});
     if(!Array.isArray(elements)||elements.length>100)fail('protocol','Invalid element response');
     const visible=[];
     for(const item of elements){
      const e=item?.[elementKey];if(typeof e!=='string'||!id.test(e))fail('protocol','Invalid element id');
      const displayed=await call('GET',root+'/element/'+encodeURIComponent(e)+'/displayed');
      if(typeof displayed!=='boolean')fail('protocol','Invalid element visibility');
      if(displayed)visible.push(e);
     }
     if(step.action==='assertNotVisible'&&visible.length!==0||step.action==='assertVisible'&&visible.length===0||step.action==='tapText'&&visible.length!==1)fail('assertion','Assertion or selector failed');
     if(step.action==='tapText')await call('POST',root+'/element/'+encodeURIComponent(visible[0])+'/click',{});
    }
    observations.push({action:step.action,status:'OBSERVED'});
   }
  }catch(error){failed=true;failureKind=error?.kind||'transport';}
  finally{if(typeof session==='string'&&id.test(session)){try{await call('DELETE','/session/'+encodeURIComponent(session),undefined,true);cleanup=true;}catch(error){if(!failureKind)failureKind=error?.kind||'cleanup';}}}
  return {exitCode:failed||!cleanup?1:0,output:JSON.stringify({engine:'appium',observations,sessionCleanupVerified:cleanup,failureKind}),sessionCleanupVerified:cleanup,failureKind};
 };
}