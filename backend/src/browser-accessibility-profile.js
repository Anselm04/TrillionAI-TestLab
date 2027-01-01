import {createHash} from 'node:crypto';
import {assessAccessibility} from './accessibility-testing.js';
import {createAssessmentExecutionProfile} from './assessment-execution-profiles.js';

const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const focusStyle = `function () {
 const own = getComputedStyle(this);
 let node = this, visible = this.getClientRects().length > 0 && own.visibility === "visible";
 for (let i = 0; node && i < 128; i++, node = node.parentElement) {
  const style = getComputedStyle(node);
  visible &&= style.display !== "none" && Number(style.opacity) > 0;
 }
 const color = own.outlineColor;
 const opaque = color.startsWith('rgb(') ||
  (color.startsWith('rgba(') && Number(color.slice(5, -1).split(',')[3]) > 0);
 const rect = this.getBoundingClientRect();
 const bounds = document.documentElement;
 const intersectsViewport = rect.width > 0 && rect.height > 0 && rect.right > 0 && rect.bottom > 0 &&
  rect.left < bounds.clientWidth && rect.top < bounds.clientHeight;
 return {visible: visible && !node, opaque, intersectsViewport, left:rect.left, right:rect.right, outline: [own.outlineStyle, own.outlineWidth, color]};
}`;
const tabKey = {key:'Tab',code:'Tab',windowsVirtualKeyCode:9,nativeVirtualKeyCode:9};
const shiftTabKey = {...tabKey,modifiers:8}; // CDP Shift modifier.

function makeJourney(targets,tabOrder) {
 if (!Array.isArray(targets)||targets.length<1||targets.length>50||
     !Array.isArray(tabOrder)||tabOrder.length<1||tabOrder.length>100) throw Error('Invalid browser accessibility journey');
 const byId=new Map();
 for (const target of targets) {
  const {id:targetId,selector,requiresKeyboard}=target??{};
  if (typeof targetId!=='string'||!id.test(targetId)||byId.has(targetId)||
      typeof selector!=='string'||!selector||selector.length>512||typeof requiresKeyboard!=='boolean') {
   throw Error('Invalid browser target');
  }
  byId.set(targetId,{id:targetId,selector,requiresKeyboard});
 }
 const steps=Array.from(tabOrder, step=>{
  if (typeof step==='string'&&byId.has(step)) return step;
  if (step?.direction==='backward'&&byId.has(step.targetId)) {
   return {targetId:step.targetId,direction:'backward'};
  }
  throw Error('Incomplete declared keyboard journey');
 });
 const keyboard=new Set(steps.map(step=>typeof step==='string'?step:step.targetId));
 if ([...byId.values()].some(target=>target.requiresKeyboard&&!keyboard.has(target.id))) {
  throw Error('Incomplete declared keyboard journey');
 }
 return {targets:[...byId.values()],tabOrder:steps};
}

export function createBrowserAccessibilityProfile({
 targets,tabOrder,openBrowser,openReviewBrowser,viewport,...profile
}={}) {
 const journey=makeJourney(targets,tabOrder);
 const dimensions=viewport===undefined?null:{width:viewport?.width,height:viewport?.height};
 if(dimensions&&(!Object.values(dimensions).every(n=>Number.isSafeInteger(n)&&n>=240&&n<=4096)||
    Object.keys(viewport).length!==2))throw Error('Invalid declared browser viewport');
 const fixtureSha256=hash(dimensions?{version:2,...journey,viewport:dimensions}:{version:1,...journey});
 if (typeof openBrowser!=='function'||typeof openReviewBrowser!=='function'||openBrowser===openReviewBrowser) {
  throw Error('Separate browser collection and review configuration required');
 }

 // Each factory opens a clean page in an operator-isolated browser and
 // returns its trusted revision/environment binding and private CDP session.
 async function snapshot(scope,signal,openSession) {
  // Cold start previously consumed the 20 second observation budget before
  // the first accessibility command. Startup has its own bound. The journey
  // budget still starts only after the session exists.
  const startup=AbortSignal.timeout(45000);
  const starting=signal?AbortSignal.any([signal,startup]):startup;
  starting.throwIfAborted();
  const session=await openSession({...scope,fixtureSha256},starting);
  const deadline=AbortSignal.timeout(20000);
  const stop=signal?AbortSignal.any([signal,deadline]):deadline;
  try {
   starting.throwIfAborted();
   stop.throwIfAborted();
   if (session?.revisionSha256!==scope.revisionSha256||session.environmentId!==scope.environmentId||
       typeof session.send!=='function'||typeof session.close!=='function') throw Error('Browser fixture binding mismatch');
   const send=async(method,parameters={})=>{
    stop.throwIfAborted();
    const result=await session.send(method,parameters,stop);
    stop.throwIfAborted();
    return result;
   };
   const initial=(await send('Page.getFrameTree')).frameTree;
   if (!initial?.frame?.id||!initial.frame.loaderId||initial.childFrames?.length) throw Error('Expected one stable browser frame');
   if(dimensions)await send('Emulation.setDeviceMetricsOverride',{...dimensions,deviceScaleFactor:1,mobile:false});
   const {executionContextId}=await send('Page.createIsolatedWorld',{frameId:initial.frame.id,worldName:'TestLab evidence'});
   async function measureLayout(){
    const metrics=await send('Runtime.evaluate',{contextId:executionContextId,returnByValue:true,
     expression:'({width:window.innerWidth,height:window.innerHeight,clientWidth:document.documentElement.clientWidth,scrollWidth:document.documentElement.scrollWidth})'});
    const value=metrics.result?.value;
    if(metrics.exceptionDetails||value?.width!==dimensions.width||value.height!==dimensions.height||
       !Number.isSafeInteger(value.clientWidth)||value.clientWidth<1||value.clientWidth>dimensions.width||
       !Number.isSafeInteger(value.scrollWidth)||value.scrollWidth<value.clientWidth)
     throw Error('Declared browser viewport unavailable');
    return {...dimensions,clientWidth:value.clientWidth,scrollWidth:value.scrollWidth};
   }
   const layout=dimensions?await measureLayout():null;
   const outside=[];
   const clean=await send('Runtime.evaluate',{
    contextId:executionContextId,returnByValue:true,
    expression:'document.activeElement === document.body || document.activeElement === document.documentElement'
   });
   if (clean.result?.value!==true) throw Error('Browser journey requires neutral initial focus');
   const {root}=await send('DOM.getDocument',{depth:0});
   const refs=new Map(),byBackendId=new Map(),visited=new Set(),nodes=[],keyboardSteps=[];
   async function style(objectId){
    const value=await send('Runtime.callFunctionOn',{objectId,functionDeclaration:focusStyle,returnByValue:true});
    if (value.exceptionDetails||typeof value.result?.value?.visible!=='boolean'||typeof value.result?.value?.opaque!=='boolean'||
        typeof value.result.value.intersectsViewport!=='boolean'||value.result.value.outline?.length!==3) throw Error('Browser focus evidence incomplete');
    return value.result.value;
   }
   for (const target of journey.targets) {
    const {nodeIds}=await send('DOM.querySelectorAll',{nodeId:root.nodeId,selector:target.selector});
    if (nodeIds?.length!==1) throw Error('Browser target missing or ambiguous');
    const {node}=await send('DOM.describeNode',{nodeId:nodeIds[0]});
    const backendNodeId=node.backendNodeId;
    if (!Number.isSafeInteger(backendNodeId)||byBackendId.has(backendNodeId)) throw Error('Browser target identity conflict');
    const {object}=await send('DOM.resolveNode',{backendNodeId,executionContextId});
    const before=await style(object.objectId);
    if(layout&&before.visible){
     if(!Number.isFinite(before.left)||!Number.isFinite(before.right)||before.right<before.left)
      throw Error('Browser target geometry unavailable');
     if(before.left<0||before.right>layout.clientWidth)outside.push(target.id);
    }
    const tree=await send('Accessibility.getPartialAXTree',{backendNodeId,fetchRelatives:false});
    const ax=tree.nodes?.find(candidate=>candidate.backendDOMNodeId===backendNodeId);
    const name=ax?.name?.value??'';
    if (!ax||ax.ignored||typeof ax.role?.value!=='string'||!id.test(ax.role.value)||typeof name!=='string'||name.length>4096) {
     throw Error('Computed accessibility evidence unavailable');
    }
    const enabled=!ax.properties?.some(property=>property.name==='disabled'&&property.value?.value===true);
    nodes.push({id:target.id,role:ax.role.value,name,visible:before.visible,enabled,
     keyboardReachable:false,requiresKeyboard:target.requiresKeyboard});
    refs.set(target.id,{objectId:object.objectId,outline:before.outline});
    byBackendId.set(backendNodeId,target.id);
   }
   for (const [index,step] of journey.tabOrder.entries()) {
    const forward=typeof step==='string';
    const expectedNodeId=forward?step:step.targetId;
    const key=forward?tabKey:shiftTabKey;
    await send('Input.dispatchKeyEvent',{type:'rawKeyDown',...key});
    await send('Input.dispatchKeyEvent',{type:'keyUp',...key});
    const focus=await send('Runtime.evaluate',{contextId:executionContextId,expression:'document.activeElement'});
    if (focus.exceptionDetails||typeof focus.result?.objectId!=='string') throw Error('Browser focus target unavailable');
    const {node}=await send('DOM.describeNode',{objectId:focus.result.objectId});
    const actualNodeId=byBackendId.get(node?.backendNodeId)??null;
    let focusVisible=false;
    if (actualNodeId) {
     visited.add(actualNodeId);
     const previous=refs.get(actualNodeId);
     const current=await style(previous.objectId);
     // Qualify the declared outline indication, without inferring that a
     // color, shadow or animation establishes equivalent visual evidence.
     focusVisible=current.visible&&current.intersectsViewport&&current.opaque&&!['none','hidden'].includes(current.outline[0])&&
      parseFloat(current.outline[1])>0&&hash(current.outline)!==hash(previous.outline);
    }
    keyboardSteps.push({id:'tab-'+(index+1),expectedNodeId,actualNodeId,focusVisible});
   }
   const final=(await send('Page.getFrameTree')).frameTree;
   if (final?.frame?.id!==initial.frame.id||final.frame.loaderId!==initial.frame.loaderId||final.childFrames?.length) {
    throw Error('Browser navigated during observation');
   }
   if(layout&&hash(await measureLayout())!==hash(layout))throw Error('Browser layout changed during observation');
   for(const node of nodes)node.keyboardReachable=visited.has(node.id);
   const evidence={revisionSha256:scope.revisionSha256,environmentId:scope.environmentId,journeyId:scope.journeyId,
    complete:true,nodes,keyboardSteps,...(layout?{layout:{...layout,outside}}:{})};
   return {...evidence,evidenceId:hash({runId:scope.runId,fixtureSha256,evidence})};
  } finally { await session?.close?.(); }
 }

 return createAssessmentExecutionProfile({
  ...profile,kind:'accessibility',fixtureSha256,
  async collect(scope,signal){return {...scope,data:{snapshot:await snapshot(scope,signal,openBrowser)}};},
  async verifyEvidence(candidate,scope,signal){
   const {evidenceId,...observed}=candidate;
   const {evidenceId:reviewId,...reviewed}=await snapshot(scope,signal,openReviewBrowser);
   return reviewId===evidenceId&&hash(observed)===hash(reviewed);
  },
  async verifyReport(report,scope,signal){
   const observed=await snapshot(scope,signal,openReviewBrowser);
   const checked=await assessAccessibility({...scope,snapshot:observed,verifyEvidence:()=>true});
   return hash(report)===hash(checked);
  }
 });
}
