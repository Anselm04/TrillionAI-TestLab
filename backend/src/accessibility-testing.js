import {createHash} from 'node:crypto';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sha=/^[a-f0-9]{64}$/;
const valid=(v,r)=>typeof v==='string'&&r.test(v);
const namedRoles=new Set(['button','link','textbox','checkbox','radio','combobox','switch','slider','spinbutton','searchbox']);
const hash=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
function nodeIssues(node){
 const issues=[];
 if(!node.visible)return issues;
 if(namedRoles.has(node.role)&&!node.name.trim())issues.push({rule:'ACCESSIBLE_NAME_MISSING',wcag:'4.1.2'});
 if(node.enabled&&node.requiresKeyboard&&!node.keyboardReachable)issues.push({rule:'KEYBOARD_UNREACHABLE',wcag:'2.1.1'});
 return issues;
}
function stepIssues(step){
 if(step.actualNodeId!==step.expectedNodeId)return [{rule:'EXPECTED_FOCUS_NOT_REACHED'}];
 if(!step.focusVisible)return [{rule:'FOCUS_INDICATOR_NOT_OBSERVED',wcag:'2.4.7'}];
 return [];
}
// Trusted browser adapter supplies computed accessibility information,
// not raw HTML attributes or caller-asserted conformance.
export async function assessAccessibility({revisionSha256,environmentId,journeyId,snapshot,verifyEvidence}={}){
 if(!valid(revisionSha256,sha)||!valid(environmentId,id)||!valid(journeyId,id)||typeof verifyEvidence!=='function'||!valid(snapshot?.evidenceId,id)||snapshot.revisionSha256!==revisionSha256||snapshot.environmentId!==environmentId||snapshot.journeyId!==journeyId||!Array.isArray(snapshot.nodes)||snapshot.nodes.length>10000||!Array.isArray(snapshot.keyboardSteps)||snapshot.keyboardSteps.length>1000||typeof snapshot.complete!=='boolean')throw Error('Invalid accessibility evidence');
 const seen=new Set(),nodes=[];
 for(const n of snapshot.nodes){
  if(!valid(n?.id,id)||seen.has(n.id)||!valid(n.role,id)||typeof n.name!=='string'||n.name.length>4096||typeof n.visible!=='boolean'||typeof n.enabled!=='boolean'||typeof n.keyboardReachable!=='boolean'||typeof n.requiresKeyboard!=='boolean')throw Error('Invalid accessibility node');
  seen.add(n.id);nodes.push({id:n.id,role:n.role,name:n.name,visible:n.visible,enabled:n.enabled,keyboardReachable:n.keyboardReachable,requiresKeyboard:n.requiresKeyboard});
 }
 const steps=[],stepIds=new Set();
 for(const s of snapshot.keyboardSteps){
  if(!valid(s?.id,id)||stepIds.has(s.id)||!seen.has(s.expectedNodeId)||!(s.actualNodeId===null||seen.has(s.actualNodeId))||typeof s.focusVisible!=='boolean')throw Error('Invalid keyboard step');
  stepIds.add(s.id);steps.push({id:s.id,expectedNodeId:s.expectedNodeId,actualNodeId:s.actualNodeId,focusVisible:s.focusVisible});
 }
 let layout=null;
 if(snapshot.layout!==undefined){
  const {width,height,clientWidth,scrollWidth,outside}=snapshot.layout??{};
  if(![width,height].every(n=>Number.isSafeInteger(n)&&n>=240&&n<=4096)||
     !Number.isSafeInteger(clientWidth)||clientWidth<1||clientWidth>width||
     !Number.isSafeInteger(scrollWidth)||scrollWidth<clientWidth||
     !Array.isArray(outside)||outside.length>nodes.length||new Set(outside).size!==outside.length||
     outside.some(node=>!seen.has(node)))throw Error('Invalid accessibility viewport evidence');
  layout={width,height,clientWidth,scrollWidth,outside:[...outside]};
 }
 const evidence={revisionSha256,environmentId,journeyId,evidenceId:snapshot.evidenceId,complete:snapshot.complete,nodes,keyboardSteps:steps,
  ...(layout?{layout}:{})};
 const checks=[
  ...nodes.map(node=>({checkId:'node:'+node.id,issues:nodeIssues(node).map(issue=>({rule:issue.rule}))})),
  ...steps.map(step=>({checkId:'step:'+step.id,issues:stepIssues(step).map(issue=>({rule:issue.rule}))})),
 ];
 const findings=[
  ...nodes.flatMap(node=>nodeIssues(node).map(issue=>({...issue,nodeId:node.id}))),
  ...steps.flatMap(step=>stepIssues(step).map(issue=>({...issue,stepId:step.id}))),
 ];
 if(layout){
  const issues=layout.scrollWidth>layout.clientWidth?[{rule:'DOCUMENT_HORIZONTAL_OVERFLOW'}]:[];
  checks.push({checkId:'layout:document',issues});
  findings.push(...issues);
  const outside=new Set(layout.outside);
  for(const [index,node] of nodes.entries()){
   if(!outside.has(node.id))continue;
   checks[index].issues.push({rule:'TARGET_OUTSIDE_VIEWPORT'});
   findings.push({rule:'TARGET_OUTSIDE_VIEWPORT',nodeId:node.id});
  }
 }
 const report=(status,extra={})=>({schemaVersion:1,status,revisionSha256,environmentId,journeyId,evidenceSha256:hash(evidence),...extra,wcagConformance:'NOT_ESTABLISHED',humanUsability:'NOT_ASSESSED',productionReady:false,deploymentAuthorized:false});
 try{if(await verifyEvidence(structuredClone(evidence))!==true)return report('UNVERIFIED',{findings:[]});}catch{return report('UNVERIFIED',{findings:[]});}
 const gaps=[];
 if(!evidence.complete)gaps.push('PARTIAL_SNAPSHOT');
 if(!nodes.length)gaps.push('NO_NODES');
 if(!steps.length)gaps.push('NO_KEYBOARD_JOURNEY');
 return report(findings.length?'VERIFIED_RULE_FINDINGS':gaps.length?'INCOMPLETE':'DECLARED_RULES_PASSED',{findings,checks,gaps,nodeCount:nodes.length,keyboardStepCount:steps.length,...(layout?{layout}:{})});
}
