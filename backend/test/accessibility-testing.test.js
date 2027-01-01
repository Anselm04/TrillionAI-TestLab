import {test} from 'node:test';
import assert from 'node:assert/strict';
import {assessAccessibility} from '../src/accessibility-testing.js';
const revisionSha256='a'.repeat(64),environmentId='browser',journeyId='login';
const node={id:'submit',role:'button',name:'Submit',visible:true,enabled:true,keyboardReachable:true,requiresKeyboard:true};
const step={id:'tab1',expectedNodeId:'submit',actualNodeId:'submit',focusVisible:true};
const snapshot={revisionSha256,environmentId,journeyId,evidenceId:'run1',complete:true,nodes:[node],keyboardSteps:[step]};
const args={revisionSha256,environmentId,journeyId,snapshot,verifyEvidence:async()=>true};
test('verified declared checks do not imply WCAG conformance or human usability',async()=>{
 const r=await assessAccessibility(args);assert.equal(r.status,'DECLARED_RULES_PASSED');assert.equal(r.wcagConformance,'NOT_ESTABLISHED');assert.equal(r.humanUsability,'NOT_ASSESSED');
});
test('detects missing names, inaccessible keyboard controls and invisible focus',async()=>{
 const r=await assessAccessibility({...args,snapshot:{...snapshot,nodes:[{...node,name:' ',keyboardReachable:false}],keyboardSteps:[{...step,focusVisible:false}]}});
 assert.equal(r.status,'VERIFIED_RULE_FINDINGS');assert.deepEqual(r.findings.map(f=>f.rule),['ACCESSIBLE_NAME_MISSING','KEYBOARD_UNREACHABLE','FOCUS_INDICATOR_NOT_OBSERVED']);
});
test('partial and unverified observations never pass',async()=>{
 assert.equal((await assessAccessibility({...args,snapshot:{...snapshot,complete:false}})).status,'INCOMPLETE');
 assert.equal((await assessAccessibility({...args,snapshot:{...snapshot,nodes:[],keyboardSteps:[]}})).status,'INCOMPLETE');
 assert.equal((await assessAccessibility({...args,verifyEvidence:async()=>false})).status,'UNVERIFIED');
 await assert.rejects(assessAccessibility({...args,snapshot:{...snapshot,nodes:[node,node]}}));
});
test('wrong context and unknown focus target rejected',async()=>{
 await assert.rejects(assessAccessibility({...args,snapshot:{...snapshot,environmentId:'other'}}));
 await assert.rejects(assessAccessibility({...args,snapshot:{...snapshot,keyboardSteps:[{...step,actualNodeId:'unknown'}]}}));
});

test('verified accessibility completeness cannot change during independent review',async()=>{
 const partial={...snapshot,complete:false};
 const r=await assessAccessibility({...args,snapshot:partial,verifyEvidence:async evidence=>{
  assert.equal(evidence.complete,false);
  partial.complete=true;
  evidence.complete=true;
  return true;
 }});
 assert.equal(r.status,'INCOMPLETE');
 assert.deepEqual(r.gaps,['PARTIAL_SNAPSHOT']);
 assert.equal(r.productionReady,false);
});

test('viewport findings require measured geometry and bind named targets and available width',async()=>{
 const layout={width:320,height:640,clientWidth:305,scrollWidth:410,outside:['submit']};
 const observed=await assessAccessibility({...args,snapshot:{...snapshot,layout}});
 assert.equal(observed.status,'VERIFIED_RULE_FINDINGS');
 assert.deepEqual(observed.findings,[{rule:'DOCUMENT_HORIZONTAL_OVERFLOW'},{rule:'TARGET_OUTSIDE_VIEWPORT',nodeId:'submit'}]);
 assert.deepEqual(observed.checks[0].issues,[{rule:'TARGET_OUTSIDE_VIEWPORT'}]);
 const fit=await assessAccessibility({...args,snapshot:{...snapshot,layout:{...layout,scrollWidth:305,outside:[]}}});
 assert.equal(fit.status,'DECLARED_RULES_PASSED');
 assert.notEqual(fit.evidenceSha256,observed.evidenceSha256);
 for(const invalid of [{width:0},{height:NaN},{clientWidth:321},{scrollWidth:304},{outside:['other']},{outside:['submit','submit']}]){
  await assert.rejects(assessAccessibility({...args,snapshot:{...snapshot,layout:{...layout,...invalid}}}),/viewport/);
 }
});
