import test from 'node:test';
import assert from 'node:assert/strict';
import { selectReviewedRoute } from '../src/reviewed-route-selection.js';
const digest = 'a'.repeat(64);
const workloads = [{id:'one',expected:digest},{id:'two',expected:digest}];
const routes = ['a','b'];
const limits = {latencyMs:100,memoryBytes:1000};
const rows = () => workloads.flatMap(w => routes.map(routeId => ({
  workloadId:w.id,routeId,actual:'MATCH_DIGEST',digest,latencyMs:routeId==='a'?20:30,
  memoryBytes:100,fallback:false,policy:'ADHERED'
})));
test('selects measured eligible route deterministically without execution authority',()=>{
  const result=selectReviewedRoute(workloads,rows().reverse(),routes,limits);
  assert.equal(result.selectedRoute,'a');
  assert.equal(result.executionAuthorized,false);
});
test('missing observation blocks selection',()=>{
  assert.equal(selectReviewedRoute(workloads,rows().slice(1),routes,limits).selectedRoute,null);
});
test('policy violations, fallback and resource limits exclude routes',()=>{
  const data=rows();
  data[0].policy='VIOLATED';
  assert.equal(selectReviewedRoute(workloads,data,routes,limits).selectedRoute,'b');
  data[1].fallback=true;
  assert.equal(selectReviewedRoute(workloads,data,routes,limits).selectedRoute,null);
  assert.equal(selectReviewedRoute(workloads,rows(),routes,{...limits,memoryBytes:99}).selectedRoute,null);
});
test('rejects unenrolled routes and forged digest',()=>{
  const data=rows(); data[0].routeId='c';
  assert.throws(()=>selectReviewedRoute(workloads,data,routes,limits),/Unenrolled/);
  const forged=rows(); forged[0].digest='b'.repeat(64);
  assert.throws(()=>selectReviewedRoute(workloads,forged,routes,limits),/digest/);
});
