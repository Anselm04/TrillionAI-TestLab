import test from 'node:test';
import assert from 'node:assert/strict';
import {assessVerifierCalibration as assess} from '../src/verifier-calibration-accounting.js';
const fixtures=[{id:'good',expected:'ACCEPT'},{id:'bad',expected:'REJECT'}];
test('correct positive and negative controls',()=>{const r=assess(fixtures,[{id:'good',actual:'ACCEPT'},{id:'bad',actual:'REJECT'}]);assert.equal(r.status,'CALIBRATION_PASSED');assert.equal(r.productionReady,false);assert.equal(r.deploymentAuthorized,false);});
test('false acceptance and rejection are separate failures',()=>{const r=assess(fixtures,[{id:'good',actual:'REJECT'},{id:'bad',actual:'ACCEPT'}]);assert.equal(r.status,'CALIBRATION_FAILED');assert.equal(r.counts.falseAccept,1);assert.equal(r.counts.falseReject,1);});
test('missing, timeout, inconclusive and infrastructure error never pass',()=>{for(const actual of ['TIMEOUT','INCONCLUSIVE','INFRASTRUCTURE_ERROR',null]){const r=assess(fixtures,[{id:'good',actual:'ACCEPT'},...(actual?[{id:'bad',actual}]:[])]);assert.equal(r.status,'CALIBRATION_INCOMPLETE');}});
test('reject duplicate or unknown observations and one-sided fixtures',()=>{assert.throws(()=>assess(fixtures,[{id:'good',actual:'ACCEPT'},{id:'good',actual:'ACCEPT'}]));assert.throws(()=>assess(fixtures,[{id:'unknown',actual:'ACCEPT'}]));assert.throws(()=>assess([{id:'a',expected:'ACCEPT'},{id:'b',expected:'ACCEPT'}],[]));assert.throws(()=>assess(fixtures,[{id:'bad',actual:'PASS'}]));});
