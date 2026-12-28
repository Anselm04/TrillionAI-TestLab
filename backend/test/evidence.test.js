import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { classifyExecution, makeObservation, sealReport, verifyReportChecksum, readNodeTapSummary } from '../src/evidence.js';

test('a valid exit code zero is an observed test pass, not product certification', () => {
  const obs=makeObservation({checkId:'unit',command:'node --test',runnerResult:{exitCode:0,output:'ok'},environment:'isolated-linux'});
  assert.equal(obs.status,'PASSED');
  assert.match(obs.limitations.join(' '),/not evidence/);
});

test('test failure, timeout, missing runner, Docker runtime errors are distinct', () => {
  assert.equal(classifyExecution({exitCode:1}).status,'FAILED');
  assert.equal(classifyExecution({exitCode:125}).status,'INFRASTRUCTURE_ERROR');
  assert.equal(classifyExecution({exitCode:null}).status,'INFRASTRUCTURE_ERROR');
  assert.equal(classifyExecution(null).status,'INFRASTRUCTURE_ERROR');
  assert.equal(classifyExecution({exitCode:0,timedOut:true}).status,'TIMEOUT');
  assert.equal(classifyExecution({exitCode:0,error:'daemon unavailable'}).status,'INFRASTRUCTURE_ERROR');
});

test('refuse invented PASS and false readiness certifications', () => {
  const obs=makeObservation({checkId:'one',command:'node --test',runnerResult:{exitCode:1},environment:'linux'});
  assert.throws(()=>sealReport({observations:[{...obs,status:'PASSED'}]}),/Cannot pass/);
  assert.throws(()=>sealReport({observations:[obs],productionReady:true}),/certification/);
  assert.throws(()=>sealReport({observations:[{...obs,status:'NOT_EXECUTED'}]}),/Not-executed/);
});

test('record checksum detects modifications but is not a signature', () => {
  const obs=makeObservation({checkId:'unit',command:'node --test',runnerResult:{exitCode:0,output:'ok'},environment:'linux'});
  const sealed=sealReport({schemaVersion:2,observations:[obs],productionReady:false});
  assert.equal(sealed.integrity.assertion,'checksum-only-not-signed');
  assert.equal(verifyReportChecksum(sealed),true);
  assert.equal(verifyReportChecksum({...sealed,observations:[{...obs,status:'FAILED'}]}),false);
});

test('unexecuted test is never recorded as passing', () => {
  const obs=makeObservation({checkId:'missing',command:'node --test',runnerResult:undefined,environment:'linux'});
  assert.equal(obs.status,'INFRASTRUCTURE_ERROR');
});

test('sealing rejects contradictory execution outcomes', () => {
  const obs = makeObservation({checkId:'unit',command:'node --test',runnerResult:{exitCode:0},environment:'linux'});
  for (const change of [
    {timedOut:true},
    {evidence:{...obs.evidence,executorError:'runtime error'}},
    {status:'FAILED'},
    {status:'FAILED',exitCode:125},
    {status:'FAILED',exitCode:-1},
    {status:'TIMEOUT',timedOut:false},
    {status:'NOT_EXECUTED',exitCode:null,timedOut:true},
  ]) {
    assert.throws(() => sealReport({observations:[{...obs,...change}]}), /inconsistent/i);
  }
});

test('sealed reports are independent snapshots and reject contradictory single-check summaries', () => {
  const obs=makeObservation({checkId:'unit',command:'node --test',runnerResult:{exitCode:1},environment:'linux'});
  const draft={status:'FAILED',observations:[obs],productionReady:false};
  const sealed=sealReport(draft);
  draft.observations[0].reason='updated outside report';
  assert.notEqual(sealed.observations[0].reason,draft.observations[0].reason);
  assert.equal(verifyReportChecksum(sealed),true);
  assert.throws(()=>sealReport({...draft,status:'PASSED'}),/Inconsistent report status/);
});

function tap(counts, exitCode = 0) {
  const output = ['tests', 'suites', 'pass', 'fail', 'cancelled', 'skipped', 'todo']
    .map(key => '# ' + key + ' ' + counts[key]).join('\n') + '\n';
  return {exitCode, output, outputTruncated: false, timedOut: false, nodeSuite: true, nodeCases: readNodeTapSummary(output)};
}

test('node case evidence keeps the process exit distinct from the suite verdict', () => {
  const empty = makeObservation({checkId:'node-built-in-tests', command:'node --test --test-reporter=tap', runnerResult:tap({tests:0,suites:0,pass:0,fail:0,cancelled:0,skipped:0,todo:0}), environment:'linux'});
  assert.equal(empty.exitCode, 0);
  assert.equal(empty.status, 'INCONCLUSIVE');
  assert.match(empty.reason, /No Node test cases/);
  const skipped = classifyExecution(tap({tests:1,suites:0,pass:0,fail:0,cancelled:0,skipped:1,todo:0}));
  const todo = classifyExecution(tap({tests:1,suites:0,pass:0,fail:0,cancelled:0,skipped:0,todo:1}));
  assert.equal(skipped.status, 'INCONCLUSIVE');
  assert.equal(todo.status, 'INCONCLUSIVE');
  const passed = classifyExecution(tap({tests:2,suites:0,pass:1,fail:0,cancelled:0,skipped:1,todo:0}));
  assert.equal(passed.status, 'PASSED');
  const failed = classifyExecution(tap({tests:1,suites:0,pass:0,fail:1,cancelled:0,skipped:0,todo:0}, 1));
  assert.equal(failed.status, 'FAILED');
  assert.match(failed.reason, /assertions failed/);
  assert.equal(classifyExecution(tap({tests:1,suites:0,pass:0,fail:1,cancelled:0,skipped:0,todo:0}, 0)).status, 'INCONCLUSIVE');
  assert.equal(classifyExecution({...tap({tests:1,suites:0,pass:1,fail:0,cancelled:0,skipped:0,todo:0}), outputTruncated:true, nodeCases:{state:'truncated'}}).status, 'INFRASTRUCTURE_ERROR');
  assert.equal(classifyExecution({exitCode:0, nodeSuite:true, nodeCases:{state:'malformed'}}).status, 'INCONCLUSIVE');
  const historical = makeObservation({checkId:'unit', command:'node --test', runnerResult:{exitCode:0, output:'ok'}, environment:'linux'});
  assert.equal(historical.status, 'PASSED');
  assert.equal(historical.evidence.nodeSuite, undefined);
  const sealed = sealReport({observations:[empty], productionReady:false});
  assert.equal(verifyReportChecksum(sealed), true);
  assert.equal(sealReport(historical && {observations:[historical], productionReady:false}).observations[0].status, 'PASSED');
});

test('real Node reporter output classifies pass, fail, empty, and skipped suites', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-real-node-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const cases = {
    empty: {dir: 'empty', source: null, status: 'INCONCLUSIVE', exitCode: 0},
    pass: {dir: 'pass', source: "const test=require('node:test');const assert=require('node:assert/strict');test('adds',()=>assert.equal(1+1,2));\n", status: 'PASSED', exitCode: 0},
    fail: {dir: 'fail', source: "const test=require('node:test');const assert=require('node:assert/strict');test('adds',()=>assert.equal(1+1,3));\n", status: 'FAILED', exitCode: 1},
    skip: {dir: 'skip', source: "const test=require('node:test');test('later',{skip:true},()=>{});\n", status: 'INCONCLUSIVE', exitCode: 0},
  };
  for (const item of Object.values(cases)) {
    const dir = join(root, item.dir);
    await mkdir(dir);
    if (item.source) await writeFile(join(dir, 'case.test.js'), item.source);
    const result = await new Promise(resolve => {
      const env = {...process.env};
      delete env.NODE_TEST_CONTEXT;
      const child = spawn(process.execPath, ['--test', '--test-reporter=tap'], {cwd: dir, env});
      let output = '';
      child.stdout.on('data', chunk => { output += chunk; });
      child.stderr.resume();
      child.on('close', code => resolve({exitCode: code, output, outputTruncated: false, timedOut: false, nodeSuite: true, nodeCases: readNodeTapSummary(output)}));
    });
    const verdict = classifyExecution(result);
    assert.equal(result.exitCode, item.exitCode, item.dir);
    assert.equal(verdict.status, item.status, item.dir + '\n' + result.output);
    if (item.dir !== 'pass') assert.notEqual(verdict.status, 'PASSED');
  }
});
