import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {test} from 'node:test';
import {createPythonBoundedFlowAdapter} from '../src/python-bounded-flow-adapter.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const approvedToolchain = {
  pythonVersion: '3.12.8',
  analyzerSha256: 'a'.repeat(64),
  runtimeSha256: 'c'.repeat(64),
};
const workerPath = '/opt/testlab/python-bounded-flow.py';

function output({path = 'src/example.py', sourceBytes = Buffer.from('x = 1\n'), revisionSha256 = 'd'.repeat(64), status = 'STRUCTURED'} = {}) {
  const sourceSha256 = hash(sourceBytes);
  return {
    schemaVersion: 1,
    status,
    sourcePath: path,
    sourceSha256,
    sourceBytes: sourceBytes.length,
    revisionSha256,
    language: 'python',
    languageVersion: '3.12.8',
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    analyzer: {
      analyzerId: 'testlab-python-bounded-flow',
      analyzerVersion: '0.1.0',
      analyzerSha256: approvedToolchain.analyzerSha256,
      grammarId: 'cpython-ast',
      grammarVersion: '3.12.8',
      runtimeSha256: approvedToolchain.runtimeSha256,
    },
    runtime: {
      implementation: 'CPython',
      version: '3.12.8',
      uid: 1000,
      gid: 1000,
      runtimeSha256: approvedToolchain.runtimeSha256,
    },
    functions: [],
    mutations: [],
    properties: [],
    calls: [],
    flows: [],
    recursion: [],
    dependencies: [],
    diagnostics: [],
    assurance: {
      wholeSystem: 'NOT_ASSURED',
      proof: 'NOT_A_PROOF',
      semanticAnalysis: 'NOT_IMPLEMENTED',
      executed: false,
      customerRunStatus: 'NOT_EXECUTED',
    },
    coverage: {
      truncated: status === 'TRUNCATED',
      semanticAnalysis: 'NOT_IMPLEMENTED',
      proof: 'NOT_A_PROOF',
      wholeSystem: 'NOT_ASSURED',
    },
  };
}

function adapter(execute) {
  return createPythonBoundedFlowAdapter({execute, workerPath, approvedToolchain});
}

test('dispatches the pinned flow analyzer only through the isolated executor', async () => {
  const sourceBytes = Buffer.from('x = 1\n');
  let request;
  const analyze = adapter(async options => {
    request = options;
    const payload = JSON.parse(options.input.toString('utf8'));
    assert.equal(payload.path, 'src/example.py');
    assert.equal(payload.sourceSha256, hash(sourceBytes));
    return {exitCode: 0, stdout: JSON.stringify(output({sourceBytes})), cleanupVerified: true};
  });
  const result = await analyze({path: 'src/example.py', sourceBytes, revisionSha256: 'd'.repeat(64)});
  assert.equal(request.command, '/usr/local/bin/python3');
  assert.deepEqual(request.args, ['-I', '-S', '-B', workerPath]);
  assert.equal(request.network, 'none');
  assert.equal(request.readOnlySource, true);
  assert.equal(request.noSecrets, true);
  assert.equal(result.status, 'STRUCTURED');
  assert.equal(result.executed, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.flowEvidence.assurance.wholeSystem, 'NOT_ASSURED');
  assert.equal(result.flowEvidence.coverage.proof, 'NOT_A_PROOF');
});

test('failed and truncated observations do not become flow evidence', async () => {
  for (const status of ['FAILED', 'TRUNCATED']) {
    const analyze = adapter(async () => ({exitCode: 0, stdout: JSON.stringify(output({status})), cleanupVerified: true}));
    const result = await analyze({path: 'src/example.py', sourceBytes: Buffer.from('x = 1\n'), revisionSha256: 'd'.repeat(64)});
    assert.equal(result.status, status);
    assert.equal(result.flowEvidence, null);
    assert.equal(result.assurance.wholeSystem, 'NOT_ASSURED');
  }
});

test('rejects semantic, proof, execution, cleanup, and toolchain upgrades', async () => {
  const sourceBytes = Buffer.from('x = 1\n');
  const claims = [
    {semanticAnalysis: 'IMPLEMENTED'},
    {executed: true},
    {assurance: {...output().assurance, wholeSystem: 'ASSURED'}},
    {assurance: {...output().assurance, proof: 'PROVED'}},
    {coverage: {...output().coverage, semanticAnalysis: 'IMPLEMENTED'}},
  ];
  for (const claim of claims) {
    const analyze = adapter(async () => ({
      exitCode: 0,
      stdout: JSON.stringify({...output({sourceBytes}), ...claim}),
      cleanupVerified: true,
    }));
    await assert.rejects(
      analyze({path: 'src/example.py', sourceBytes, revisionSha256: 'd'.repeat(64)}),
      /approved toolchain and source/,
    );
  }
  const unverified = adapter(async () => ({exitCode: 0, stdout: JSON.stringify(output({sourceBytes})), cleanupVerified: false}));
  await assert.rejects(
    unverified({path: 'src/example.py', sourceBytes, revisionSha256: 'd'.repeat(64)}),
    /cleanup was not verified/,
  );
});

test('rejects unsafe paths and an unpinned runtime', async () => {
  const analyze = adapter(async () => ({exitCode: 0, stdout: JSON.stringify(output()), cleanupVerified: true}));
  await assert.rejects(
    analyze({path: '../escape.py', sourceBytes: Buffer.from('x'), revisionSha256: 'd'.repeat(64)}),
    /Invalid Python source scope/,
  );
  assert.throws(
    () => createPythonBoundedFlowAdapter({
      execute: async () => {},
      workerPath,
      approvedToolchain: {...approvedToolchain, pythonVersion: 'latest'},
    }),
    /pinned Python bounded-flow adapter/,
  );
});
