import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync, randomUUID} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {chmod, chown, mkdir, mkdtemp, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {grammarSyntaxCatalogProfiles} from '../src/grammar-syntax.js';
import {createIsolatedSampleRuntime, sampleKeyId} from '../src/isolated-sample-assurance.js';
import {createReviewedNativeGrammarEvidence, createReviewedSolidityFlow, createReviewedVyperFlow} from '../src/reviewed-native-grammar-evidence.js';
import {createReviewedGrammarPolicy} from '../src/reviewed-grammar-policy.js';
import {HcieChunkStore} from '../src/hcie-chunk-store.js';
import {HcieSourceStore} from '../src/hcie-source-store.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';

const fixtures = [
  ['julia', 'julia', 'main.jl', '# λ\nfunction inc(x)\n  return x + 1\nend\n', 'function inc(\n'],
  ['r', 'r', 'main.R', 'inc <- function(x) x + 1\n', 'inc <- function(\n'],
  ['matlab', 'matlab', 'main.m', 'function y = inc(x)\ny = x + 1;\nend\n', 'function y = (\n'],
  ['powershell', 'powershell', 'main.ps1', 'function Inc($x) { return $x + 1 }\n', 'function Inc(\n'],
  ['swift', 'swift', 'main.swift', 'func inc(_ x: Int) -> Int { return x + 1 }\n', 'func inc(\n'],
  ['objective-c', 'objc', 'main.m', 'int inc(int x) { return x + 1; }\n', 'int inc(\n'],
  ['haskell', 'haskell', 'Main.hs', 'module Main where\ninc x = x + 1\n', 'inc x = (\n'],
  ['elixir', 'elixir', 'main.ex', 'defmodule Main do\n  def inc(x), do: x + 1\nend\n', 'defmodule (\n'],
  ['erlang', 'erlang', 'main.erl', '-module(main).\n-export([inc/1]).\ninc(X) -> X + 1.\n', 'inc(X) -> (\n'],
  ['ocaml', 'ocaml', 'main.ml', 'let inc x = x + 1\n', 'let inc x = (\n'],
  ['fsharp', 'fsharp', 'main.fs', 'module Main\nlet inc x = x + 1\n', 'let inc x = (\n'],
  ['clojure', 'clojure', 'main.clj', '(defn inc-value [x] (+ x 1))\n', '(defn inc-value [x]\n'],
  ['terraform', 'hcl', 'main.tf', 'variable "size" {\n  default = 1\n}\n', 'variable "size" {\n'],
  ['solidity', 'solidity', 'main.sol', 'contract Main { function inc(uint x) external pure returns (uint) { return x + 1; } }\n', 'contract Main { function inc(\n'],
  ['vyper', null, 'main.vy', '@external\ndef inc(x: uint256) -> uint256:\n    return x + 1\n', 'def inc(\n'],
  ['fortran', 'fortran', 'main.f90', 'program main\n  integer :: value\n  value = 1\nend program main\n', 'program main\n  value = (\nend program main\n'],
  ['cobol', 'cobol', 'main.cob', '       IDENTIFICATION DIVISION.\n       PROGRAM-ID. MAIN.\n       PROCEDURE DIVISION.\n           STOP RUN.\n', '       IDENTIFICATION DIVISION.\n       PROGRAM-ID. MAIN.\n       PROCEDURE DIVISION.\n           COMPUTE (\n'],
  ['verilog', 'verilog', 'main.v', 'module main(input a, output b);\n  assign b = a;\nendmodule\n', 'module main(input a;\n'],
  ['vhdl', 'vhdl', 'main.vhd', 'entity main is\nend entity main;\narchitecture rtl of main is\nbegin\nend architecture rtl;\n', 'entity main is port (\n'],
  ['systemverilog', 'verilog', 'main.sv', 'module main(input logic a, output logic b);\n  always_comb b = a;\nendmodule\n', 'module main(input logic a;\n'],
];

const root = process.env.TESTLAB_GRAMMAR_TOOLCHAIN;
assert.ok(root?.startsWith('/'), 'Set the operator-provisioned grammar toolchain directory');
const revisionSha256 = '1'.repeat(64);
const replay = process.env.TESTLAB_GRAMMAR_ROLE_REPLAY === '1';

async function fileSha(path) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest('hex');
}

async function toolchainOptions(symbol) {
  const binary = join(root, symbol ? 'grammar-worker' : 'vyper');
  const grammar = symbol && join(root, 'grammars', 'libtree_sitter_' + symbol + '.so');
  return {
    binary, binarySha256: await fileSha(binary),
    ...(grammar ? {grammar, grammarSha256: await fileSha(grammar)} : {}),
  };
}

async function parser(language, symbol) {
  return sampleAssuranceAdapter('grammar-syntax:' + language, await toolchainOptions(symbol));
}

test('grammar catalogue registers every new profile as partial syntax coverage', () => {
  const profiles = grammarSyntaxCatalogProfiles();
  assert.deepEqual(Object.keys(profiles), fixtures.map(row => row[0]));
  for (const [language, profile] of Object.entries(profiles)) {
    assert.equal(profile.qualification, 'PARTIAL');
    assert.equal(profile.runStatus, 'NOT_EXECUTED');
    assert.equal(profile.profiles[0].id, 'grammar-syntax:' + language);
    assert.equal(profile.profiles[0].evidence.independentQualification, 'NOT_QUALIFIED');
  }
});

for (const [language, symbol, path, positive, negative] of replay ? [] : fixtures) {
  test('native grammar accepts and rejects ' + language + ' fixtures', async () => {
    const adapter = await parser(language, symbol);
    for (const [source, expected] of [[positive, 'PARSED'], [negative, 'SYNTAX_ERROR']]) {
      const bound = adapter.bind({path, revisionSha256, source: Buffer.from(source)});
      const observation = await adapter.observe(bound);
      assert.equal(observation.status, expected);
      assert.deepEqual(adapter.canonicalize(observation, bound), observation);
      assert.equal(observation.executed, false);
      assert.equal(observation.semanticAnalysis, 'NOT_IMPLEMENTED');
      if (expected === 'PARSED') {
        assert.ok(observation.nodes.length > 2);
        const [node] = observation.nodes;
        assert.equal(node[0], -1);
        assert.ok(node[2] <= bound.source.length);
      }
      if (language === 'julia' && expected === 'PARSED') {
        const node = observation.nodes.find(row => row[3] === 'function_definition');
        assert.equal(node[1], Buffer.byteLength('# λ\n'));
      }
    }
  });
}

if (!replay) test('grammar evidence refuses invalid assets, sample paths and oversized ASTs', async () => {
  const adapter = await parser('julia', 'julia');
  const sample = {path: 'main.jl', revisionSha256, source: Buffer.from('x = 1\n')};
  assert.throws(() => adapter.bind({...sample, path: '../main.jl'}), /immutable/);
  assert.throws(() => adapter.bind({...sample, source: Buffer.from([0xff])}), /UTF-8/i);
  const observation = await adapter.observe({
    ...sample, source: Buffer.from('x = 1\n'.repeat(1600)),
  });
  assert.equal(observation.status, 'INCONCLUSIVE');
  assert.equal(adapter.canonicalize(observation, {...sample, source: Buffer.from('x = 1\n'.repeat(1600))}), null);
  const broken = sampleAssuranceAdapter('grammar-syntax:julia', {
    binary: join(root, 'grammar-worker'), binarySha256: '0'.repeat(64),
    grammar: join(root, 'grammars', 'libtree_sitter_julia.so'), grammarSha256: '0'.repeat(64),
  });
  await assert.rejects(broken.observe(sample), /digest mismatch/);
});

if (replay) test('separate OS accounts reproduce native syntax and supply durable chunk boundaries', async t => {
  assert.equal(process.getuid(), 0);
  const work = await mkdtemp(join(tmpdir(), 'testlab-grammar-review-'));
  t.after(() => rm(work, {recursive: true, force: true}));
  await chmod(work, 0o755);
  const identities = {controllerUid: 21000, workerUid: 21001, reviewerUid: 21002};
  const workerDirectory = join(work, 'worker');
  const reviewerDirectory = join(work, 'reviewer');
  const bundleRoot = join(work, 'bundles');
  const roles = [
    {directory: workerDirectory, uid: identities.workerUid, key: generateKeyPairSync('ed25519')},
    {directory: reviewerDirectory, uid: identities.reviewerUid, key: generateKeyPairSync('ed25519')},
  ];
  for (const role of roles) {
    await mkdir(role.directory, {mode: 0o700});
    await chown(role.directory, role.uid, role.uid);
    role.privateKey = join(role.directory, 'private.pem');
    await writeFile(role.privateKey, role.key.privateKey.export({type: 'pkcs8', format: 'pem'}), {mode: 0o600});
    await chown(role.privateKey, role.uid, role.uid);
    role.keyId = sampleKeyId(role.key.publicKey);
  }
  const [worker, reviewer] = roles;
  const workerPublicKey = join(work, 'worker.pub');
  await writeFile(workerPublicKey, worker.key.publicKey.export({type: 'spki', format: 'pem'}), {mode: 0o644});
  for (const [language, symbol, path, positive, negative] of fixtures.filter(([id]) => ['julia', 'solidity', 'vyper'].includes(id))) {
    const adapterId = 'grammar-syntax:' + language;
    const adapterOptions = await toolchainOptions(symbol);
    const adapter = sampleAssuranceAdapter(adapterId, adapterOptions);
    const common = {...identities, adapter: adapterId, adapterOptions, workerKeyId: worker.keyId};
    const configs = [
      {...common, workerPrivateKey: worker.privateKey},
      {...common, workerPublicKey, reviewerPrivateKey: reviewer.privateKey, reviewerKeyId: reviewer.keyId},
    ];
    const paths = await Promise.all(roles.map(async (role, index) => {
      const config = join(role.directory, language + '.json');
      await writeFile(config, JSON.stringify(configs[index]), {mode: 0o600});
      await chown(config, role.uid, role.uid);
      return config;
    }));
    const cases = [[positive, 'PASSED'], [negative, 'FAILED']];
    if (language === 'vyper') cases.push([
      '@external\ndef pick(x: bool) -> uint256:\n    if x:\n        return 1\n    return 0\n', 'PASSED',
    ]);
    if (language === 'solidity') cases.push([
      'contract C { function f(bool x) external { if (x) return; else revert(); return; } }\n', 'PASSED',
    ]);
    for (const [source, status] of cases) {
      const sample = {path, revisionSha256, source: Buffer.from(source)};
      const runtime = await createIsolatedSampleRuntime({
        adapter, sample, identities, workerConfig: paths[0], reviewerConfig: paths[1],
        workerPublicKey: worker.key.publicKey, reviewerPublicKey: reviewer.key.publicKey,
        workerDirectory, reviewerDirectory, bundleRoot,
      });
      const [profile] = runtime.profiles;
      const runId = randomUUID();
      const expected = {runId, profileId: profile.id, definitionSha256: profile.definitionSha256, revisionSha256};
      const observation = await profile.execute(expected);
      assert.equal(observation.status, status);
      assert.equal(await profile.verify(observation, expected), true, runtime.lastRoleError()?.message);
      const evidence = await runtime.readBundle(runId);
      assert.equal(evidence.decision.body.identitySeparation, 'OS_ACCOUNT');
      assert.equal(evidence.decision.body.productionReady, false);
      assert.deepEqual(evidence.independentReport, evidence.report);
      assert.equal(await runtime.verifyStored({...observation, reportSha256: '0'.repeat(64)}, expected), false);
      const reviewed = {runtime, observation, expected, source: sample.source};
      if (status === 'FAILED') {
        await assert.rejects(createReviewedNativeGrammarEvidence(reviewed), /Reviewed native grammar/);
        await assert.rejects(createReviewedVyperFlow(reviewed), /Reviewed native grammar/);
        await assert.rejects(createReviewedSolidityFlow(reviewed), /Reviewed native grammar/);
        continue;
      }
      await assert.rejects(createReviewedNativeGrammarEvidence({
        ...reviewed, source: Buffer.concat([sample.source, Buffer.from(' ')]),
      }), /Reviewed native grammar/);
      if (language === 'vyper') {
        const flow = await createReviewedVyperFlow(reviewed);
        const {nodes, successors} = flow.parserEvidence;
        if (source === positive) {
          assert.deepEqual(nodes.map(n => n.kind), ['FunctionDef', 'Return']);
          assert.deepEqual(successors.map(e => e.edge), ['ENTRY', 'RETURN']);
        } else {
          assert.deepEqual(nodes.map(n => n.kind), ['FunctionDef', 'If', 'Return', 'Return']);
          assert.deepEqual(successors.map(e => e.edge), ['ENTRY', 'THEN', 'ELSE', 'RETURN', 'RETURN']);
          assert.equal(successors[1].to, nodes[2].id);
          assert.equal(successors[2].to, nodes[3].id);
        }
        const parserEvidence = flow.parserEvidence;
        const parserEvidenceSha256 = createHash('sha256').update(JSON.stringify(parserEvidence)).digest('hex');
        assert.equal((await flow.verifyParserEvidence({parserEvidence, parserEvidenceSha256})).accepted, true);
        await assert.rejects(createReviewedSolidityFlow(reviewed), /Unsupported reviewed Solidity/);
      } else if (language === 'solidity') {
        const flow = await createReviewedSolidityFlow(reviewed);
        const {nodes, successors} = flow.parserEvidence;
        if (source === positive) {
          assert.deepEqual(nodes.map(node => node.kind), ['function_definition', 'return_statement']);
          assert.deepEqual(successors.map(edge => edge.edge), ['ENTRY', 'RETURN']);
        } else {
          assert.deepEqual(nodes.map(node => node.kind), [
            'function_definition', 'if_statement', 'return_statement', 'revert_statement', 'return_statement',
          ]);
          assert.deepEqual(successors.map(edge => edge.edge), ['ENTRY', 'THEN', 'ELSE', 'RETURN', 'REVERT', 'RETURN']);
          assert.equal(successors[1].to, nodes[2].id);
          assert.equal(successors[2].to, nodes[3].id);
          assert.equal(successors[3].to, null);
          assert.equal(successors[4].to, null);
        }
        assert.equal(flow.parserEvidence.reachability, 'NOT_DECIDED');
        assert.equal(flow.parserEvidence.executed, false);
        const parserEvidence = flow.parserEvidence;
        const parserEvidenceSha256 = createHash('sha256').update(JSON.stringify(parserEvidence)).digest('hex');
        assert.equal((await flow.verifyParserEvidence({parserEvidence, parserEvidenceSha256})).accepted, true);
        await assert.rejects(createReviewedVyperFlow(reviewed), /Unsupported reviewed Vyper/);
      } else {
        await assert.rejects(createReviewedVyperFlow(reviewed), /Unsupported reviewed Vyper/);
        await assert.rejects(createReviewedSolidityFlow(reviewed), /Unsupported reviewed Solidity/);
      }
      if (source !== positive) continue;
      const input = join(work, language + '-source');
      await writeFile(input, sample.source);
      const store = new HcieSourceStore(join(work, 'objects'));
      const entry = {...await store.capture(input), path, status: 'INDEXED'};
      const checkCapacity = async () => true;
      const policy = createReviewedGrammarPolicy({
        policySha256: profile.definitionSha256, revisionSha256, tenantId: 'qualification', store,
        lookup: () => ({runtime, observation, expected}),
      });
      const resolve = () => policy.resolve({entry, revisionSha256, checkCapacity});
      const grammar = await resolve();
      assert.ok(grammar.parserEvidence.topLevelNodes.length);
      const chunkPath = join(work, language + '-chunks.sqlite');
      let chunks = new HcieChunkStore(chunkPath, {revisionSha256});
      try {
        const options = {store, entry, maxChunkBytes: 64, checkCapacity, ...grammar};
        const first = await chunks.index(options);
        assert.ok(first.grammarBoundaryChunks);
        assert.equal(first.bytes, sample.source.length);
        assert.equal(first.analysisComplete, false);
        assert.equal(first.testingComplete, false);
        chunks.close();
        chunks = new HcieChunkStore(chunkPath, {revisionSha256});
        const restored = await chunks.index({...options, ...await resolve()});
        assert.equal(restored.chunkManifestSha256, first.chunkManifestSha256);
        const page = chunks.page({path});
        assert.equal(page.entries[0].grammarSha256, evidence.report.toolchainSha256);
        assert.equal(page.entries[0].parserReviewerId, reviewer.keyId);
        const changed = structuredClone(grammar.parserEvidence);
        changed.topLevelNodes[0].kind = 'changed';
        await assert.rejects(chunks.index({...options, parserEvidence: changed}), /Independent parser evidence review rejected/);
      } finally {
        chunks.close();
      }

    }
  }
});
