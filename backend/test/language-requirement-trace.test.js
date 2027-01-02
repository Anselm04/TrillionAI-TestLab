import {fixedSemanticFixtureIds} from '../src/fixed-semantic-fixtures.js';
import assert from 'node:assert/strict';
import test from 'node:test';
import {lstat} from 'node:fs/promises';
import auditInventory from '../../docs/source-audit-inventory.json' with {type: 'json'};
import {listLanguageCatalog} from '../src/language-intelligence.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';

test('every registered language traces all 50 authoritative requirements without claiming release', () => {
  const matrix = languageRequirementTrace();
  assert.deepEqual(matrix.languages.map(language => language.id), listLanguageCatalog().map(language => language.id));
  assert.equal(matrix.requirements.length, 50);
  assert.equal(matrix.requirements[0].id, 'LANG-01');
  assert.equal(matrix.requirements.at(-1).id, 'LANG-50');
  assert.equal(matrix.productionReady, false);
  for (const language of matrix.languages) {
    assert.deepEqual(language.requirements.map(requirement => requirement.id), matrix.requirements.map(requirement => requirement.id));
    assert.equal(language.customerRunStatus, 'NOT_EXECUTED');
    assert.ok(language.requirements.every(row => Array.isArray(row.evidence) && row.scope));
  }
});

test('fixture qualification stays evidence for a scoped observation', () => {
  const [python] = languageRequirementTrace({languageId: 'python'}).languages;
  const query = id => python.requirements.find(row => row.id === id);
  assert.equal(query('LANG-02').status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(query('LANG-02').evidence[0].qualification, 'FIXTURE_QUALIFIED');
  assert.equal(query('LANG-21').status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(query('LANG-21').evidence[0].profileId, 'python-semantic-replay');
  assert.equal(query('LANG-21').evidence[0].evidence.independentQualification, 'NOT_QUALIFIED');
  assert.equal(query('LANG-39').status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(query('LANG-39').evidence[0].evidence.runId, '50887674871');
  assert.equal(query('LANG-50').status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(query('LANG-50').evidence[0].evidence.independentQualification, 'NOT_QUALIFIED');
});

test('serialized language traces preserve the registered classification', () => {
  const {languages} = JSON.parse(JSON.stringify(languageRequirementTrace()));
  assert.deepEqual(
    languages.map(({id, family}) => ({id, family})),
    listLanguageCatalog().map(({id, kind}) => ({id, family: kind})),
  );
});

test('native execution and binary validation map only to their registered language evidence', () => {
  const row = (languageId, id) => languageRequirementTrace({languageId}).languages[0]
    .requirements.find(requirement => requirement.id === id);
  assert.deepEqual(row('javascript', 'LANG-04').evidence.map(({profileId}) => profileId), [
    'node.builtin-test', 'qemu-node',
  ]);
  assert.equal(row('python', 'LANG-04').evidence[0].profileId, 'python-runtime-fixture');
  assert.equal(row('webassembly', 'LANG-26').evidence[0].profileId, 'webassembly-core-module-validation');
  assert.equal(row('webassembly', 'LANG-26').status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(row('webassembly', 'LANG-04').status, 'PARTIALLY_IMPLEMENTED');
  assert.ok(row('webassembly', 'LANG-04').evidence.some(item=>item.profileId==='registered-engine-runtime'));
  assert.equal(languageRequirementTrace({languageId:'webassembly'}).languages[0].customerRunStatus,'NOT_EXECUTED');
  assert.equal(row('dart', 'LANG-26').status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(row('dart', 'LANG-26').evidence.find(e=>e.profileId==='registered-fixed-dart-aot-provenance').evidence.independentQualification,'NOT_QUALIFIED');
});

test('missing registered parser and unreconciled evidence remain distinct', () => {
  const [dart] = languageRequirementTrace({languageId: 'dart'}).languages;
  assert.equal(dart.requirements[1].status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(dart.requirements[1].evidence[0].profileId, 'dart-bounded-subset-syntax');
  assert.equal(dart.requirements[2].status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(dart.requirements[6].status, 'PARTIALLY_IMPLEMENTED');
  const [zig] = languageRequirementTrace({languageId: 'zig'}).languages;
  assert.equal(zig.requirements[1].status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(zig.requirements[1].evidence[0].profileId, 'zig-bounded-subset-syntax');
  assert.equal(zig.requirements[2].status, 'PARTIALLY_IMPLEMENTED');
  const [ada] = languageRequirementTrace({languageId: 'ada'}).languages;
  assert.equal(ada.requirements[1].status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(ada.requirements[1].evidence[0].profileId, 'ada-bounded-subset-syntax');
  assert.equal(ada.requirements[2].status, 'PARTIALLY_IMPLEMENTED');
  const [assembly] = languageRequirementTrace({languageId: 'assembly'}).languages;
  assert.equal(assembly.requirements[1].status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(assembly.requirements[1].evidence[0].profileId, 'assembly-bounded-subset-syntax');
  assert.equal(assembly.requirements[2].status, 'PARTIALLY_IMPLEMENTED');
  const [kotlin] = languageRequirementTrace({languageId: 'kotlin'}).languages;
  assert.equal(kotlin.requirements[1].status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(kotlin.requirements[1].evidence[0].profileId, 'kotlin-bounded-subset-syntax');
  assert.equal(kotlin.requirements[2].status, 'PARTIALLY_IMPLEMENTED');
  const [csharp] = languageRequirementTrace({languageId: 'csharp'}).languages;
  assert.equal(csharp.requirements[1].status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(csharp.requirements[1].evidence[0].profileId, 'csharp-bounded-subset-syntax');
  assert.equal(csharp.requirements[2].status, 'PARTIALLY_IMPLEMENTED');
  const [scala] = languageRequirementTrace({languageId: 'scala'}).languages;
  assert.equal(scala.requirements[1].status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(scala.requirements[1].evidence[0].profileId, 'scala-bounded-subset-syntax');
  assert.equal(scala.requirements[2].status, 'PARTIALLY_IMPLEMENTED');
  assert.deepEqual(scala.requirements.find(row => row.id === 'LANG-05').evidence.map(item => item.profileId), [
    'scala-bounded-submitted-types', 'registered-managed-runtime', 'registered-independent-static-corpus',
  ]);
  assert.deepEqual(scala.requirements.find(row => row.id === 'LANG-06').evidence.map(item => item.profileId), [
    'scala-bounded-submitted-bindings', 'scala-bounded-submitted-calls',
  ]);
  assert.deepEqual(scala.requirements.find(row => row.id === 'LANG-07').evidence.map(item => item.profileId), [
    'scala-bounded-subset-control-flow', 'scala-bounded-subset-syntactic-data-flow',
  ]);
  assert.deepEqual(scala.requirements.find(row => row.id === 'LANG-08').evidence.map(item => item.profileId), [
    'scala-bounded-subset-dependencies',
  ]);
  for (const languageId of ['swift', 'terraform', 'systemverilog', 'vyper']) {
    const [language] = languageRequirementTrace({languageId}).languages;
    assert.equal(language.requirements[1].status, 'PARTIALLY_IMPLEMENTED');
    assert.equal(language.requirements[1].evidence[0].profileId, 'grammar-syntax:' + languageId);
    assert.equal(language.requirements[2].status, 'PARTIALLY_IMPLEMENTED');
    assert.equal(language.requirements.find(row => row.id === 'LANG-05').status, 'PARTIALLY_IMPLEMENTED');
  }
  assert.throws(() => languageRequirementTrace({languageId: 'unknown'}), /Unregistered language/);
  dart.requirements[1].scope = 'modified';
  assert.notEqual(languageRequirementTrace({languageId: 'dart'}).languages[0].requirements[1].scope, 'modified');
});

test('matrix accounting preserves all cells and does not count partial evidence as completion', () => {
  const matrix = languageRequirementTrace();
  const {summary} = matrix;
  assert.equal(summary.total, 2350);
  assert.equal(Object.values(summary.counts).reduce((a, b) => a + b, 0), 2350);
  for (const [status, count] of Object.entries(summary.counts)) {
    assert.equal(count, matrix.languages.flatMap(language => language.requirements)
      .filter(row => row.status === status).length);
  }
  assert.ok(summary.counts.UNASSESSED > 0);
  assert.equal(summary.counts.NOT_IMPLEMENTED, 0);
  assert.equal(summary.counts.EXTERNALLY_BLOCKED, 0);
  assert.equal(summary.counts.NOT_APPLICABLE, 0);
  assert.equal(summary.counts.IMPLEMENTED_UNVERIFIED, 0);
  assert.equal(summary.counts.FULLY_IMPLEMENTED_VERIFIED, 0);
  assert.equal(matrix.productionReady, false);
  assert.equal(summary.applicable, 2350 - summary.counts.NOT_APPLICABLE);
  assert.deepEqual(summary.assessed, {numerator: 2350 - summary.counts.UNASSESSED, denominator: 2350});
  assert.deepEqual(summary.implemented, {
    numerator: summary.counts.IMPLEMENTED_UNVERIFIED,
    denominator: summary.applicable,
  });
  assert.ok(summary.counts.PARTIALLY_IMPLEMENTED > 0);
  assert.deepEqual(summary.verified, {numerator: 0, denominator: summary.applicable});
  const scoped = languageRequirementTrace({languageId: 'scala'}).summary;
  assert.equal(scoped.total, 50);
  assert.equal(scoped.verified.numerator, 0);
  assert.equal(scoped.verified.denominator, scoped.applicable);
});

test('reviewed Vyper successors contribute only partial structural evidence', () => {
  const [language] = languageRequirementTrace({languageId: 'vyper'}).languages;
  const flow = language.requirements.find(row => row.id === 'LANG-07');
  assert.equal(flow.status, 'PARTIALLY_IMPLEMENTED');
  assert.deepEqual(flow.evidence.map(item => item.profileId), [
    'vyper-reviewed-statement-flow', 'vyper-bounded-subset-syntactic-data-flow',
  ]);
  assert.equal(flow.evidence[0].evidence.independentQualification, 'NOT_QUALIFIED');
});

async function requireEvidenceFiles(languages) {
  const paths = new Set();
  const add = (path, category, label) => {
    assert.equal(typeof path, 'string', label);
    assert.match(path, category, label);
    assert.ok(!path.split('/').some(segment => !segment || segment === '.' || segment === '..'), label);
    paths.add(path);
  };
  for (const language of languages) {
    const grammar = language.requirements.find(row => row.id === 'LANG-02');
    assert.ok(grammar.evidence.length, language.id);
    for (const row of language.requirements) {
      const label = language.id + ' ' + row.id;
      if (row.status === 'PARTIALLY_IMPLEMENTED' || row.status === 'IMPLEMENTED_UNVERIFIED') assert.ok(row.evidence.length, label);
      for (const profile of row.evidence) {
        assert.ok(row.status === 'PARTIALLY_IMPLEMENTED' || row.status === 'IMPLEMENTED_UNVERIFIED', label);
        add(profile.implementation, /^backend\/(src|tools)\/[a-zA-Z0-9_./-]+$/, label + ' implementation');
        const fixtures = profile.fixture !== undefined ? [profile.fixture] : profile.evidence?.fixtures;
        assert.ok(Array.isArray(fixtures) && fixtures.length, label + ' fixtures');
        for (const fixture of fixtures) add(fixture, /^backend\/(test|tools)\/[a-zA-Z0-9_./-]+$/, label + ' fixture');
      }
    }
  }
  await Promise.all([...paths].map(async path => {
    const file = await lstat(new URL('../../' + path, import.meta.url));
    assert.ok(file.isFile() && file.size > 0, path);
  }));
}

test('every partial row links to real source and fixtures, including all registered parsers', async () => {
  const trace = languageRequirementTrace();
  await requireEvidenceFiles(trace.languages);
  const rows = auditInventory.requirements.filter(row => row.id.startsWith('LANG-'));
  assert.deepEqual(trace.requirements, rows.map(({id, requirement, source}) => ({id, requirement, source})));
  // The audit's trackedFiles list is a historical snapshot. Verify the files
  // cited by its source review on this revision, including later additions.
  const paths = new Set();
  for (const {source, sourceReview} of rows) {
    paths.add(source);
    assert.ok(sourceReview.implementationPaths.length && sourceReview.fixturePaths.length);
    for (const path of [...sourceReview.implementationPaths, ...sourceReview.fixturePaths]) paths.add(path);
  }
  await Promise.all([...paths].map(async path => {
    const file = await lstat(new URL('../../' + path, import.meta.url));
    assert.ok(file.isFile() && file.size > 0, path);
  }));
});

test('missing or broken implementation and fixture references fail the trace guard', async () => {
  const {languages} = languageRequirementTrace({languageId: 'typescript'});
  const flow = languages[0].requirements.find(row => row.id === 'LANG-07');
  const profile = flow.evidence.at(-1);
  assert.equal(profile.implementation, 'backend/src/typescript-syntactic-dataflow.js');
  profile.implementation = 'backend/src/nonexistent-profile.js';
  await assert.rejects(requireEvidenceFiles(languages), {code: 'ENOENT'});
  delete profile.implementation;
  await assert.rejects(requireEvidenceFiles(languages), /implementation/);
  profile.implementation = 'backend/src/typescript-syntactic-dataflow.js';
  profile.evidence.fixtures = ['backend/test/nonexistent-fixture.test.js'];
  await assert.rejects(requireEvidenceFiles(languages), {code: 'ENOENT'});
  profile.evidence.fixtures = [];
  await assert.rejects(requireEvidenceFiles(languages), /fixtures/);
  flow.evidence = [];
  await assert.rejects(requireEvidenceFiles(languages), /typescript LANG-07/);
});

test('shared evidence remains limited to the languages and observations exercised', () => {
  const {languages} = languageRequirementTrace();
  const enrolled = (id, profileId) => languages.filter(language =>
    language.requirements.find(row => row.id === id).evidence.some(profile => profile.profileId === profileId))
    .map(item => item.id).sort();
  assert.deepEqual(enrolled('LANG-22', 'submitted-dependency-impact'),
    ['css', 'go', 'html', 'javascript', 'protobuf', 'python', 'typescript']);
  assert.deepEqual(enrolled('LANG-09', 'submitted-mixed-program'), ['javascript', 'typescript']);
  assert.deepEqual(enrolled('LANG-04', 'native-compiler-observation'), ['c', 'cpp', 'java', 'rust']);
  assert.deepEqual(enrolled('LANG-04', 'script-interpreter-observation'), ['lua', 'php', 'ruby']);
  assert.deepEqual(enrolled('LANG-49', 'submitted-proto3'), ['protobuf']);
  assert.deepEqual(enrolled('LANG-49', 'submitted-mixed-program'), []);
  const native = languages.filter(language => enrolled('LANG-19', 'grammar-syntax:' + language.id).includes(language.id));
  assert.equal(native.length, 20);
  for(const language of native){const row=language.requirements.find(row=>row.id==='LANG-20');assert.equal(row.status,fixedSemanticFixtureIds.includes(language.id)?'PARTIALLY_IMPLEMENTED':'NOT_IMPLEMENTED');}
  assert.deepEqual(enrolled('LANG-20','governed-fixed-semantic-review'),[...fixedSemanticFixtureIds]);
});

test('shared parser and execution evidence resolve to the implementing component for each observation', () => {
  const {languages} = languageRequirementTrace();
  function implementations(language, id) {
    return languages.find(item => item.id === language).requirements.find(row => row.id === id)
      .evidence.map(profile => profile.implementation);
  }
  assert.deepEqual(implementations('javascript', 'LANG-16'), ['backend/src/core.js', 'backend/src/vm-node-runner.js', 'backend/src/wasm-host-contract.js','backend/src/fixed-integer-pipeline-runtime.js','backend/src/fixed-native-deadline.js','backend/src/fixed-native-runtime-protocol.js','backend/src/fixed-native-concurrency.js','backend/src/fixed-v8-jit-translation.js','backend/src/fixed-native-numerical-contract.js','backend/src/fixed-cross-language-information-flow.js','backend/src/fixed-dependency-simulation.js']);
  assert.deepEqual(implementations('go', 'LANG-21'), ['backend/src/go-semantic-evidence.js']);
  assert.deepEqual(implementations('python', 'LANG-21'), ['backend/src/python-semantic-replay.js', 'backend/src/python-import-review.js', 'backend/src/native-cross-runtime-abi.js']);
  assert.deepEqual(implementations('go', 'LANG-05'), ['backend/tools/go-syntax/submitted_types.go','backend/src/independent-static-corpus.js']);
  assert.deepEqual(implementations('python', 'LANG-06'),
    ['backend/tools/python-lexical-scopes.py', 'backend/tools/python-same-scope-loads.py', 'backend/src/python-import-review.js']);
  assert.deepEqual(implementations('python', 'LANG-08'),
    ['backend/src/python-submitted-imports.js', 'backend/src/python-import-review.js']);
  assert.deepEqual(implementations('python', 'LANG-39'), ['backend/src/vm-python-ast-runner.js','backend/src/python-runtime-reviewed-profile.js','backend/src/python-runtime-reviewed-profile.js']);
  assert.deepEqual(implementations('vyper', 'LANG-07'), [
    'backend/src/reviewed-native-grammar-evidence.js', 'backend/src/grammar-bounded-subset.js',
  ]);
  assert.deepEqual(implementations('sql', 'LANG-05'), ['backend/src/query-schema-validation.js','backend/src/query-schema-validation.js','backend/src/independent-static-corpus.js']);
  assert.deepEqual(implementations('graphql', 'LANG-05'), ['backend/src/query-schema-validation.js','backend/src/query-schema-validation.js','backend/src/independent-static-corpus.js']);
});

test('native object and Go build receipts remain scoped to exercised languages and partial evidence', () => {
  const matrix = languageRequirementTrace();
  const row = (language, id) => matrix.languages.find(item => item.id === language)
    .requirements.find(item => item.id === id);
  for (const language of ['c', 'cpp']) for (const id of ['LANG-26', 'LANG-27', 'LANG-28', 'LANG-38']) {
    const recorded = row(language, id);
    assert.equal(recorded.status, 'PARTIALLY_IMPLEMENTED');
    assert.equal(recorded.evidence[0].implementation, 'backend/src/native-object-replay.js');
    assert.equal(recorded.evidence[0].evidence.independentQualification, 'NOT_QUALIFIED');
  }
  for (const id of ['LANG-27', 'LANG-28', 'LANG-38']) {
    assert.equal(row('go', id).status, 'PARTIALLY_IMPLEMENTED');
    assert.equal(row('go', id).evidence[0].implementation, 'backend/src/reproducible-build-evidence.js');
  }
  for (const id of ['LANG-26', 'LANG-27', 'LANG-28', 'LANG-38']) {
    const rust=row('rust',id);
    assert.equal(rust.status,'PARTIALLY_IMPLEMENTED');
    if(id==='LANG-38')assert.ok(rust.evidence.some(e=>e.profileId==='registered-finite-source-solver-authority'));
    if(id!=='LANG-38')assert.equal(rust.evidence.find(e=>e.profileId==='registered-fixed-rust-object-provenance').evidence.independentQualification,'NOT_QUALIFIED');
    assert.equal(row('typescript', id).status,'PARTIALLY_IMPLEMENTED');
    if(id!=='LANG-38')assert.equal(row('typescript',id).evidence.find(e=>e.profileId==='registered-fixed-v8-cache-provenance').evidence.independentQualification,'NOT_QUALIFIED');
    if(id==='LANG-38')assert.ok(row('typescript',id).evidence.some(e=>e.profileId==='registered-finite-source-solver-authority'));
  }
  assert.equal(matrix.summary.verified.numerator, 0);
  assert.equal(matrix.productionReady, false);
});

test('fixed C/C++ interface evidence is partial and does not claim runtime ABI or other languages', () => {
  const matrix = languageRequirementTrace();
  for (const language of matrix.languages) for (const id of ['LANG-09','LANG-49']) {
    const row = language.requirements.find(item=>item.id===id);
    const evidence = row.evidence.find(item=>item.profileId==='registered-native-interface-link');
    if (['c','cpp'].includes(language.id)) {
      assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
      assert.equal(evidence.implementation,'backend/src/native-object-replay.js');
      assert.ok(evidence.evidence.fixtures.includes('backend/test/native-interface-link.test.js'));
      assert.match(row.scope,/runtime/i);
    } else assert.equal(evidence,undefined);
  }
});

test('compiler-resolved C/C++ scalar bindings remain scoped and partial',()=>{
 const matrix=languageRequirementTrace();
 for(const language of ['c','cpp'])for(const id of ['LANG-05','LANG-06']){
  const row=matrix.languages.find(l=>l.id===language).requirements.find(r=>r.id===id);
  assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
  const observed=row.evidence.find(e=>e.profileId==='registered-native-compiler-bindings');
  assert.equal(observed.evidence.independentQualification,'NOT_QUALIFIED');
  if(id==='LANG-06')assert.ok(row.evidence.some(e=>e.profileId.endsWith('-intra-file-bindings')));
 }
});

test('joined SQL relation evidence augments single-table qualification without claiming closure',()=>{
 const matrix=languageRequirementTrace(),rows=matrix.languages.find(l=>l.id==='sql').requirements;
 for(const id of ['LANG-05','LANG-06']){
  const row=rows.find(r=>r.id===id);
  assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
  assert.ok(row.evidence.some(e=>e.profileId==='sql-declared-joined-select'&&e.qualification==='FIXTURE_QUALIFIED'));
 }
 assert.ok(rows.find(r=>r.id==='LANG-05').evidence.some(e=>e.profileId==='sql-declared-single-table'&&e.qualification==='FIXTURE_QUALIFIED'));
});

test('GraphQL document variable and fragment evidence augments existing field validation',()=>{
 const rows=languageRequirementTrace().languages.find(l=>l.id==='graphql').requirements;
 for(const id of ['LANG-05','LANG-06']){
  const row=rows.find(r=>r.id===id);
  assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
  assert.ok(row.evidence.some(e=>e.profileId==='graphql-declared-read-only-document'&&e.qualification==='FIXTURE_QUALIFIED'));
 }
 assert.ok(rows.find(r=>r.id==='LANG-05').evidence.some(e=>e.profileId==='graphql-declared-sdl'));
});

test('Java compiler attribution supports partial type and symbol evidence alongside existing syntax',()=>{
 const rows=languageRequirementTrace().languages.find(l=>l.id==='java').requirements;
 for(const id of ['LANG-05','LANG-06']){
  const row=rows.find(r=>r.id===id);
  assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
  assert.ok(row.evidence.some(e=>e.profileId==='registered-java-compiler-bindings'&&e.qualification==='FIXTURE_QUALIFIED'));
 }
 assert.ok(rows.find(r=>r.id==='LANG-06').evidence.some(e=>e.profileId.endsWith('-intra-file-bindings')));
});


test('qualified compiler and query fixtures are tied to exact successful jobs without upgrading row status',()=>{
 const fixtures=[
  ['c','registered-native-compiler-bindings','991e1fdb29789aadf85875bb7d2f50b562c55d16','53254594621','systems-language-frontends','164919439592'],
  ['cpp','registered-native-compiler-bindings','991e1fdb29789aadf85875bb7d2f50b562c55d16','53254594621','systems-language-frontends','164919439592'],
  ['sql','sql-declared-joined-select','782bebb72cedcb047feddd9ae0b2dc27777020f0','53255176700','backend-tests','164921284200'],
  ['graphql','graphql-declared-read-only-document','0e0e3555bf7ec6b3035eda4338a40a763b10dbd1','53255967704','backend-tests','164923804331'],
  ['java','registered-java-compiler-bindings','3d8f53b9bdbf579fb62c98507a7e59087b610ce7','53256429410','systems-language-frontends','164925276058'],
 ];
 for(const [languageId,profileId,revision,runId,job,jobId] of fixtures){
   const rows=languageRequirementTrace({languageId}).languages[0].requirements;
   for(const id of ['LANG-05','LANG-06']){
     const row=rows.find(r=>r.id===id), profile=row.evidence.find(p=>p.profileId===profileId);
     assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
     assert.equal(profile.qualification,'FIXTURE_QUALIFIED');
     assert.deepEqual([profile.evidence.revision,profile.evidence.runId,profile.evidence.job,profile.evidence.jobId],[revision,runId,job,jobId]);
     assert.equal(profile.evidence.workflow,'.github/workflows/ci.yml');
     assert.equal(profile.evidence.independentQualification,'NOT_QUALIFIED');
   }
 }
});

test('reconciled existing Go and browser runtime evidence preserves scoped native qualification',()=>{
 const matrix=languageRequirementTrace();
 const get=(language,id)=>matrix.languages.find(l=>l.id===language).requirements.find(r=>r.id===id);
 for(const language of ['html','css'])for(const id of ['LANG-04','LANG-16','LANG-47']){
  const row=get(language,id);assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
  assert.ok(row.evidence.some(e=>e.profileId==='registered-chromium-web-fixture'&&e.qualification==='FIXTURE_QUALIFIED'));
 }
 assert.ok(get('go','LANG-06').evidence.some(e=>e.profileId==='go-1.27.5-submitted-bindings'));
 for(const id of ['LANG-04','LANG-16'])assert.ok(get('go',id).evidence.some(e=>e.profileId==='registered-go-discovery-runtime'));
});

test('Python scalar annotation evidence is bounded and does not mark a customer run complete',()=>{
 const [language]=languageRequirementTrace({languageId:'python'}).languages;
 const cell=language.requirements.find(row=>row.id==='LANG-05');
 assert.equal(cell.status,'PARTIALLY_IMPLEMENTED');
 assert.equal(cell.evidence.find(e=>e.profileId==='python-closed-scalar-annotations').qualification,'FIXTURE_QUALIFIED');
 assert.equal(language.customerRunStatus,'NOT_EXECUTED');
 assert.match(cell.scope,/No annotation evaluation/);
});

test('Solidity compiler AST attribution augments runtime evidence without claiming customer execution',()=>{
 const [language]=languageRequirementTrace({languageId:'solidity'}).languages;
 for(const id of ['LANG-05','LANG-06']){
  const cell=language.requirements.find(row=>row.id===id);
  assert.equal(cell.status,'PARTIALLY_IMPLEMENTED');
  assert.equal(cell.evidence.find(e=>e.profileId==='registered-solidity-ast-types').qualification,'FIXTURE_QUALIFIED');
 }
 assert.equal(language.customerRunStatus,'NOT_EXECUTED');
});

test('Vyper annotated AST evidence augments runtime without claiming customer execution',()=>{
 const [language]=languageRequirementTrace({languageId:'vyper'}).languages;
 for(const id of ['LANG-05','LANG-06']){
  const cell=language.requirements.find(row=>row.id===id);
  assert.equal(cell.status,'PARTIALLY_IMPLEMENTED');
  assert.equal(cell.evidence.find(e=>e.profileId==='registered-vyper-annotated-ast-types').qualification,'FIXTURE_QUALIFIED');
 }
 assert.equal(language.customerRunStatus,'NOT_EXECUTED');
});

test('C# Roslyn closed submitted source evidence augments relevant cells without general qualification',()=>{
 const [language]=languageRequirementTrace({languageId:'csharp'}).languages;
 for(const id of ['LANG-05','LANG-06','LANG-08','LANG-21']){
  const cell=language.requirements.find(row=>row.id===id);
  assert.equal(cell.status,'PARTIALLY_IMPLEMENTED');
  assert.equal(cell.evidence.find(e=>e.profileId==='submitted-csharp-roslyn-closed-semantic').qualification,'FIXTURE_QUALIFIED');
 }
 assert.equal(language.customerRunStatus,'NOT_EXECUTED');
});

test('Dart compiler analysis evidence covers types, direct bindings, edges and ranges only',()=>{
 const [language]=languageRequirementTrace({languageId:'dart'}).languages;
 for(const id of ['LANG-05','LANG-06','LANG-08','LANG-21']){
  const cell=language.requirements.find(row=>row.id===id);
  assert.equal(cell.status,'PARTIALLY_IMPLEMENTED');
  assert.equal(cell.evidence.find(e=>e.profileId==='submitted-dart-native-closed-semantics').qualification,'FIXTURE_QUALIFIED');
 }
 assert.equal(language.customerRunStatus,'NOT_EXECUTED');
});

test('actual closed rustc ownership evidence is scoped to LANG-10 without a universal memory-safety claim',()=>{
 const [language]=languageRequirementTrace({languageId:'rust'}).languages;
 const cell=language.requirements.find(row=>row.id==='LANG-10');
 assert.equal(cell.status,'PARTIALLY_IMPLEMENTED');
 assert.equal(cell.evidence.find(e=>e.profileId==='submitted-rust-closed-ownership').qualification,'PARTIAL');
 assert.equal(language.customerRunStatus,'NOT_EXECUTED');
});

test('C/Rust aggregate ABI evidence is limited to the two native interoperability languages',()=>{
 const matrix=languageRequirementTrace();
 for(const language of matrix.languages){
  for(const id of ['LANG-09','LANG-49']){
   const row=language.requirements.find(r=>r.id===id),profile=row.evidence.find(e=>e.profileId==='registered-rust-c-aggregate-abi');
   assert.equal(Boolean(profile),['c','rust'].includes(language.id));
   if(profile){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(profile.qualification,'PARTIAL');}
  }
 }
});

test('native Python coroutine compiler and symbol-table evidence only advances its scoped concurrency cell',()=>{
  const matrix=languageRequirementTrace();
  for(const language of matrix.languages){
    const row=language.requirements.find(r=>r.id==='LANG-11');
    const profile=row.evidence.find(e=>e.profileId==='submitted-python-coroutine-semantics');
    assert.equal(Boolean(profile),language.id==='python');
    if(profile){
      assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
      assert.equal(profile.qualification,'PARTIAL');
      assert.equal(profile.evidence.independentQualification,'NOT_QUALIFIED');
    }
  }
});

test('native Python security observations advance only scoped Python vulnerability requirements',()=>{
 for(const language of languageRequirementTrace().languages)for(const row of language.requirements){
  const p=row.evidence.find(e=>e.profileId==='submitted-python-native-security-intelligence');
  assert.equal(Boolean(p),language.id==='python'&&row.id==='LANG-13');
  if(p){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(p.qualification,'PARTIAL');}
 }
});

test('custom declarative onboarding is separately reported and does not promote known language cells',()=>{
 const trace=languageRequirementTrace();const onboarding=trace.crossCutting.find(r=>r.requirementId==='LANG-41');
 assert.equal(onboarding.status,'PARTIALLY_IMPLEMENTED');assert.equal(onboarding.independentQualification,'NOT_QUALIFIED');
 assert.equal(trace.languages.length,47);assert.equal(trace.summary.total,2350);
 assert.ok(trace.languages.every(l=>l.requirements.find(r=>r.id==='LANG-41').evidence.every(e=>e.implementation!==onboarding.implementation)));
 assert.equal(languageRequirementTrace({languageId:'javascript'}).crossCutting,undefined);
});

test('bounded native interval interpretation covers only the eighteen supported languages and LANG-33',()=>{
 for(const language of languageRequirementTrace().languages)for(const row of language.requirements){
  const entry=row.evidence.find(e=>e.profileId==='registered-closed-integer-interval-analysis');
  assert.equal(Boolean(entry),['javascript','typescript','python','go','c','cpp','java','csharp','dart','rust','swift','kotlin','scala','zig','fortran','lua','php','ruby'].includes(language.id)&&row.id==='LANG-33');
  if(entry){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(entry.qualification,'PARTIAL');}
 }
});

test('cross-platform native metadata evidence stays scoped to fixed binary fixtures',()=>{
 const m=languageRequirementTrace(),row=(l,id)=>m.languages.find(x=>x.id===l).requirements.find(x=>x.id===id);
 for(const l of ['c','cpp','go'])for(const id of ['LANG-24','LANG-26','LANG-27']){
  const r=row(l,id);assert.equal(r.status,'PARTIALLY_IMPLEMENTED');
  assert.ok(r.evidence.some(x=>x.profileId===(l==='go'?'registered-cross-platform-image':'registered-cross-platform-object')&&x.evidence.independentQualification==='NOT_QUALIFIED'));
 }
 assert.ok(!row('python','LANG-26').evidence.some(x=>x.profileId.startsWith('registered-cross-platform')));
 assert.equal(m.summary.verified.numerator,0);
});
