import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createSemanticEvidenceBundle,verifySemanticEvidenceBundle} from '../src/semantic-evidence.js';

const hash=char=>char.repeat(64);
function fixture(overrides={}){
 const sourceFiles=[
  {path:'src/a.ts',sourceSha256:hash('a'),bytes:40,language:'typescript',languageVersion:'UNKNOWN',frameworks:[],parseStatus:'PARSED',
   toolchain:{analyzerId:'ts-parser',analyzerVersion:'5.9.3',analyzerSha256:hash('b'),grammarId:'typescript-grammar',grammarVersion:'0.23.2',grammarSha256:hash('c')}},
  {path:'src/b.ts',sourceSha256:hash('d'),bytes:32,language:'typescript',languageVersion:'UNKNOWN',frameworks:['node'],parseStatus:'PARTIAL',
   toolchain:{analyzerId:'ts-parser',analyzerVersion:'5.9.3',analyzerSha256:hash('b'),grammarId:'typescript-grammar',grammarVersion:'0.23.2',grammarSha256:hash('c')}}
 ];
 const symbols=[{symbolId:'sym:a:1',name:'build',kind:'function',path:'src/a.ts',sourceSha256:hash('a'),startByte:0,endByte:12,startLine:1,endLine:1,scopeId:null,exported:true}];
 const references=[{referenceId:'ref:b:1',name:'build',kind:'CALL',path:'src/b.ts',sourceSha256:hash('d'),startByte:0,endByte:5,startLine:1,endLine:1,resolution:'RESOLVED',targetSymbolIds:['sym:a:1']}];
 const dependencies=[{fromPath:'src/b.ts',toPath:'src/a.ts',kind:'IMPORT',status:'RESOLVED_INTERNAL'}];
 return {tenantId:'tenant-a',runId:'run-1',revisionSha256:hash('e'),inventoryDigest:hash('f'),policySha256:hash('1'),sourceFiles,symbols,references,dependencies,completedCapabilities:['AST','SYMBOLS','REFERENCES','IMPORTS'],...overrides};
}

test('creates a revision, tenant, policy and toolchain-bound semantic index with honest coverage',()=>{
 const bundle=createSemanticEvidenceBundle(fixture());
 assert.equal(bundle.evidenceType,'TESTLAB_SOURCE_SEMANTIC_INDEX');
 assert.deepEqual(bundle.coverage,{inventoriedFiles:2,parsedFiles:1,partialFiles:1,failedFiles:0,unsupportedFiles:0,symbols:1,references:1,unresolvedReferences:0,ambiguousReferences:0,dependencies:1,unresolvedDependencies:0,externalDependencies:0});
 assert.equal(bundle.bundleSha256.length,64);
 assert.equal(verifySemanticEvidenceBundle(bundle),true);
 assert.equal(bundle.limitations.includes('PARSER_OUTPUT_IS_NOT_PROOF_OF_SEMANTIC_CORRECTNESS'),true);
});

test('canonical digest is independent of input ordering',()=>{
 const input=fixture();
 const first=createSemanticEvidenceBundle(input);
 const second=createSemanticEvidenceBundle({...input,sourceFiles:[...input.sourceFiles].reverse(),symbols:[...input.symbols].reverse(),references:[...input.references].reverse(),dependencies:[...input.dependencies].reverse(),completedCapabilities:[...input.completedCapabilities].reverse()});
 assert.equal(first.bundleSha256,second.bundleSha256);
});

test('retains unresolved and ambiguous references instead of guessing',()=>{
 const input=fixture();
 input.references=[
  {...input.references[0],resolution:'UNRESOLVED',targetSymbolIds:[],unresolvedReason:'Dynamic dispatch cannot be resolved'},
  {...input.references[0],referenceId:'ref:b:2',resolution:'AMBIGUOUS',targetSymbolIds:['sym:a:1','sym:a:2']}
 ];
 input.symbols.push({...input.symbols[0],symbolId:'sym:a:2',name:'build',startByte:13,endByte:20});
 const bundle=createSemanticEvidenceBundle(input);
 assert.equal(bundle.coverage.unresolvedReferences,1);
 assert.equal(bundle.coverage.ambiguousReferences,1);
});

test('rejects path traversal, source hash mismatch, invalid ranges and missing grammar identity',()=>{
 const input=fixture();input.sourceFiles[0].path='../outside.ts';
 assert.throws(()=>createSemanticEvidenceBundle(input),/source inventory/);
 const changed=fixture();changed.symbols[0].sourceSha256=hash('9');
 assert.throws(()=>createSemanticEvidenceBundle(changed),/symbol record/);
 const range=fixture();range.references[0].endByte=1000;
 assert.throws(()=>createSemanticEvidenceBundle(range),/reference source range/);
 const grammar=fixture();grammar.sourceFiles[0].toolchain.grammarSha256='missing';
 assert.throws(()=>createSemanticEvidenceBundle(grammar),/analyzer and grammar identity/);
});

test('rejects contradictory reference targets and dependency resolutions',()=>{
 const reference=fixture();reference.references[0].resolution='UNRESOLVED';
 assert.throws(()=>createSemanticEvidenceBundle(reference),/Reference resolution contradicts/);
 const dependency=fixture();dependency.dependencies[0].status='RESOLVED_INTERNAL';dependency.dependencies[0].toPath='not-in-inventory.ts';
 assert.throws(()=>createSemanticEvidenceBundle(dependency),/Dependency resolution contradicts/);
});

test('rejects unresolved symbol scopes and duplicate dependency edges',()=>{
 const scope=fixture();scope.symbols[0].scopeId='missing-parent';
 assert.throws(()=>createSemanticEvidenceBundle(scope),/scope references an unknown symbol/);
 const duplicate=fixture();duplicate.dependencies.push({...duplicate.dependencies[0]});
 assert.throws(()=>createSemanticEvidenceBundle(duplicate),/Duplicate semantic dependency edge/);
});

test('unsupported files cannot claim a parser toolchain and remain in the denominator',()=>{
 const input=fixture();
 input.sourceFiles.push({path:'generated/custom.dsl',sourceSha256:hash('2'),bytes:10,language:'custom-dsl',languageVersion:'UNKNOWN',frameworks:[],parseStatus:'UNSUPPORTED',toolchain:null});
 const bundle=createSemanticEvidenceBundle(input);
 assert.equal(bundle.coverage.inventoriedFiles,3);
 assert.equal(bundle.coverage.unsupportedFiles,1);
 assert.equal(bundle.coverage.parsedFiles,1);
});

test('rejects unknown capabilities and tampered bundles',()=>{
 assert.throws(()=>createSemanticEvidenceBundle(fixture({completedCapabilities:['MAGIC']})),/Unknown or duplicate/);
 const bundle=createSemanticEvidenceBundle(fixture());
 assert.equal(verifySemanticEvidenceBundle({...bundle,coverage:{...bundle.coverage,parsedFiles:999}}),false);
});
