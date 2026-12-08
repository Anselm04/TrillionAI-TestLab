import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {test} from 'node:test';
import {createSemanticEvidenceBundle,verifySemanticEvidenceBundle} from '../src/semantic-evidence.js';

const hash=char=>char.repeat(64);
function fixture(overrides={}){
 const sourceFiles=[
  {path:'src/a.ts',sourceSha256:hash('a'),bytes:40,language:'typescript',languageVersion:'UNKNOWN',frameworks:[],parseStatus:'PARSED',
   toolchain:{analyzerId:'ts-parser',analyzerVersion:'5.9.3',analyzerSha256:hash('b'),runtimeSha256:hash('9'),grammarId:'typescript-grammar',grammarVersion:'0.23.2',grammarSha256:hash('c')}},
  {path:'src/b.ts',sourceSha256:hash('d'),bytes:32,language:'typescript',languageVersion:'UNKNOWN',frameworks:['node'],parseStatus:'PARTIAL',
   toolchain:{analyzerId:'ts-parser',analyzerVersion:'5.9.3',analyzerSha256:hash('b'),runtimeSha256:hash('9'),grammarId:'typescript-grammar',grammarVersion:'0.23.2',grammarSha256:hash('c')}}
 ];
 const inventoryEntries=sourceFiles.map(file=>({path:file.path,sha256:file.sourceSha256,bytes:file.bytes,status:'INDEXED',reason:null}));
 const revisionSha256=hash('e');
 const inventoryDigest=createHash('sha256').update(revisionSha256+'\n'+inventoryEntries.map(entry=>JSON.stringify(entry)+'\n').join('')).digest('hex');
 const symbols=[{symbolId:'sym:a:1',name:'build',kind:'function',path:'src/a.ts',sourceSha256:hash('a'),startByte:0,endByte:12,startLine:1,endLine:1,scopeId:null,exported:true,visibilityBasis:'PYTHON_PUBLIC_NAME_CONVENTION'}];
 const references=[{referenceId:'ref:b:1',name:'build',kind:'CALL',path:'src/b.ts',sourceSha256:hash('d'),startByte:0,endByte:5,startLine:1,endLine:1,resolution:'RESOLVED',targetSymbolIds:['sym:a:1']}];
 const dependencies=[{fromPath:'src/b.ts',toPath:'src/a.ts',kind:'IMPORT',status:'RESOLVED_INTERNAL'}];
 return {tenantId:'tenant-a',runId:'run-1',revisionSha256,inventoryDigest,policySha256:hash('1'),inventoryEntries,sourceFiles,symbols,references,dependencies,completedCapabilities:['AST','SYMBOLS','REFERENCES','IMPORTS'],...overrides};
}

test('creates a revision, tenant, policy and toolchain-bound semantic index with honest coverage',()=>{
 const bundle=createSemanticEvidenceBundle(fixture());
 assert.equal(bundle.evidenceType,'TESTLAB_SOURCE_SEMANTIC_INDEX');
 assert.equal(bundle.symbols[0].visibilityBasis,'PYTHON_PUBLIC_NAME_CONVENTION');
 assert.deepEqual(bundle.coverage,{inventoriedFiles:2,indexedFiles:2,pendingFiles:0,unreadableFiles:0,excludedFiles:0,unsupportedInventoryFiles:0,parsedFiles:1,partialFiles:1,failedFiles:0,unsupportedFiles:0,symbols:1,references:1,unresolvedReferences:0,ambiguousReferences:0,dependencies:1,unresolvedDependencies:0,externalDependencies:0});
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

test('verifies the complete immutable inventory digest and parser denominator',()=>{
 const missing=fixture();missing.sourceFiles.pop();
 assert.throws(()=>createSemanticEvidenceBundle(missing),/does not account for every indexed source file/);
 const changed=fixture();changed.inventoryEntries[0].reason='changed after sealing';
 assert.throws(()=>createSemanticEvidenceBundle(changed),/inventory digest mismatch/);
 const unavailable=fixture();
 unavailable.inventoryEntries.push({path:'private/blocked.bin',sha256:null,bytes:null,status:'UNREADABLE',reason:'Permission denied'});
 unavailable.inventoryEntries.sort((a,b)=>Buffer.compare(Buffer.from(a.path),Buffer.from(b.path)));
 unavailable.inventoryDigest=createHash('sha256').update(unavailable.revisionSha256+'\n'+unavailable.inventoryEntries.map(entry=>JSON.stringify(entry)+'\n').join('')).digest('hex');
 const bundle=createSemanticEvidenceBundle(unavailable);
 assert.equal(bundle.coverage.inventoriedFiles,3);
 assert.equal(bundle.coverage.unreadableFiles,1);
 assert.equal(bundle.coverage.indexedFiles,2);
});

test('rejects contradictory reference targets and dependency resolutions',()=>{
 const reference=fixture();reference.references[0].resolution='UNRESOLVED';
 assert.throws(()=>createSemanticEvidenceBundle(reference),/Reference resolution contradicts/);
 const dependency=fixture();dependency.dependencies[0].status='RESOLVED_INTERNAL';dependency.dependencies[0].toPath='not-in-inventory.ts';
 assert.throws(()=>createSemanticEvidenceBundle(dependency),/Dependency resolution contradicts/);
});

test('retains toolchain fingerprints when a parser rejects an unsupported source encoding',()=>{
 const input=fixture();
 input.sourceFiles[0].parseStatus='UNSUPPORTED';
 input.sourceFiles[0].toolchain={analyzerId:'python-ast',analyzerVersion:'0.1.0',analyzerSha256:hash('b'),runtimeSha256:hash('9'),grammarId:'cpython-peg-python',grammarVersion:'3.12.8',grammarSha256:hash('c')};
 input.symbols=[];input.references=[];input.dependencies=[];
 const bundle=createSemanticEvidenceBundle(input);
 assert.equal(bundle.sourceFiles[0].parseStatus,'UNSUPPORTED');
 assert.equal(bundle.sourceFiles[0].toolchain.runtimeSha256,hash('9'));
});

test('preserves unresolved external module names and resolution reasons',()=>{
 const input=fixture();
 input.dependencies=[{fromPath:'src/b.ts',toPath:null,kind:'PYTHON_IMPORT',status:'UNRESOLVED',
  requested:'package.module',unresolvedReason:'PROJECT_AND_ENVIRONMENT_MODULE_RESOLUTION_REQUIRED'}];
 const bundle=createSemanticEvidenceBundle(input);
 assert.equal(bundle.dependencies[0].requested,'package.module');
 assert.equal(bundle.dependencies[0].unresolvedReason,'PROJECT_AND_ENVIRONMENT_MODULE_RESOLUTION_REQUIRED');
 const missing=fixture();missing.dependencies=[{fromPath:'src/b.ts',toPath:null,kind:'PYTHON_IMPORT',status:'UNRESOLVED',unresolvedReason:'No module resolver'}];
 assert.throws(()=>createSemanticEvidenceBundle(missing),/Dependency resolution contradicts/);
});

test('rejects unresolved symbol scopes and duplicate dependency edges',()=>{
 const scope=fixture();scope.symbols[0].scopeId='missing-parent';
 assert.throws(()=>createSemanticEvidenceBundle(scope),/scope references an unknown symbol/);
 const duplicate=fixture();duplicate.dependencies.push({...duplicate.dependencies[0]});
 assert.throws(()=>createSemanticEvidenceBundle(duplicate),/Duplicate semantic dependency edge/);
});

test('unsupported files cannot claim a parser toolchain and remain in the denominator',()=>{
 const input=fixture();
 const custom={path:'generated/custom.dsl',sourceSha256:hash('2'),bytes:10,language:'custom-dsl',languageVersion:'UNKNOWN',frameworks:[],parseStatus:'UNSUPPORTED',toolchain:null};
 input.sourceFiles.push(custom);
 input.inventoryEntries.push({path:custom.path,sha256:custom.sourceSha256,bytes:custom.bytes,status:'INDEXED',reason:null});
 input.inventoryEntries.sort((a,b)=>Buffer.compare(Buffer.from(a.path),Buffer.from(b.path)));
 input.inventoryDigest=createHash('sha256').update(input.revisionSha256+'\n'+input.inventoryEntries.map(entry=>JSON.stringify(entry)+'\n').join('')).digest('hex');
 const bundle=createSemanticEvidenceBundle(input);
 assert.equal(bundle.coverage.inventoriedFiles,3);
 assert.equal(bundle.coverage.indexedFiles,3);
 assert.equal(bundle.coverage.unsupportedFiles,1);
 assert.equal(bundle.coverage.parsedFiles,1);
});

test('rejects unknown capabilities and tampered bundles',()=>{
 assert.throws(()=>createSemanticEvidenceBundle(fixture({completedCapabilities:['MAGIC']})),/Unknown or duplicate/);
 const bundle=createSemanticEvidenceBundle(fixture());
 assert.equal(verifySemanticEvidenceBundle({...bundle,coverage:{...bundle.coverage,parsedFiles:999}}),false);
});
