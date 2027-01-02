import {registerFixedV8CacheToolchain,fixedV8CacheFixture} from '../src/fixed-v8-cache-provenance.js';
import {registerFixedJavaGeneratedToolchain,FIXED_JAVA_GENERATED_SOURCE} from '../src/fixed-java-generated-origin.js';
import {registerFixedGoGeneratedToolchain,FIXED_GO_GENERATED_SOURCE} from '../src/fixed-go-generated-origin.js';
import {createHash} from 'node:crypto';
import {registerJavaDependencyToolchain} from '../src/java-dependency-review.js';
import {registerNativeCDependencyToolchain} from '../src/native-c-dependency-review.js';
import {registerNativeCPrivacyToolchain} from '../src/native-c-privacy-flow.js';
import {registerFixedNativeCPrivacyToolchain,FIXED_NATIVE_C_PRIVACY_SOURCE} from '../src/fixed-native-c-privacy.js';
import {registerFixedPythonGeneratedToolchain,FIXED_PYTHON_GENERATED_SOURCE} from '../src/fixed-python-generated-ast.js';
import {registerFixedSystemsObjectToolchain,fixedSystemsObjectFixture} from '../src/fixed-systems-object-provenance.js';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {mkdtemp,mkdir,chmod,chown,writeFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {createIsolatedSampleRuntime,sampleKeyId} from '../src/isolated-sample-assurance.js';
import {DurableExecution} from '../src/durable-execution.js';
import {registerFixedDartAotToolchain,FIXED_DART_AOT_SOURCE} from '../src/fixed-dart-aot-provenance.js';
import {registerFixedJvmLanguageArtifactToolchain,fixedJvmLanguageFixtures} from '../src/fixed-jvm-language-artifact.js';
import {registerFixedRustObjectToolchain,FIXED_RUST_OBJECT_SOURCE} from '../src/fixed-rust-object-provenance.js';
import {createTraceabilityPlan} from '../src/requirement-traceability.js';
import {runWholeSystemAssurance} from '../src/whole-system-assurance.js';
const enabled=process.env.TESTLAB_FIXED_ARTIFACT_SEPARATED_E2E==='1',rev='a'.repeat(64);
const cManifest=language=>JSON.stringify({files:[['fixture.'+language,'#include "leaf.h"\nlong long fixed(){return leaf();}\n'],['leaf.h','long long leaf();\n']].map(([path,source])=>({path,source,sourceSha256:createHash('sha256').update(source).digest('hex')}))});
const javaManifest=JSON.stringify({files:[{path:'src/demo/Leaf.java',source:'package demo; public final class Leaf { static long value(long x){return x;} }'},{path:'src/demo/Entry.java',source:'package demo; public final class Entry { static long run(long x){return Leaf.value(x);} }'}]});
const profiles={
 ...Object.fromEntries(['javascript','typescript'].map(language=>[language+'-v8-cache',{binary:process.execPath,register:()=>registerFixedV8CacheToolchain(language),id:'fixed-'+language+'-v8-cache',...fixedV8CacheFixture(language),status:'FIXED_V8_CACHE_MATCHED'}])),
 'java-generated':{binary:process.env.TESTLAB_JAVA_BIN,register:binary=>registerFixedJavaGeneratedToolchain({javaPath:binary}),id:'fixed-java-generated-origin',source:FIXED_JAVA_GENERATED_SOURCE,path:'Fixture.java',status:'JAVA_GENERATED_ORIGIN_MATCHED',evidenceKind:'STATIC_REVIEWED_GENERATED_AST_ORIGIN'},
 'go-generated':{binary:process.env.TESTLAB_GO_DEPENDENCY_BIN,register:binary=>registerFixedGoGeneratedToolchain({goPath:binary}),id:'fixed-go-generated-origin',source:FIXED_GO_GENERATED_SOURCE,path:'fixture.go',status:'GO_GENERATED_ORIGIN_MATCHED',evidenceKind:'STATIC_REVIEWED_GENERATED_AST_ORIGIN'},
 ...Object.fromEntries(['c','cpp'].map(language=>[language+'-include',{binary:process.env.TESTLAB_OBJC_CLANG_BIN,register:binary=>registerNativeCDependencyToolchain(language,{compilerPath:binary,libraryPath:process.env.TESTLAB_OBJC_CLANG_LIBRARY}),options:(binary,pin)=>({binary,expectedToolchainSha256:pin.toolchainSha256,...(process.env.TESTLAB_OBJC_CLANG_LIBRARY?{libraryPath:process.env.TESTLAB_OBJC_CLANG_LIBRARY}:{})}),id:language+'-native-include-closure',source:cManifest(language),path:'manifest.json',status:'NATIVE_INCLUDE_CLOSURE_RECORDED',evidenceKind:'STATIC_REVIEWED_NATIVE_DEPENDENCY_IMPACT'}])),
 'java-dependency':{binary:process.env.TESTLAB_JAVA_BIN,register:binary=>registerJavaDependencyToolchain({javaPath:binary}),id:'java-native-dependency-review',source:javaManifest,path:'manifest.json',status:'JAVA_DEPENDENCY_RECORDED',evidenceKind:'STATIC_REVIEWED_NATIVE_DEPENDENCY_IMPACT'},
 ...Object.fromEntries(['c','cpp'].map(language=>[language+'-submitted-privacy',{binary:process.env.TESTLAB_OBJC_CLANG_BIN,register:binary=>registerNativeCPrivacyToolchain(language,{compilerPath:binary,libraryPath:process.env.TESTLAB_OBJC_CLANG_LIBRARY}),options:(binary,pin)=>({binary,expectedToolchainSha256:pin.toolchainSha256,policy:{entryFunction:'entry',sensitiveParameters:[0],sinks:[{function:'public_sink',authorized:true},{function:'private_sink',authorized:true}]},...(process.env.TESTLAB_OBJC_CLANG_LIBRARY?{libraryPath:process.env.TESTLAB_OBJC_CLANG_LIBRARY}:{})}),id:language+'-native-privacy-flow',source:FIXED_NATIVE_C_PRIVACY_SOURCE,path:'fixture.'+language,status:'SCOPED_FLOW_RECORDED',evidenceKind:'STATIC_REVIEWED_DECLARED_PRIVACY_FLOW'}])),
 ...Object.fromEntries(['c','cpp'].map(language=>[language+'-privacy',{binary:process.env.TESTLAB_OBJC_CLANG_BIN,register:binary=>registerFixedNativeCPrivacyToolchain(language,{compilerPath:binary,libraryPath:process.env.TESTLAB_OBJC_CLANG_LIBRARY}),options:(binary,pin)=>({binary,expectedToolchainSha256:pin.toolchainSha256,...(process.env.TESTLAB_OBJC_CLANG_LIBRARY?{libraryPath:process.env.TESTLAB_OBJC_CLANG_LIBRARY}:{})}),id:'fixed-'+language+'-privacy',source:FIXED_NATIVE_C_PRIVACY_SOURCE,path:'fixture.'+language,status:'FIXED_C_PRIVACY_MATCHED',evidenceKind:'STATIC_REVIEWED_FIXED_PRIVACY_CONTROLS'}])),
 'python-generated':{binary:process.env.TESTLAB_PYTHON_SCALAR_BIN,register:binary=>registerFixedPythonGeneratedToolchain({pythonPath:binary}),id:'fixed-python-generated-ast',source:FIXED_PYTHON_GENERATED_SOURCE,path:'fixture.py',status:'PYTHON_GENERATED_ORIGIN_MATCHED',evidenceKind:'STATIC_REVIEWED_GENERATED_AST_ORIGIN'},
 ...Object.fromEntries(['zig','fortran'].map(language=>[language,{binary:process.env[language==='zig'?'TESTLAB_ZIG_BIN':'TESTLAB_FORTRAN_BIN'],register:binary=>registerFixedSystemsObjectToolchain(language,{binary}),id:'fixed-'+language+'-object-provenance',...fixedSystemsObjectFixture(language),status:'SYSTEMS_OBJECT_MATCHED'}])),
 scala:{binary:process.env.TESTLAB_SCALA_DISTRIBUTION&&process.env.TESTLAB_SCALA_JAVA?process.env.TESTLAB_SCALA_DISTRIBUTION:null,register:binary=>registerFixedJvmLanguageArtifactToolchain({language:'scala',scalaDistribution:binary,javaPath:process.env.TESTLAB_SCALA_JAVA}),options:(binary,pin)=>({language:'scala',compilerPath:binary,javaPath:process.env.TESTLAB_SCALA_JAVA,expectedToolchainSha256:pin.toolchainSha256}),id:'fixed-jvm-language-artifact',source:fixedJvmLanguageFixtures.scala.source,path:fixedJvmLanguageFixtures.scala.path,status:'JVM_ARTIFACT_PROVENANCE_MATCHED'},
 kotlin:{binary:process.env.TESTLAB_KOTLIN_BIN&&process.env.TESTLAB_KOTLIN_JAVA?process.env.TESTLAB_KOTLIN_BIN:null,register:binary=>registerFixedJvmLanguageArtifactToolchain({language:'kotlin',kotlinPath:binary,javaPath:process.env.TESTLAB_KOTLIN_JAVA}),options:(binary,pin)=>({language:'kotlin',compilerPath:binary,javaPath:process.env.TESTLAB_KOTLIN_JAVA,expectedToolchainSha256:pin.toolchainSha256}),id:'fixed-jvm-language-artifact',source:fixedJvmLanguageFixtures.kotlin.source,path:fixedJvmLanguageFixtures.kotlin.path,status:'JVM_ARTIFACT_PROVENANCE_MATCHED'},
 rust:{binary:process.env.TESTLAB_RUSTC,register:binary=>registerFixedRustObjectToolchain({rustcPath:binary}),id:'fixed-rust-object-provenance',source:FIXED_RUST_OBJECT_SOURCE,path:'fixture.rs',status:'RUST_OBJECT_PROVENANCE_MATCHED'},
 dart:{binary:process.env.TESTLAB_DART_BIN,register:binary=>registerFixedDartAotToolchain({dartPath:binary}),id:'fixed-dart-aot-provenance',source:FIXED_DART_AOT_SOURCE,path:'fixture.dart',status:'DART_AOT_PROVENANCE_MATCHED'}
};
for(const [language,p] of Object.entries(profiles))test('separate OS roles review fixed artifact provenance for '+language,{skip:!enabled||!p.binary,timeout:300000},async t=>{
 assert.equal(process.getuid(),0);
 const root=await mkdtemp(join(tmpdir(),'testlab-artifact-roles-'));t.after(()=>rm(root,{recursive:true,force:true}));await chmod(root,0o755);
 const identities={controllerUid:21021,workerUid:21022,reviewerUid:21023},worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519');
 const pin=await p.register(p.binary),options=p.options?p.options(p.binary,pin):{binary:p.binary,expectedToolchainSha256:pin.toolchainSha256},adapter=sampleAssuranceAdapter(p.id,options),sample={path:p.path,revisionSha256:rev,source:Buffer.from(p.source)};
 const workerDirectory=join(root,'worker'),reviewerDirectory=join(root,'reviewer'),bundleRoot=join(root,'bundle');
 for(const [dir,uid] of [[workerDirectory,identities.workerUid],[reviewerDirectory,identities.reviewerUid]]){await mkdir(dir,{mode:0o700});await chown(dir,uid,uid);}
 async function privateFile(dir,name,content,uid){const path=join(dir,name);await writeFile(path,content,{mode:0o600});await chown(path,uid,uid);return path;}
 const wp=await privateFile(workerDirectory,'worker.pem',worker.privateKey.export({type:'pkcs8',format:'pem'}),identities.workerUid),rp=await privateFile(reviewerDirectory,'reviewer.pem',reviewer.privateKey.export({type:'pkcs8',format:'pem'}),identities.reviewerUid),workerPublic=join(root,'worker.pub');
 await writeFile(workerPublic,worker.publicKey.export({type:'spki',format:'pem'}),{mode:0o644});
 const common={...identities,adapter:p.id,adapterOptions:options,workerKeyId:sampleKeyId(worker.publicKey)};
 const workerConfig=await privateFile(workerDirectory,'config.json',JSON.stringify({...common,workerPrivateKey:wp}),identities.workerUid),reviewerConfig=await privateFile(reviewerDirectory,'config.json',JSON.stringify({...common,workerPublicKey:workerPublic,reviewerPrivateKey:rp,reviewerKeyId:sampleKeyId(reviewer.publicKey)}),identities.reviewerUid);
 const runtime=await createIsolatedSampleRuntime({adapter,sample,identities,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,workerConfig,reviewerConfig,workerDirectory,reviewerDirectory,bundleRoot,roleTimeoutMs:120000,traceTestId:'fixed-artifact-'+language});
 const {trace,definitionSha256}=runtime.profiles[0],requirementId='fixed-artifact',componentId=language+'-fixture',plan=createTraceabilityPlan({revisionSha256:rev,requirements:[{id:requirementId,title:'Fixed compiler artifact provenance'}],tests:[{id:trace.testId,environmentId:trace.environmentId,definitionSha256,requirementIds:[requirementId]}]});
 const journal=new DurableExecution(join(root,'journal.sqlite'),{profiles:runtime.profiles});
 try{
  const result=await runWholeSystemAssurance({catalogSemanticAnalysis:'NOT_IMPLEMENTED',components:[{id:componentId,revisionSha256:rev,semanticAnalysis:'NOT_IMPLEMENTED',proof:'NOT_A_PROOF',wholeSystem:'NOT_ASSURED',runStatus:'NOT_EXECUTED'}],propertyManifest:{revisionSha256:rev,properties:[{id:requirementId,componentIds:[componentId],assumptions:[]}]}},{plan,bindings:[{...trace,profileId:adapter.id,definitionSha256,componentId}],cycleId:'fixed-artifact-cycle',journal,checkCapacity:()=>true});
  const property=result.propertyTrace.properties[0];assert.equal(property.evidenceStatus,'DECLARED_CHECKS_REVIEWED',runtime.lastRoleError()?.message??JSON.stringify(result.execution.events));
  assert.equal(result.wholeSystem,'NOT_ASSURED');const evidence=property.reviewedRuntime.tests[0].evidence;
  assert.equal(evidence.evidenceKind,p.evidenceKind??'STATIC_REVIEWED_FIXED_ARTIFACT_PROVENANCE');assert.equal(evidence.executedCustomerSource,false);
  const bundle=await runtime.readBundle(evidence.runId);assert.equal(bundle.report.status,p.status);assert.equal(bundle.decision.body.identitySeparation,'OS_ACCOUNT');assert.notEqual(bundle.decision.body.workerKeyId,bundle.decision.body.reviewerKeyId);
 }finally{journal.close();}
});
