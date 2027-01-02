import {registerV8JitTranslationToolchain,observeV8JitTranslation,validateV8JitTranslationReport} from './fixed-v8-jit-translation.js';
import {registerJavaJitTranslationToolchain,observeJavaJitTranslation,validateJavaJitTranslationReport} from './fixed-java-jit-translation.js';
import {nativeDeadlineLanguages,registerNativeDeadlineToolchain,observeNativeDeadline,validateNativeDeadlineReport} from './fixed-native-deadline.js';
import {nativeRuntimeProtocolLanguages,registerNativeRuntimeProtocolToolchain,observeNativeRuntimeProtocol,validateNativeRuntimeProtocolReport} from './fixed-native-runtime-protocol.js';
import {registerFixedGoPythonPrivacyBoundary,observeFixedGoPythonPrivacyBoundary,validateFixedGoPythonPrivacyBoundary} from './fixed-go-python-privacy-boundary.js';
import {registerFixedScriptIntegerPipeline,observeFixedScriptIntegerPipeline,validateFixedScriptIntegerPipelineReport} from './fixed-script-integer-pipeline.js';
import {registerNativeSystemsPipeline,observeNativeSystemsPipeline,validateNativeSystemsPipelineReport} from './fixed-native-systems-pipeline.js';
import {createHash,createPublicKey,sign,verify} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {nativeFixtureSourceClosure} from './governed-semantic-fixture-profile.js';
import {adapterGovernancePayload} from './language-adapter-governance.js';
import {normalizeProjectExecutionScope} from './project-execution-scope.js';
import {registerNativeCrossRuntimeAbiToolchain,observeNativeCrossRuntimeAbi,observeNativeCrossRuntimeResources} from './native-cross-runtime-abi.js';
import {registerNativeJniToolchain,observeNativeJniAbi,observeNativeJniResources} from './native-jni-abi.js';
import {registerProtobufCrossRuntimeToolchain,observeProtobufCrossRuntime} from './protobuf-cross-runtime.js';
import {registerWasmHostContract,observeWasmHostContract} from './wasm-host-contract.js';
import {fixedDependencySimulationLanguages,registerFixedDependencyToolchain,runFixedDependencySimulation,validateFixedDependencySimulationReport} from './fixed-dependency-simulation.js';
import {registerCrossLanguageInformationFlow,observeCrossLanguageInformationFlow} from './fixed-cross-language-information-flow.js';
import {nativeNumericalLanguages,registerNativeNumericalToolchain,observeNativeNumericalContract,validateNativeNumericalReport} from './fixed-native-numerical-contract.js';
import {nativeTranslationLanguages,registerNativeTranslationToolchain,observeNativeTranslationValidation,validateNativeTranslationReport} from "./fixed-native-translation-validation.js";
import {registerGeneratedTypeScriptToolchain,observeFixedGeneratedTypeScript,validateGeneratedTypeScriptReport} from "./fixed-generated-typescript.js";
import {nativeMacroLanguages,registerNativeMacroToolchain,observeFixedNativeMacro,validateFixedMacroReport} from "./fixed-native-macro-origin.js";
import {registerFixedHdlDeadlineToolchain,observeFixedHdlDeadline,validateHdlDeadlineReport} from "./fixed-hdl-deadline.js";
const hdlLanguages=["verilog","systemverilog","vhdl"];
import {nativeConcurrencyLanguages,registerNativeConcurrencyToolchain,observeNativeConcurrency,validateNativeConcurrencyReport} from "./fixed-native-concurrency.js";
import {registerFixedGoRaceToolchain,observeFixedGoRace,validateFixedGoRaceReport} from "./fixed-go-race-detector.js";
import {nativeCoverageFuzzLanguages,registerNativeCoverageFuzzToolchain,observeFixedNativeCoverageFuzz,validateNativeCoverageFuzzReport} from './fixed-native-coverage-fuzz.js';
import {registerFixedIntegerPipelineRuntime,observeFixedIntegerPipelineRuntime,validateFixedIntegerPipelineRuntimeReport} from './fixed-integer-pipeline-runtime.js';
const dependencySuite=e=>e.manifest.profileId==='registered-fixed-go-python-privacy-boundary'?'go-python-privacy-boundary':e.manifest.profileId==='registered-fixed-script-integer-pipeline'?'script-integer-pipeline':e.manifest.profileId==='registered-fixed-native-systems-pipeline'?'native-systems-pipeline':e.manifest.profileId==='registered-fixed-integer-pipeline-runtime'?'integer-pipeline-runtime':e.manifest.profileId==='registered-fixed-native-coverage-fuzz'?'native-coverage-fuzz':e.manifest.profileId==='registered-fixed-go-race-detector'?'go-race':e.manifest.profileId==='registered-fixed-v8-jit-translation'?'v8-jit-translation':e.manifest.profileId==='registered-fixed-java-jit-translation'?'java-jit-translation':e.manifest.profileId==='registered-fixed-native-deadline'?'native-deadline':e.manifest.profileId==='registered-fixed-native-runtime-protocol'?'native-runtime-protocol':e.manifest.profileId==='registered-fixed-native-concurrency'?'native-concurrency':e.manifest.profileId==='registered-fixed-hdl-cycle-deadline'?'hdl-timing':e.manifest.profileId==='registered-fixed-native-macro-origin'?'native-macro-origin':e.manifest.profileId==='registered-fixed-generated-typescript'?'generated-typescript':e.manifest.profileId==='registered-fixed-native-translation-validation'?'translation-validation':e.manifest.profileId==='registered-fixed-native-numerical-contract'?'numerical-contract':e.manifest.profileId==='registered-fixed-dependency-simulation'?'local-dependency':e.manifest.profileId==='registered-cross-language-information-flow'?'cross-language-flow':undefined;
const sha=/^[a-f0-9]{64}$/,sig=/^[A-Za-z0-9+/]{86}==$/,uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const hash=x=>createHash('sha256').update(x).digest('hex'),digest=x=>hash(JSON.stringify(x));
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const validSha=x=>typeof x==='string'&&sha.test(x);
const keyDigest=key=>hash(key.export({type:'spki',format:'der'}));
const exact=(v,k)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join(',')===k;
const flags=(language,suite)=>({evidenceKind:['integer-pipeline-runtime','native-systems-pipeline','script-integer-pipeline'].includes(suite)?'TRUSTED_INTEGER_PIPELINE_RUNTIME_FIXTURE':suite==='native-coverage-fuzz'?'TRUSTED_NATIVE_COVERAGE_FUZZ_FIXTURE':suite==='go-race'?'TRUSTED_GO_RACE_FIXTURE':suite==='v8-jit-translation'?'TRUSTED_V8_JIT_FIXTURE':suite==='java-jit-translation'?'TRUSTED_JAVA_JIT_FIXTURE':suite==='native-deadline'?'TRUSTED_NATIVE_DEADLINE_TRACE_FIXTURE':suite==='native-runtime-protocol'?'TRUSTED_NATIVE_RUNTIME_PROTOCOL_FIXTURE':suite==='native-concurrency'?'TRUSTED_NATIVE_CONCURRENCY_FIXTURE':suite==='hdl-timing'?'TRUSTED_HDL_TIMING_TRACE_FIXTURE':suite==='native-macro-origin'?'TRUSTED_NATIVE_MACRO_FIXTURE':suite==='generated-typescript'?'TRUSTED_GENERATED_TYPESCRIPT_FIXTURE':suite==='translation-validation'?'TRUSTED_NATIVE_TRANSLATION_FIXTURE':suite==='numerical-contract'?'TRUSTED_NATIVE_NUMERICAL_FIXTURE':['cross-language-flow','go-python-privacy-boundary'].includes(suite)?'TRUSTED_CROSS_LANGUAGE_FLOW_FIXTURE':suite==='local-dependency'?'TRUSTED_LOCAL_DEPENDENCY_FIXTURE':language==='webassembly'?'TRUSTED_WASM_HOST_FIXTURE':language==='protobuf'?'TRUSTED_NATIVE_WIRE_FIXTURE':'TRUSTED_NATIVE_ABI_RESOURCE_FIXTURE',executedTrustedFixture:true,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false});
const languages=new Set(['python','dart','csharp','java','protobuf','webassembly']);
const ABI=[
 ['compatible','ABI_FIXTURE_MATCHED'],['field-order-drift','ABI_LAYOUT_MISMATCH'],['field-width-drift','ABI_LAYOUT_MISMATCH'],
 ['missing-export','ABI_MISSING_EXPORT'],['wrong-oracle','ABI_FIXTURE_MISMATCHED']];
const JNI=[['compatible','JNI_FIXTURE_MATCHED'],['signature-drift','JNI_SIGNATURE_REJECTED'],['missing-export','JNI_MISSING_EXPORT'],['wrong-oracle','JNI_FIXTURE_MISMATCHED']];
const RESOURCE=[['cleanup','RESOURCE_CLEANUP_MATCHED'],['exception-cleanup','RESOURCE_CLEANUP_MATCHED'],['leaked-handle','RESOURCE_LEAK_OBSERVED'],['stale-handle','RESOURCE_STALE_ACCESS_REJECTED'],['wrong-oracle','RESOURCE_FIXTURE_MISMATCHED']];
const WIRE=[['compatible','CROSS_RUNTIME_WIRE_MATCHED'],['alternate','CROSS_RUNTIME_WIRE_MATCHED'],['schema-drift','CROSS_RUNTIME_WIRE_MISMATCH'],['wrong-oracle','CROSS_RUNTIME_WIRE_MISMATCH'],['invalid-wire','MALFORMED_WIRE_REJECTED']];
const WASM=[['compatible','HOST_CONTRACT_MATCHED'],['missing-import','HOST_LINK_REJECTED'],['wrong-import-kind','HOST_LINK_REJECTED'],['wrong-oracle','HOST_CONTRACT_MISMATCH'],['host-exception','HOST_EXCEPTION_PROPAGATED'],['out-of-bounds','HOST_MEMORY_TRAP']];
const cases=(language,suite)=>suite==='go-python-privacy-boundary'?[{kind:'go-python-privacy-boundary',fixtureId:'fixed-go-python-privacy-boundary',expectedStatus:'FIXED_GO_PYTHON_PRIVACY_BOUNDARY_MATCHED'}]:suite==='script-integer-pipeline'?[{kind:'script-integer-pipeline',fixtureId:'fixed-script-integer-pipeline',expectedStatus:'FIXED_SCRIPT_INTEGER_PIPELINE_MATCHED'}]:suite==='native-systems-pipeline'?[{kind:'native-systems-pipeline',fixtureId:'fixed-native-systems-pipeline',expectedStatus:'FIXED_NATIVE_SYSTEMS_PIPELINE_MATCHED'}]:suite==='integer-pipeline-runtime'?[{kind:'integer-pipeline-runtime',fixtureId:'fixed-integer-pipeline-runtime',expectedStatus:'FIXED_INTEGER_PIPELINE_RUNTIME_MATCHED'}]:suite==='native-coverage-fuzz'?[{kind:'native-fuzz',fixtureId:'fixed-native-coverage-fuzz',expectedStatus:'FIXED_NATIVE_FUZZ_MATCHED'}]:suite==='go-race'?[{kind:'go-race',fixtureId:'fixed-go-race-detector',expectedStatus:'FIXED_GO_RACE_MATCHED'}]:suite==='v8-jit-translation'?[{kind:'v8-jit',fixtureId:'fixed-v8-jit-translation',expectedStatus:'FIXED_V8_JIT_MATCHED'}]:suite==='java-jit-translation'?[{kind:'java-jit',fixtureId:'fixed-java-jit-translation',expectedStatus:'FIXED_JAVA_JIT_MATCHED'}]:suite==='native-deadline'?[{kind:'native-deadline',fixtureId:'fixed-native-deadline',expectedStatus:'FIXED_NATIVE_DEADLINE_MATCHED'}]:suite==='native-runtime-protocol'?[{kind:'runtime-protocol',fixtureId:'fixed-native-runtime-protocol',expectedStatus:'FIXED_NATIVE_PROTOCOL_MATCHED'}]:suite==='native-concurrency'?[{kind:'concurrency',fixtureId:'fixed-native-concurrency',expectedStatus:'FIXED_NATIVE_CONCURRENCY_MATCHED'}]:suite==='hdl-timing'?[{kind:'hdl-timing',fixtureId:'fixed-hdl-cycle-deadline',expectedStatus:'FIXED_HDL_DEADLINE_MATCHED'}]:suite==='native-macro-origin'?[{kind:'macro',fixtureId:'fixed-native-macro-origin',expectedStatus:'FIXED_MACRO_ORIGIN_MATCHED'}]:suite==='generated-typescript'?[{kind:'generated',fixtureId:'fixed-generated-typescript',expectedStatus:'FIXED_GENERATED_TYPESCRIPT_MATCHED'}]:suite==='translation-validation'?[{kind:'translation',fixtureId:'fixed-translation-suite',expectedStatus:'FIXED_TRANSLATION_VALIDATION_MATCHED'}]:suite==='numerical-contract'?[{kind:'numerical',fixtureId:'fixed-numerical-suite',expectedStatus:'FIXED_NATIVE_NUMERICAL_CONTRACT_MATCHED'}]:suite==='cross-language-flow'?['sensitive-unapproved','sensitive-approved','public-unapproved'].map(fixtureId=>({kind:'cross-flow',fixtureId,expectedStatus:'FIXED_BOUNDARY_FLOW_MATCHED'})):suite==='local-dependency'?[{kind:'dependency',fixtureId:'fixed-local-dependency-suite',expectedStatus:'FIXED_DEPENDENCY_SIMULATION_MATCHED'}]:language==='webassembly'?WASM.map(([fixtureId,expectedStatus])=>({kind:'wasm-host',fixtureId,expectedStatus})):language==='protobuf'?WIRE.map(([fixtureId,expectedStatus])=>({kind:'wire',fixtureId,expectedStatus})):[...(language==='java'?JNI:ABI).map(([fixtureId,expectedStatus])=>({kind:'abi',fixtureId,expectedStatus})),...RESOURCE.map(([fixtureId,expectedStatus])=>({kind:'resources',fixtureId,expectedStatus}))];
const manifestDigest=body=>{const bytes=adapterGovernancePayload(body);return hash(bytes.subarray(bytes.indexOf(0)+1));};
const assertLive=signal=>{if(signal?.aborted)throw Error('Native runtime fixture cancelled');};
async function register(language,signal,suite){
 if(suite==='local-dependency')return registerFixedDependencyToolchain({language,signal});
 if(suite==='go-python-privacy-boundary')return registerFixedGoPythonPrivacyBoundary({signal});
 if(suite==='cross-language-flow')return registerCrossLanguageInformationFlow({signal});
 if(suite==='integer-pipeline-runtime')return registerFixedIntegerPipelineRuntime({signal});
 if(suite==='script-integer-pipeline')return registerFixedScriptIntegerPipeline({signal});
 if(suite==='native-systems-pipeline')return registerNativeSystemsPipeline({signal});
 if(suite==='native-coverage-fuzz')return registerNativeCoverageFuzzToolchain({language,signal});
 if(suite==='go-race')return registerFixedGoRaceToolchain({signal});
 if(suite==='v8-jit-translation')return registerV8JitTranslationToolchain({signal});
 if(suite==='java-jit-translation')return registerJavaJitTranslationToolchain({signal});
 if(suite==='native-deadline')return registerNativeDeadlineToolchain({language,signal});
 if(suite==='native-runtime-protocol')return registerNativeRuntimeProtocolToolchain({language,signal});
 if(suite==='native-concurrency')return registerNativeConcurrencyToolchain({language,signal});
 if(suite==='hdl-timing')return registerFixedHdlDeadlineToolchain({language,signal});
 if(suite==='native-macro-origin')return registerNativeMacroToolchain({language,signal});
 if(suite==='generated-typescript')return registerGeneratedTypeScriptToolchain({signal});
 if(suite==='translation-validation')return registerNativeTranslationToolchain({language,signal});
 if(suite==='numerical-contract')return registerNativeNumericalToolchain({language,signal});
 return language==='webassembly'?registerWasmHostContract({signal}):language==='protobuf'?registerProtobufCrossRuntimeToolchain({signal}):language==='java'?registerNativeJniToolchain({signal}):registerNativeCrossRuntimeAbiToolchain({language,signal});
}
export async function prepareGovernedNativeRuntimeFixture(input={}){
 if(!input||Object.keys(input).some(k=>!['languageId','revisionSha256','generation','scope','reviewerPublicKey','signal','suiteId'].includes(k)))throw Error('Invalid runtime fixture enrollment fields');
 const {languageId,revisionSha256,generation,scope,reviewerPublicKey,signal,suiteId}=input;
 assertLive(signal);
 if((suiteId===undefined?!languages.has(languageId):suiteId==='go-python-privacy-boundary'?languageId!=='go':suiteId==='cross-language-flow'?languageId!=='javascript':suiteId==='script-integer-pipeline'?languageId!=='php':suiteId==='native-systems-pipeline'?languageId!=='c':suiteId==='integer-pipeline-runtime'?languageId!=='javascript':suiteId==='native-coverage-fuzz'?!nativeCoverageFuzzLanguages.includes(languageId):suiteId==='go-race'?languageId!=='go':suiteId==='v8-jit-translation'?languageId!=='javascript':suiteId==='java-jit-translation'?languageId!=='java':suiteId==='native-deadline'?!nativeDeadlineLanguages.includes(languageId):suiteId==='native-runtime-protocol'?!nativeRuntimeProtocolLanguages.includes(languageId):suiteId==='native-concurrency'?!nativeConcurrencyLanguages.includes(languageId):suiteId==='hdl-timing'?!hdlLanguages.includes(languageId):suiteId==='native-macro-origin'?!nativeMacroLanguages.includes(languageId):suiteId==='generated-typescript'?languageId!=='typescript':suiteId==='translation-validation'?!nativeTranslationLanguages.includes(languageId):suiteId==='numerical-contract'?!nativeNumericalLanguages.includes(languageId):suiteId!=='local-dependency'||!fixedDependencySimulationLanguages.includes(languageId))||!validSha(revisionSha256)||!Number.isSafeInteger(generation)||generation<1||
 reviewerPublicKey?.type!=='public'||reviewerPublicKey.asymmetricKeyType!=='ed25519')throw Error('Invalid native runtime enrollment');
 const projectScope=normalizeProjectExecutionScope(scope);if(!projectScope)throw Error('Protected project scope required');
 const before=await nativeFixtureSourceClosure(),pin=await register(languageId,signal,suiteId);
 const implementation=suiteId==='script-integer-pipeline'?'fixed-script-integer-pipeline.js':suiteId==='native-systems-pipeline'?'fixed-native-systems-pipeline.js':suiteId==='integer-pipeline-runtime'?'fixed-integer-pipeline-runtime.js':suiteId==='native-coverage-fuzz'?'fixed-native-coverage-fuzz.js':suiteId==='go-race'?'fixed-go-race-detector.js':suiteId==='v8-jit-translation'?'fixed-v8-jit-translation.js':suiteId==='java-jit-translation'?'fixed-java-jit-translation.js':suiteId==='native-deadline'?'fixed-native-deadline.js':suiteId==='native-runtime-protocol'?'fixed-native-runtime-protocol.js':suiteId==='native-concurrency'?'fixed-native-concurrency.js':suiteId==='hdl-timing'?'fixed-hdl-deadline.js':suiteId==='native-macro-origin'?'fixed-native-macro-origin.js':suiteId==='generated-typescript'?'fixed-generated-typescript.js':suiteId==='translation-validation'?'fixed-native-translation-validation.js':suiteId==='numerical-contract'?'fixed-native-numerical-contract.js':suiteId==='go-python-privacy-boundary'?'fixed-go-python-privacy-boundary.js':suiteId==='cross-language-flow'?'fixed-cross-language-information-flow.js':suiteId==='local-dependency'?'fixed-dependency-simulation.js':languageId==='webassembly'?'wasm-host-contract.js':languageId==='protobuf'?'protobuf-cross-runtime.js':languageId==='java'?'native-jni-abi.js':'native-cross-runtime-abi.js';
 const implementationSha256=hash(await readFile(new URL('./'+implementation,import.meta.url)));
 const fixtureSha256=digest(cases(languageId,suiteId)),reviewerKeySha256=keyDigest(reviewerPublicKey);
 const testId=(suiteId==='script-integer-pipeline'?'script-integer-pipeline:':suiteId==='native-systems-pipeline'?'native-systems-pipeline:':suiteId==='integer-pipeline-runtime'?'integer-pipeline-runtime:':suiteId==='native-coverage-fuzz'?'native-coverage-fuzz:':suiteId==='go-race'?'go-race:':suiteId==='v8-jit-translation'?'v8-jit-translation:':suiteId==='java-jit-translation'?'java-jit-translation:':suiteId==='native-deadline'?'native-deadline:':suiteId==='native-runtime-protocol'?'native-runtime-protocol:':suiteId==='native-concurrency'?'native-concurrency:':suiteId==='hdl-timing'?'hdl-timing:':suiteId==='native-macro-origin'?'native-macro-origin:':suiteId==='generated-typescript'?'generated-typescript:':suiteId==='translation-validation'?'native-translation:':suiteId==='numerical-contract'?'native-numerical:':suiteId==='go-python-privacy-boundary'?'go-python-privacy-boundary:':suiteId==='cross-language-flow'?'cross-language-flow:':suiteId==='local-dependency'?'local-dependency:':languageId==='webassembly'?'wasm-host:':languageId==='protobuf'?'native-wire:':'native-abi-resource:')+languageId,environmentId=(suiteId==='script-integer-pipeline'?'fixed-script-integer-pipeline:':suiteId==='native-systems-pipeline'?'fixed-native-systems-pipeline:':suiteId==='integer-pipeline-runtime'?'fixed-integer-pipeline-runtime:':suiteId==='native-coverage-fuzz'?'fixed-native-coverage-fuzz:':suiteId==='go-race'?'fixed-go-race:':suiteId==='v8-jit-translation'?'fixed-v8-jit-translation:':suiteId==='java-jit-translation'?'fixed-java-jit-translation:':suiteId==='native-deadline'?'fixed-native-deadline:':suiteId==='native-runtime-protocol'?'fixed-native-runtime-protocol:':suiteId==='native-concurrency'?'fixed-native-concurrency:':suiteId==='hdl-timing'?'fixed-hdl-timing:':suiteId==='native-macro-origin'?'fixed-native-macro-origin:':suiteId==='generated-typescript'?'fixed-generated-typescript:':suiteId==='translation-validation'?'fixed-native-translation:':suiteId==='numerical-contract'?'fixed-native-numerical:':suiteId==='go-python-privacy-boundary'?'fixed-go-python-privacy-boundary:':suiteId==='cross-language-flow'?'fixed-cross-language-flow:':suiteId==='local-dependency'?'fixed-local-dependency:':'fixed-native-runtime:')+languageId;
 const configurationSha256=digest({projectScope,fixtureSha256,reviewerKeySha256,testId,environmentId,evidenceKind:flags(languageId,suiteId).evidenceKind});
 const manifest={schemaVersion:1,languageId,profileId:suiteId==='script-integer-pipeline'?'registered-fixed-script-integer-pipeline':suiteId==='native-systems-pipeline'?'registered-fixed-native-systems-pipeline':suiteId==='integer-pipeline-runtime'?'registered-fixed-integer-pipeline-runtime':suiteId==='native-coverage-fuzz'?'registered-fixed-native-coverage-fuzz':suiteId==='go-race'?'registered-fixed-go-race-detector':suiteId==='v8-jit-translation'?'registered-fixed-v8-jit-translation':suiteId==='java-jit-translation'?'registered-fixed-java-jit-translation':suiteId==='native-deadline'?'registered-fixed-native-deadline':suiteId==='native-runtime-protocol'?'registered-fixed-native-runtime-protocol':suiteId==='native-concurrency'?'registered-fixed-native-concurrency':suiteId==='hdl-timing'?'registered-fixed-hdl-cycle-deadline':suiteId==='native-macro-origin'?'registered-fixed-native-macro-origin':suiteId==='generated-typescript'?'registered-fixed-generated-typescript':suiteId==='translation-validation'?'registered-fixed-native-translation-validation':suiteId==='numerical-contract'?'registered-fixed-native-numerical-contract':suiteId==='go-python-privacy-boundary'?'registered-fixed-go-python-privacy-boundary':suiteId==='cross-language-flow'?'registered-cross-language-information-flow':suiteId==='local-dependency'?'registered-fixed-dependency-simulation':languageId==='webassembly'?'registered-wasm-js-host-contract':languageId==='protobuf'?'registered-protobuf-cross-runtime':languageId==='java'?'registered-native-jni-abi':'registered-cross-runtime-c-aggregate-abi',
  generation,state:'ACTIVE',revisionSha256,implementationSha256,configurationSha256,toolchainSha256:pin.toolchainSha256,
  dependencyManifest:[{name:'backend-source-worker-closure',sha256:before},{name:'backend-package-lock',sha256:hash(await readFile(new URL('../package-lock.json',import.meta.url)))},{name:'native-toolchain-identity',sha256:pin.toolchainSha256}],
  scope:'ISOLATED_TRUSTED_FIXTURE_ONLY'};
 const id=(suiteId==='script-integer-pipeline'?'script-integer-pipeline-fixture:':suiteId==='native-systems-pipeline'?'native-systems-pipeline-fixture:':suiteId==='integer-pipeline-runtime'?'integer-pipeline-runtime-fixture:':suiteId==='native-coverage-fuzz'?'native-coverage-fuzz-fixture:':suiteId==='go-race'?'native-go-race-fixture:':suiteId==='v8-jit-translation'?'v8-jit-translation-fixture:':suiteId==='java-jit-translation'?'java-jit-translation-fixture:':suiteId==='native-deadline'?'native-deadline-fixture:':suiteId==='native-runtime-protocol'?'native-runtime-protocol-fixture:':suiteId==='native-concurrency'?'native-concurrency-fixture:':suiteId==='hdl-timing'?'native-hdl-timing-fixture:':suiteId==='native-macro-origin'?'native-macro-fixture:':suiteId==='generated-typescript'?'native-generated-typescript-fixture:':suiteId==='translation-validation'?'native-translation-fixture:':suiteId==='numerical-contract'?'native-numerical-fixture:':suiteId==='go-python-privacy-boundary'?'native-go-python-privacy-fixture:':suiteId==='cross-language-flow'?'native-cross-flow-fixture:':suiteId==='local-dependency'?'native-dependency-fixture:':'native-runtime-fixture:')+languageId,definitionSha256=hash(adapterGovernancePayload(manifest));
 if(before!==await nativeFixtureSourceClosure())throw Error('Native runtime sources changed');
 assertLive(signal);return {id,definitionSha256,manifest,scope:projectScope,fixtureSha256,reviewerKeySha256,testId,environmentId};
}
async function current(e,key,signal){
 const actual=await prepareGovernedNativeRuntimeFixture({languageId:e.manifest.languageId,revisionSha256:e.manifest.revisionSha256,
 generation:e.manifest.generation,scope:e.scope,reviewerPublicKey:key,signal,...(dependencySuite(e)?{suiteId:dependencySuite(e)}:{})});
 if(!same(actual,e))throw Error('Native runtime enrollment changed');return actual;
}
function contextFor(c,e){
 if(!exact(c,'definitionSha256,profileId,revisionSha256,runId')||!uuid.test(c.runId??'')||c.profileId!==e.id||
 c.definitionSha256!==e.definitionSha256||c.revisionSha256!==e.manifest.revisionSha256)throw Error('Native runtime context mismatch');
 return c;
}
async function collect(e,signal){
 const language=e.manifest.languageId,reports=[],suite=dependencySuite(e);
 for(const fixture of cases(language,suite)){
  assertLive(signal);
  const input={fixtureId:fixture.fixtureId,revisionSha256:e.manifest.revisionSha256,expectedToolchainSha256:e.manifest.toolchainSha256,signal};
  let result;
  if(suite==='integer-pipeline-runtime')result=await observeFixedIntegerPipelineRuntime({revisionSha256:input.revisionSha256,expectedToolchainSha256:input.expectedToolchainSha256,signal});
  else if(suite==='script-integer-pipeline')result=await observeFixedScriptIntegerPipeline({revisionSha256:input.revisionSha256,expectedToolchainSha256:input.expectedToolchainSha256,signal});
  else if(suite==='native-systems-pipeline')result=await observeNativeSystemsPipeline({revisionSha256:input.revisionSha256,expectedToolchainSha256:input.expectedToolchainSha256,signal});
  else if(suite==='native-coverage-fuzz')result=await observeFixedNativeCoverageFuzz({language,revisionSha256:input.revisionSha256,expectedToolchainSha256:input.expectedToolchainSha256,signal});
  else if(suite==='go-race')result=await observeFixedGoRace({revisionSha256:input.revisionSha256,expectedToolchainSha256:input.expectedToolchainSha256,signal});
  else if(suite==='v8-jit-translation')result=await observeV8JitTranslation({revisionSha256:input.revisionSha256,expectedToolchainSha256:input.expectedToolchainSha256,signal});
  else if(suite==='java-jit-translation')result=await observeJavaJitTranslation({revisionSha256:input.revisionSha256,expectedToolchainSha256:input.expectedToolchainSha256,signal});
  else if(suite==='native-deadline')result=await observeNativeDeadline({language,revisionSha256:input.revisionSha256,expectedToolchainSha256:input.expectedToolchainSha256,signal});
  else if(suite==='native-runtime-protocol')result=await observeNativeRuntimeProtocol({language,revisionSha256:input.revisionSha256,expectedToolchainSha256:input.expectedToolchainSha256,signal});
  else if(suite==='native-concurrency')result=await observeNativeConcurrency({language,revisionSha256:input.revisionSha256,expectedToolchainSha256:input.expectedToolchainSha256,signal});
  else if(suite==='hdl-timing')result=await observeFixedHdlDeadline({language,revisionSha256:input.revisionSha256,expectedToolchainSha256:input.expectedToolchainSha256,signal});
  else if(suite==='native-macro-origin')result=await observeFixedNativeMacro({language,revisionSha256:input.revisionSha256,expectedToolchainSha256:input.expectedToolchainSha256,signal});
  else if(suite==='generated-typescript')result=await observeFixedGeneratedTypeScript({revisionSha256:input.revisionSha256,expectedToolchainSha256:input.expectedToolchainSha256,signal});
  else if(suite==='translation-validation')result=await observeNativeTranslationValidation({language,revisionSha256:input.revisionSha256,expectedToolchainSha256:input.expectedToolchainSha256,signal});
  else if(suite==='numerical-contract')result=await observeNativeNumericalContract({language,revisionSha256:input.revisionSha256,expectedToolchainSha256:input.expectedToolchainSha256,signal});
  else if(suite==='go-python-privacy-boundary')result=await observeFixedGoPythonPrivacyBoundary({revisionSha256:input.revisionSha256,expectedToolchainSha256:input.expectedToolchainSha256,signal});
  else if(suite==='cross-language-flow')result=await observeCrossLanguageInformationFlow(input);
  else if(suite==='local-dependency')result=await runFixedDependencySimulation({language,revisionSha256:input.revisionSha256,expectedToolchainSha256:input.expectedToolchainSha256,signal});
  else if(language==='webassembly')result=await observeWasmHostContract(input);
  else if(language==='protobuf')result=await observeProtobufCrossRuntime(input);
  else if(language==='java')result=fixture.kind==='abi'?await observeNativeJniAbi(input):await observeNativeJniResources(input);
  else result=fixture.kind==='abi'?await observeNativeCrossRuntimeAbi({...input,language}):await observeNativeCrossRuntimeResources({...input,language});
  reports.push({...fixture,result});
 }
 return validateReport(reports,e);
}
function validateReport(reports,e){
 const expected=cases(e.manifest.languageId,dependencySuite(e));
 if(!Array.isArray(reports)||reports.length!==expected.length||Buffer.byteLength(JSON.stringify(reports))>200000)throw Error('Native fixture report mismatch');
 for(const [index,row] of reports.entries()){
  const {kind,fixtureId,expectedStatus,result}=row,fixture=expected[index];
  if(kind!==fixture.kind||fixtureId!==fixture.fixtureId||expectedStatus!==fixture.expectedStatus||!result||result.status==='BLOCKED'||
     result.executedCustomerSource!==false||result.productionReady!==false||result.deploymentAuthorized!==false||
     result.scope?.fixtureId!==fixtureId||result.scope?.revisionSha256!==e.manifest.revisionSha256||
     result.scope?.toolchainSha256!==e.manifest.toolchainSha256||!validSha(result.scope?.sourceSha256)||!validSha(result.scope?.configurationSha256))throw Error('Unconfirmed native control');
  const permitted=kind==='go-python-privacy-boundary'?['FIXED_GO_PYTHON_PRIVACY_BOUNDARY_MATCHED']:kind==='script-integer-pipeline'?['FIXED_SCRIPT_INTEGER_PIPELINE_MATCHED']:kind==='native-systems-pipeline'?['FIXED_NATIVE_SYSTEMS_PIPELINE_MATCHED']:kind==='integer-pipeline-runtime'?['FIXED_INTEGER_PIPELINE_RUNTIME_MATCHED']:kind==='native-fuzz'?['FIXED_NATIVE_FUZZ_MATCHED']:kind==='go-race'?['FIXED_GO_RACE_MATCHED']:kind==='v8-jit'?['FIXED_V8_JIT_MATCHED']:kind==='java-jit'?['FIXED_JAVA_JIT_MATCHED']:kind==='native-deadline'?['FIXED_NATIVE_DEADLINE_MATCHED']:kind==='runtime-protocol'?['FIXED_NATIVE_PROTOCOL_MATCHED']:kind==='concurrency'?['FIXED_NATIVE_CONCURRENCY_MATCHED']:kind==='hdl-timing'?['FIXED_HDL_DEADLINE_MATCHED']:kind==='macro'?['FIXED_MACRO_ORIGIN_MATCHED']:kind==='generated'?['FIXED_GENERATED_TYPESCRIPT_MATCHED']:kind==='translation'?['FIXED_TRANSLATION_VALIDATION_MATCHED']:kind==='numerical'?['FIXED_NATIVE_NUMERICAL_CONTRACT_MATCHED','FIXED_NATIVE_NUMERICAL_CONTRACT_MISMATCH']:kind==='cross-flow'?['FIXED_BOUNDARY_FLOW_MATCHED','FIXED_BOUNDARY_FLOW_MISMATCH']:kind==='dependency'?['FIXED_DEPENDENCY_SIMULATION_MATCHED','FIXED_DEPENDENCY_SIMULATION_MISMATCH']:kind==='wasm-host'?['HOST_CONTRACT_MATCHED','HOST_LINK_REJECTED','HOST_CONTRACT_MISMATCH','HOST_EXCEPTION_PROPAGATED','HOST_MEMORY_TRAP']:kind==='wire'?['CROSS_RUNTIME_WIRE_MATCHED','CROSS_RUNTIME_WIRE_MISMATCH','MALFORMED_WIRE_REJECTED','MALFORMED_WIRE_ACCEPTED']:kind==='abi'?['ABI_FIXTURE_MATCHED','ABI_FIXTURE_MISMATCHED','ABI_LAYOUT_MISMATCH','ABI_MISSING_EXPORT','JNI_FIXTURE_MATCHED','JNI_FIXTURE_MISMATCHED','JNI_SIGNATURE_REJECTED','JNI_MISSING_EXPORT']:
   ['RESOURCE_CLEANUP_MATCHED','RESOURCE_LEAK_OBSERVED','RESOURCE_STALE_ACCESS_REJECTED','RESOURCE_FIXTURE_MISMATCHED'];
  if(!permitted.includes(result.status)||kind==='go-python-privacy-boundary'&&!validateFixedGoPythonPrivacyBoundary(result,e.manifest.revisionSha256,e.manifest.toolchainSha256)||kind==='script-integer-pipeline'&&!validateFixedScriptIntegerPipelineReport(result,e.manifest.revisionSha256,e.manifest.toolchainSha256)||kind==='native-systems-pipeline'&&!validateNativeSystemsPipelineReport(result,e.manifest.revisionSha256,e.manifest.toolchainSha256)||kind==='integer-pipeline-runtime'&&!validateFixedIntegerPipelineRuntimeReport(result,e.manifest.revisionSha256,e.manifest.toolchainSha256)||kind==='native-fuzz'&&!validateNativeCoverageFuzzReport(result,e.manifest.languageId,e.manifest.revisionSha256,e.manifest.toolchainSha256)||kind==='go-race'&&!validateFixedGoRaceReport(result,e.manifest.revisionSha256,e.manifest.toolchainSha256)||kind==='v8-jit'&&!validateV8JitTranslationReport(result,e.manifest.revisionSha256,e.manifest.toolchainSha256)||kind==='java-jit'&&!validateJavaJitTranslationReport(result,e.manifest.revisionSha256,e.manifest.toolchainSha256)||kind==='native-deadline'&&!validateNativeDeadlineReport(result,e.manifest.languageId,e.manifest.revisionSha256,e.manifest.toolchainSha256)||kind==='runtime-protocol'&&!validateNativeRuntimeProtocolReport(result,e.manifest.languageId,e.manifest.revisionSha256,e.manifest.toolchainSha256)||kind==='concurrency'&&!validateNativeConcurrencyReport(result,e.manifest.languageId,e.manifest.revisionSha256,e.manifest.toolchainSha256)||kind==='hdl-timing'&&!validateHdlDeadlineReport(result,e.manifest.languageId,e.manifest.revisionSha256,e.manifest.toolchainSha256)||kind==='macro'&&!validateFixedMacroReport(result,e.manifest.languageId,e.manifest.revisionSha256,e.manifest.toolchainSha256)||kind==='generated'&&!validateGeneratedTypeScriptReport(result,e.manifest.revisionSha256,e.manifest.toolchainSha256)||kind==='translation'&&!validateNativeTranslationReport(result,e.manifest.languageId,e.manifest.revisionSha256,e.manifest.toolchainSha256)||kind==='numerical'&&!validateNativeNumericalReport(result,e.manifest.languageId,e.manifest.revisionSha256,e.manifest.toolchainSha256)||kind==='cross-flow'&&(result.boundary?.field!=='payload'||result.boundary?.sourceLanguage!=='javascript'||result.boundary?.destinationLanguage!=='python'||!validSha(result.boundary?.packetSha256)||!validSha(result.boundary?.deliveredValueSha256))||kind==='dependency'&&!validateFixedDependencySimulationReport(result,e.manifest.languageId,e.manifest.revisionSha256,e.manifest.toolchainSha256))throw Error('Unknown or invalid native control status');
 }
 return JSON.parse(JSON.stringify(reports));
}
const payload=body=>Buffer.from('TestLab fixed trusted native runtime fixture review v1\0'+JSON.stringify(body));
const artifactList=reports=>reports[0].result.variants.map(v=>v.artifactSha256);
const validArtifactList=v=>Array.isArray(v)&&v.length===2&&v.every(validSha);
// Simulator-generated artifacts contain process-specific identifiers.
// Compare the exact source-bound temporal trace, while signing both
// separate artifact digest lists and explicitly disclaiming byte-match
// qualification. The collector's list is recorded, not reproduced.
function receiptBody(c,e,reports,activeManifestSha256,collectorArtifactDigests,reviewerArtifactDigests){
 const hdl=dependencySuite(e)==='hdl-timing';
 const comparison=hdl?reports.map(row=>({...row,result:{...row.result,variants:row.result.variants.map(({artifactSha256,...trace})=>trace)}})):reports;
 return {schemaVersion:1,context:c,scope:e.scope,fixtureSha256:e.fixtureSha256,
  activeManifestSha256,reviewerKeySha256:e.reviewerKeySha256,reportSha256:digest(comparison),testId:e.testId,environmentId:e.environmentId,
  ...(hdl?{comparisonScope:'EXACT_CYCLE_TRACE_ONLY',artifactByteReproducibility:'NOT_CLAIMED',collectorArtifactDigests,reviewerArtifactDigests}:{}),
  ...flags(e.manifest.languageId,dependencySuite(e))};
}
export async function signGovernedNativeRuntimeReplay({enrollment,context,activeManifestSha256,reviewerPrivateKey,collectorArtifactDigests,signal}={}){
 if(reviewerPrivateKey?.type!=='private'||reviewerPrivateKey.asymmetricKeyType!=='ed25519'||!validSha(activeManifestSha256))throw Error('Independent native reviewer identity');
 const key=createPublicKey(reviewerPrivateKey),e=await current(enrollment,key,signal),c=contextFor(context,e);
 if(activeManifestSha256!==manifestDigest(e.manifest))throw Error('Native runtime manifest mismatch');
 const hdl=dependencySuite(e)==='hdl-timing';
 if(hdl?!validArtifactList(collectorArtifactDigests):collectorArtifactDigests!==undefined)throw Error('Invalid scoped collector artifact list');
 const reports=await collect(e,signal);await current(e,key,signal);
 const body=receiptBody(c,e,reports,activeManifestSha256,collectorArtifactDigests,hdl?artifactList(reports):undefined);
 return {body,signature:sign(null,payload(body),reviewerPrivateKey).toString('base64')};
}
export function createGovernedNativeRuntimeFixtureProfile({enrollment,governance,reviewerPublicKey,review}={}){
 if(!enrollment||reviewerPublicKey?.type!=='public'||reviewerPublicKey.asymmetricKeyType!=='ed25519'||typeof governance?.assess!=='function'||
 typeof governance?.reviewerIdentity!=='function'||typeof review!=='function')throw Error('Native runtime review enrollment required');
 const e=structuredClone(enrollment),scope=normalizeProjectExecutionScope(e.scope);
 if(!scope||keyDigest(reviewerPublicKey)!==e.reviewerKeySha256||governance.reviewerIdentity()!==e.reviewerKeySha256)throw Error('Native runtime reviewer mismatch');
 const active=()=>{
  const assessed=governance.assess(e.manifest);
  if(assessed.status!=='MATCHED_ACTIVE_MANIFEST'||assessed.generation!==e.manifest.generation||
     assessed.manifestSha256!==manifestDigest(e.manifest)||assessed.executionAuthorized!==false)throw Error('Native runtime governance inactive');
  return assessed.manifestSha256;
 };
 const receiptValid=(receipt,c,reports,m)=>{
  if(!exact(receipt,'body,signature'))return false;
  const hdl=dependencySuite(e)==='hdl-timing',reviewerArtifacts=hdl?receipt.body?.reviewerArtifactDigests:undefined;
  if(hdl&&!validArtifactList(reviewerArtifacts))return false;
  return same(receipt.body,receiptBody(c,e,reports,m,hdl?artifactList(reports):undefined,reviewerArtifacts))&&
   typeof receipt.signature==='string'&&sig.test(receipt.signature)&&Buffer.from(receipt.signature,'base64').toString('base64')===receipt.signature&&
   verify(null,payload(receipt.body),reviewerPublicKey,Buffer.from(receipt.signature,'base64'));
 };
 const observation=(c,reports,receipt)=>({...c,testId:e.testId,environmentId:e.environmentId,evidenceId:'native-runtime:'+c.runId,
  status:reports.every(x=>x.result.status===x.expectedStatus)?'PASSED':'FAILED',reports,receipt,...flags(e.manifest.languageId,dependencySuite(e))});
 return Object.freeze({id:e.id,definitionSha256:e.definitionSha256,testId:e.testId,environmentId:e.environmentId,scope,evidenceKind:flags(e.manifest.languageId,dependencySuite(e)).evidenceKind,
 async execute(context,signal){
  const c=contextFor(context,e);await current(e,reviewerPublicKey,signal);
  const m=active(),reports=await collect(e,signal);
  if(active()!==m)throw Error('Native runtime governance changed');
  const receipt=await review({enrollment:structuredClone(e),context:c,activeManifestSha256:m,...(dependencySuite(e)==='hdl-timing'?{collectorArtifactDigests:artifactList(reports)}:{})},signal);
  assertLive(signal);
  if(!receiptValid(receipt,c,reports,m)||active()!==m)throw Error('Independent native runtime replay mismatch');
  return observation(c,reports,receipt);
 },
 async verify(o,context,signal){
  try{const c=contextFor(context,e);await current(e,reviewerPublicKey,signal);
   const m=active(),reports=validateReport(o?.reports,e);
   return same(o,observation(c,reports,o.receipt))&&receiptValid(o.receipt,c,reports,m)&&active()===m&&!signal?.aborted;
  }catch{return false;}
 }});
}
