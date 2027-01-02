import {createFixedV8CacheSampleAdapter} from './fixed-v8-cache-provenance.js';
import {createFixedJavaGeneratedSampleAdapter} from './fixed-java-generated-origin.js';
import {createFixedGoGeneratedSampleAdapter} from './fixed-go-generated-origin.js';
import {createJavaDependencySampleAdapter} from './java-dependency-review.js';
import {createNativeCDependencySampleAdapter} from './native-c-dependency-review.js';
import {createNativeCPrivacyFlowSampleAdapter} from './native-c-privacy-flow.js';
import {createFixedNativeCPrivacySampleAdapter} from './fixed-native-c-privacy.js';
import {createFixedPythonGeneratedSampleAdapter} from './fixed-python-generated-ast.js';
import {createFixedSystemsObjectSampleAdapter} from './fixed-systems-object-provenance.js';
import {createCSharpPrivacySampleAdapter} from './csharp-privacy-flow.js';
import {createJavaPrivacySampleAdapter} from './java-privacy-flow.js';
import {createGoPrivacySampleAdapter} from './go-privacy-flow.js';
import {integerModelLanguages} from './integer-model-language-registry.js';
import {createFixedJvmLanguageArtifactSampleAdapter} from './fixed-jvm-language-artifact.js';
import {createFixedCSharpIlSampleAdapter} from './fixed-csharp-il-provenance.js';
import {createFixedDartAotSampleAdapter} from './fixed-dart-aot-provenance.js';
import {createFixedRustObjectSampleAdapter} from './fixed-rust-object-provenance.js';
import {createFixedPythonBytecodeSampleAdapter} from './fixed-python-bytecode.js';
import {createCSharpSecuritySampleAdapter} from './csharp-security-intelligence.js';
import {createFixedJavaClassfileSampleAdapter} from './fixed-java-classfile.js';
import {createJavaSecuritySampleAdapter} from './java-security-intelligence.js';
import {createGoSecuritySampleAdapter} from './go-security-intelligence.js';
import {createFiniteSourceSpecificationSampleAdapter} from './finite-source-specification-sample-adapter.js';
import {createLoopProgressSampleAdapter} from './loop-progress-sample-adapter.js';
import {createIntegerPipelineSampleAdapter} from './integer-pipeline-sample-adapter.js';
import {createIntegerIntervalSampleAdapter} from './integer-interval-sample-adapter.js';
import {createHash, createPublicKey} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {isAbsolute} from 'node:path';
import {canonicalGoSample, canonicalGoSyntaxReport, goSyntaxRequest} from './go-sample-assurance.js';
import {summarizeParsedGoDependencies} from './go-submitted-imports.js';
import {createPythonAstAdapter} from './python-ast-adapter.js';
import {createPythonBoundedFlowAdapter} from './python-bounded-flow-adapter.js';
import {createPythonBoundedFlowVmExecutor, createPythonExceptionVmExecutor, createPythonLexicalVmExecutor, createPythonScopeVmExecutor, createPythonStraightVmExecutor, createPythonVmExecutor, straightUsesOk} from './vm-python-ast-runner.js';
import {derivePythonExceptionSuccessors} from './python-exception-successors.js';
import {extractTypeScriptDeclarations, PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256, PINNED_TYPESCRIPT_VERSION} from './typescript-syntax.js';
import {parseJavaScriptGrammar} from './javascript-grammar.js';
import {registerNativeMemoryAnalyzer,observeNativeMemoryAnalyzer} from './native-memory-analyzer.js';
import {observeClosedScriptSecurity} from './typescript-security-intelligence.js';
import {observeSubmittedAsyncSemantics} from './typescript-async-semantics.js';
import {summarizeSubmittedJavaScriptAndTypeScriptProgram} from './typescript-submitted-program.js';
import {submittedTypeExtension, typeCheckSubmittedJavaScriptAndTypeScript, typeCheckSubmittedTypeScript} from './typescript-submitted-typecheck.js';
import {systemsSampleObservation} from './systems-language-frontends.js';
import {scriptingSampleObservation} from './scripting-language-frontends.js';
import {configurationSampleAdapter} from './configuration-frontends.js';
import {querySampleObservation} from './query-language-frontends.js';
import {dartSampleObservation} from './dart-bounded-syntax.js';
import {zigSampleObservation} from './zig-bounded-syntax.js';
import {adaSampleObservation} from './ada-bounded-syntax.js';
import {assemblySampleObservation} from './assembly-bounded-syntax.js';
import {kotlinSampleObservation} from './kotlin-bounded-syntax.js';
import {csharpSampleObservation} from './csharp-bounded-syntax.js';
import {grammarSyntaxSampleAdapter} from './grammar-syntax.js';
import {scalaSampleObservation} from './scala-bounded-syntax.js';

const digest = bytes => createHash('sha256').update(bytes).digest('hex');

function pinnedBinary(binary) {
  if (typeof binary !== 'string' || !isAbsolute(binary) || binary.includes('\0') || binary.split('/').includes('..')) {
    throw Error('Pinned sample worker binary required');
  }
  return binary;
}

export function goSyntaxSampleAdapter({binary} = {}) {
  const worker = pinnedBinary(binary);
  return {
    id: 'isolated-go-1.27.5-syntax',
    language: 'go',
    mode: 'single-file-syntax',
    toolchain: 'go1.27.5',
    passingStatuses: Object.freeze(['PARSED']),
    bind: canonicalGoSample,
    canonicalize: canonicalGoSyntaxReport,
    observe: async bound => observeGoSyntax(worker, [], bound)
  };
}

function observeGoSyntax(worker, args, bound) {
  const output = spawnSync(worker, args, {
    input: JSON.stringify(goSyntaxRequest(bound)),
    encoding: 'utf8', timeout: 5000, maxBuffer: 512 * 1024,
    env: {PATH: '/usr/bin:/bin', LANG: 'C.UTF-8'}, shell: false
  });
  if (output.error || output.status !== 0 || !output.stdout) throw Error('Go syntax worker failed');
  return JSON.parse(output.stdout);
}

function goConcurrencySampleAdapter({binary}={}) {
  const worker=pinnedBinary(binary);
  const statuses=['OBSERVED','PARTIAL','TYPE_ERRORS','BLOCKED','FAILED','TRUNCATED'];
  const evidence=(bound,status,analysisSha256)=>({
    schemaVersion:1,status,sourcePath:bound.path,revisionSha256:bound.revisionSha256,
    sourceSha256:bound.sourceSha256,analysisSha256,toolchain:'go1.27.5',
    scope:'CLOSED_SINGLE_FILE_GO_TYPES',executed:false,raceFreedom:'NOT_PROVED',
  });
  return {
    id:'isolated-go-1.27.5-channel-concurrency',language:'go',mode:'typed-channel-concurrency',
    toolchain:'go1.27.5',passingStatuses:Object.freeze(['OBSERVED']),
    bind(sample) {
      const bound=canonicalGoSample(sample);
      if(bound.source.length<1||bound.source.length>32768)throw Error('Invalid Go concurrency sample size');
      return bound;
    },
    canonicalize(report,bound) {
      if(!statuses.includes(report?.status)||!sha256.test(report.analysisSha256??''))return null;
      const canonical=evidence(bound,report.status,report.analysisSha256);
      return JSON.stringify(report)===JSON.stringify(canonical)?canonical:null;
    },
    async observe(bound) {
      const result=observeGoSyntax(worker,['--concurrency'],bound);
      if(!statuses.includes(result.status)||result.toolchain!=='go1.27.5'||result.executed!==false||
         result.sourcePath!==bound.path||result.sourceSha256!==bound.sourceSha256||
         result.revisionSha256!==bound.revisionSha256||
         (['OBSERVED','PARTIAL'].includes(result.status)&&result.concurrency?.scope!=='CLOSED_SINGLE_FILE_GO_TYPES'))throw Error('Unbound Go concurrency observation');
      return evidence(bound,result.status,digest(JSON.stringify(result)));
    }
  };
}

function nativeMemorySampleAdapter(language){
  const statuses=['FINDINGS_OBSERVED','NO_FINDINGS_OBSERVED','COMPILER_REJECTED','PARTIAL','BLOCKED'];
  const path=language==='c'?'fixture.c':'fixture.cpp';
  const evidence=(bound,status,toolchainSha256,resultSha256)=>({
    schemaVersion:1,status,sourcePath:bound.path,revisionSha256:bound.revisionSha256,sourceSha256:bound.sourceSha256,
    toolchainSha256,resultSha256,scope:'CLOSED_GCC_MEMORY_ANALYZER',executed:false,memorySafetyProved:false,
  });
  return {
    id:'isolated-'+language+'-gcc-memory-analyzer',language,mode:'closed-memory-analyzer',toolchain:'enrolled-gcc-analyzer',
    passingStatuses:Object.freeze(['NO_FINDINGS_OBSERVED']),
    bind(sample){
      if(sample?.path!==path||!(sample.source instanceof Uint8Array)||sample.source.length<1||sample.source.length>8192||
         !sha256.test(sample.revisionSha256??''))throw Error('Invalid memory sample');
      const source=Buffer.from(sample.source);
      if(!Buffer.from(source.toString('utf8')).equals(source))throw Error('Invalid UTF8 memory sample');
      return {path,revisionSha256:sample.revisionSha256,sourceSha256:digest(source),source};
    },
    canonicalize(report,bound){
      if(!statuses.includes(report?.status)||!sha256.test(report.toolchainSha256??'')||!sha256.test(report.resultSha256??''))return null;
      const canonical=evidence(bound,report.status,report.toolchainSha256,report.resultSha256);
      return JSON.stringify(canonical)===JSON.stringify(report)?canonical:null;
    },
    async observe(bound){
      const pin=await registerNativeMemoryAnalyzer({language});
      const result=await observeNativeMemoryAnalyzer({language,path:bound.path,source:Buffer.from(bound.source).toString('utf8'),
        sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
      if(!statuses.includes(result.status)||result.executedCustomerSource!==false||result.memorySafetyProved!==false||
         (result.status!=='BLOCKED'&&(result.scope?.sourceSha256!==bound.sourceSha256||result.scope?.revisionSha256!==bound.revisionSha256)))throw Error('Unbound memory observation');
      return evidence(bound,result.status,pin.toolchainSha256,digest(JSON.stringify(result)));
    }
  };
}

const goFlowEdgeKinds = new Set(['NEXT', 'RETURN', 'TRUE', 'FALSE', 'CONTINUE', 'BREAK', 'FALLTHROUGH', 'CASE', 'DEFAULT', 'LITERAL']);

function validRecordedGoFlow(flow) {
  const nodes = new Map();
  for (let index = 0; index < flow.nodes.length; index += 1) {
    const node = flow.nodes[index];
    if (!node || node.id !== index + 1 || typeof node.kind !== 'string' ||
        !Number.isSafeInteger(node.startByte) || !Number.isSafeInteger(node.endByte) ||
        node.startByte < 0 || node.endByte < node.startByte) return false;
    nodes.set(node.id, node);
  }
  const entries = new Set();
  const listedDefers = new Set();
  for (const region of flow.regions) {
    if (!region || typeof region.name !== 'string' || !Number.isSafeInteger(region.startByte) ||
        region.startByte < 0 || !nodes.has(region.entry) || !nodes.has(region.exit)) return false;
    entries.add(region.entry);
    if (region.defers === undefined) continue;
    if (!Array.isArray(region.defers)) return false;
    for (const id of region.defers) {
      const node = nodes.get(id);
      if (!node || node.kind !== 'DEFER' || listedDefers.has(id)) return false;
      listedDefers.add(id);
    }
  }
  for (const node of nodes.values()) {
    if (node.kind === 'DEFER' && !listedDefers.has(node.id)) return false;
  }
  for (const edge of flow.edges) {
    if (!edge || !nodes.has(edge.from) || !nodes.has(edge.to) || !goFlowEdgeKinds.has(edge.kind)) return false;
    if (edge.kind === 'LITERAL' && !entries.has(edge.to)) return false;
  }
  return true;
}

function goSyntacticFlowSampleAdapter(options) {
  const parser = goSyntaxSampleAdapter(options);
  const worker = pinnedBinary(options?.binary);
  const statuses = ['RECORDED', 'UNMODELED', 'TRUNCATED', 'SYNTAX_ERROR'];
  const evidence = (bound, status, flowSha256) => ({
    schemaVersion: 1, status, scope: 'SINGLE_FILE_NAMED_FUNCTION_STATEMENT_SUCCESSORS',
    sourcePath: bound.path, sourceSha256: bound.sourceSha256, revisionSha256: bound.revisionSha256,
    flowSha256, executed: false, toolchain: parser.toolchain, semanticAnalysis: 'NOT_IMPLEMENTED',
    reachability: 'NOT_DECIDED', dataFlow: 'NOT_IMPLEMENTED', proof: 'NOT_A_PROOF',
  });
  return {
    id: 'isolated-go-1.27.5-syntactic-control-flow',
    language: 'go', mode: 'single-file-syntactic-control-flow', toolchain: parser.toolchain,
    passingStatuses: Object.freeze(['RECORDED']),
    bind: parser.bind,
    canonicalize(report, bound) {
      if (!statuses.includes(report?.status) ||
          (report.status === 'SYNTAX_ERROR'
            ? report.flowSha256 !== null
            : typeof report.flowSha256 !== 'string' || !sha256.test(report.flowSha256))) return null;
      const canonical = evidence(bound, report.status, report.flowSha256);
      return JSON.stringify(canonical) === JSON.stringify(report) ? canonical : null;
    },
    async observe(bound) {
      const {flow, ...syntax} = observeGoSyntax(worker, ['--control-flow'], bound);
      if (!parser.canonicalize(syntax, bound)) throw Error('Go syntax evidence did not match the submitted file');
      if (syntax.status === 'FAILED') return evidence(bound, 'SYNTAX_ERROR', null);
      if (!['RECORDED', 'UNMODELED', 'TRUNCATED'].includes(flow?.status) ||
          !Array.isArray(flow.nodes) || !Array.isArray(flow.edges) || !Array.isArray(flow.regions) ||
          flow.nodes.length > 400 || flow.edges.length > 800 || flow.regions.length > 400 ||
          (flow.status !== 'RECORDED' && (flow.nodes.length || flow.edges.length || flow.regions.length)) ||
          (flow.status === 'RECORDED' && !validRecordedGoFlow(flow))) {
        throw Error('Invalid Go control-flow evidence');
      }
      return evidence(bound, flow.status, digest(JSON.stringify(flow)));
    },
  };
}

function canonicalScriptSyntaxReport(report, bound, language, grammar) {
  try {
    if (!report || report.schemaVersion !== 1 || report.executed !== false || report.semanticAnalysis !== 'NOT_IMPLEMENTED' ||
        report.language !== language || report.languageVersion !== `typescript@${PINNED_TYPESCRIPT_VERSION}` ||
        report.sourcePath !== bound.path || report.sourceSha256 !== bound.sourceSha256 ||
        report.sourceBytes !== bound.source.length || report.status !== report.parseStatus ||
        !['PARSED', 'FAILED', 'UNSUPPORTED'].includes(report.parseStatus) ||
        report.compiler?.name !== 'typescript' || report.compiler.version !== PINNED_TYPESCRIPT_VERSION ||
        report.compiler.implementationSha256 !== PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256 ||
        report.coverage?.jsx !== 'UNSUPPORTED' || report.coverage?.typeChecking !== 'NOT_IMPLEMENTED' ||
        report.coverage?.semanticAnalysis !== 'NOT_IMPLEMENTED' || report.coverage?.grammar !== grammar) {
      return null;
    }
    const canonical = {
      schemaVersion: 1, status: report.status, parseStatus: report.parseStatus, sourcePath: report.sourcePath,
      sourceSha256: report.sourceSha256, sourceBytes: report.sourceBytes, language: report.language,
      languageVersion: report.languageVersion, executed: false, semanticAnalysis: 'NOT_IMPLEMENTED',
      topLevelNodes: report.topLevelNodes, symbols: report.symbols, dependencies: report.dependencies,
      completedCapabilities: report.completedCapabilities, diagnostics: report.diagnostics,
      compiler: report.compiler, coverage: report.coverage
    };
    return JSON.stringify(canonical) === JSON.stringify(report) ? canonical : null;
  } catch {
    return null;
  }
}

export function typeScriptSyntaxSampleAdapter() {
  return scriptSyntaxSampleAdapter(false);
}

function scriptSyntaxSampleAdapter(javaScript) {
  const language = javaScript ? 'javascript' : 'typescript';
  const grammar = javaScript ? 'TYPESCRIPT_6.0.3_JAVASCRIPT_SYNTAX' : 'TYPESCRIPT_6.0.3_PARSE_ONLY';
  const extensions = javaScript ? ['.js', '.mjs', '.cjs'] : ['.ts', '.mts', '.cts'];
  const parse = javaScript ? parseJavaScriptGrammar : extractTypeScriptDeclarations;
  return {
    id: `isolated-${language}-6.0.3-syntax`,
    language,
    mode: 'single-file-syntax',
    toolchain: `typescript@${PINNED_TYPESCRIPT_VERSION}`,
    passingStatuses: Object.freeze(['PARSED']),
    bind(sample) {
      const source = sample?.source;
      const path = sample?.path;
      if (typeof path !== 'string' || !extensions.includes(path.slice(path.lastIndexOf('.'))) ||
          path.length > 4096 || path.includes('\\') || path.includes('\0') ||
          path.split('/').some(part => !part || part === '.' || part === '..') ||
          typeof sample?.revisionSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(sample.revisionSha256) ||
          !(source instanceof Uint8Array) || source.length < 1 || source.length > 1024 * 1024) {
        throw Error(`Invalid immutable ${language} sample`);
      }
      const bytes = Buffer.from(source);
      new TextDecoder('utf-8', {fatal: true}).decode(bytes);
      return Object.freeze({path, revisionSha256: sample.revisionSha256, sourceSha256: digest(bytes), source: bytes});
    },
    canonicalize: (report, bound) => canonicalScriptSyntaxReport(report, bound, language, grammar),
    async observe(bound) {
      return parse(new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bound.source), bound.path);
    }
  };
}

const packagePathPattern = /^[A-Za-z0-9][A-Za-z0-9._~-]*(?:\/[A-Za-z0-9][A-Za-z0-9._~-]*){0,16}$/;
const typeStatuses = new Set(['CHECKED', 'TYPE_ERRORS', 'UNRESOLVED_IMPORTS', 'SYNTAX_ERROR', 'UNSUPPORTED_LAYOUT', 'TRUNCATED']);
const packageStatuses = new Set(['CHECKED', 'TYPE_ERRORS', 'UNRESOLVED_IMPORTS']);

function validGoPath(path) {
  if (typeof path !== 'string' || path.length < 4 || path.length > 4096 || path.includes('\\') || path.includes('\0') ||
      !path.endsWith('.go') || path.endsWith('_test.go')) return false;
  for (let index = 0; index < path.length; index += 1) {
    const code = path.charCodeAt(index);
    if (code < 32 || code === 127) return false;
  }
  return path.split('/').every(part => part && part !== '.' && part !== '..');
}

function submittedTypeManifest(source) {
  const text = new TextDecoder('utf-8', {fatal: true}).decode(source);
  const parsed = JSON.parse(text);
  if (!parsed || parsed.schemaVersion !== 1 || typeof parsed.modulePath !== 'string' ||
      parsed.modulePath.length > 256 || !packagePathPattern.test(parsed.modulePath) ||
      !Array.isArray(parsed.files) || parsed.files.length < 1 || parsed.files.length > 32) {
    throw Error('Invalid submitted Go type manifest');
  }
  const seen = new Set();
  let total = 0;
  const files = parsed.files.map(file => {
    if (!validGoPath(file?.path) || typeof file.sourceBase64 !== 'string' || seen.has(file.path)) {
      throw Error('Invalid submitted Go type manifest');
    }
    const bytes = Buffer.from(file.sourceBase64, 'base64');
    if (bytes.length < 1 || bytes.length > 64 * 1024 || bytes.toString('base64') !== file.sourceBase64) {
      throw Error('Invalid submitted Go type manifest');
    }
    total += bytes.length;
    new TextDecoder('utf-8', {fatal: true}).decode(bytes);
    seen.add(file.path);
    return {path: file.path, sourceSha256: digest(bytes), sourceBase64: file.sourceBase64};
  });
  if (total > 512 * 1024) throw Error('Invalid submitted Go type manifest');
  files.sort((left, right) => left.path < right.path ? -1 : left.path > right.path ? 1 : 0);
  const canonical = Buffer.from(JSON.stringify({schemaVersion: 1, modulePath: parsed.modulePath, files}));
  return {modulePath: parsed.modulePath, files, canonical};
}

function canonicalSubmittedTypeReport(report, bound) {
  try {
    const manifest = JSON.parse(Buffer.from(bound.source).toString('utf8'));
    const reason = report?.reason;
    const reasoned = {
      SYNTAX_ERROR: 'SUBMITTED_SOURCE_NOT_PARSED',
      TRUNCATED: 'AST_NODE_BUDGET_EXCEEDED'
    };
    if (!report || report.schemaVersion !== 1 || !typeStatuses.has(report.status) || report.executed !== false ||
        report.scope !== 'EXPLICIT_SUBMITTED_GO_FILES' || report.toolchain !== 'go1.27.5' || report.target !== 'gc/amd64' ||
        report.buildSelection !== 'NOT_EVALUATED' || report.modulePath !== manifest.modulePath ||
        report.revisionSha256 !== bound.revisionSha256 || report.semanticAnalysis !== undefined) return null;
    if (['CHECKED', 'TYPE_ERRORS', 'UNRESOLVED_IMPORTS'].includes(report.status)) {
      if (reason !== undefined) return null;
    } else if (report.status === 'UNSUPPORTED_LAYOUT') {
      if (!['INVALID_PACKAGE_DIRECTORY', 'PACKAGE_NAME_CONFLICT'].includes(reason)) return null;
    } else if (reason !== reasoned[report.status]) return null;
    if (!Array.isArray(report.files) || report.files.length !== manifest.files.length ||
        !Array.isArray(report.packages) || report.packages.length > 32 ||
        !Array.isArray(report.diagnostics) || report.diagnostics.length > 20 ||
        !Number.isSafeInteger(report.omittedDiagnostics) || report.omittedDiagnostics < 0 || report.omittedDiagnostics > 100000) {
      return null;
    }
    const files = [];
    for (let index = 0; index < manifest.files.length; index += 1) {
      const file = report.files[index];
      if (file?.path !== manifest.files[index].path || file.sourceSha256 !== manifest.files[index].sourceSha256) return null;
      files.push({path: file.path, sourceSha256: file.sourceSha256});
    }
    const packages = [];
    const seen = new Set();
    for (const item of report.packages) {
      if (typeof item?.packagePath !== 'string' || !packagePathPattern.test(item.packagePath) || seen.has(item.packagePath) ||
          !packageStatuses.has(item.status) ||
          !(item.packagePath === manifest.modulePath || item.packagePath.startsWith(manifest.modulePath + '/'))) return null;
      seen.add(item.packagePath);
      packages.push({packagePath: item.packagePath, status: item.status});
    }
    const packageOrder = [...packages].sort((left, right) => left.packagePath < right.packagePath ? -1 : 1);
    if (JSON.stringify(packages) !== JSON.stringify(packageOrder)) return null;
    if (report.status === 'CHECKED' && (packages.length < 1 || packages.some(item => item.status !== 'CHECKED') ||
        report.diagnostics.length !== 0 || report.omittedDiagnostics !== 0)) return null;
    if (report.status === 'TYPE_ERRORS' && !packages.some(item => item.status === 'TYPE_ERRORS')) return null;
    if (report.status === 'UNRESOLVED_IMPORTS' && !packages.some(item => item.status === 'UNRESOLVED_IMPORTS')) return null;
    const diagnostics = [];
    for (const item of report.diagnostics) {
      const {fileIndex, byteOffset, line, byteColumn} = item ?? {};
      if (![fileIndex, byteOffset, line, byteColumn].every(Number.isInteger) ||
          fileIndex < 0 || fileIndex >= files.length || byteOffset < 0 || line < 1 || byteColumn < 1 ||
          Object.keys(item).length !== 4) return null;
      diagnostics.push({fileIndex, byteOffset, line, byteColumn});
    }
    const canonical = {
      schemaVersion: 1, status: report.status, ...(reason === undefined ? {} : {reason}),
      scope: report.scope, toolchain: report.toolchain, target: report.target, buildSelection: report.buildSelection,
      modulePath: report.modulePath, revisionSha256: report.revisionSha256, files, packages, diagnostics,
      omittedDiagnostics: report.omittedDiagnostics, executed: false
    };
    return JSON.stringify(canonical) === JSON.stringify(report) ? canonical : null;
  } catch {
    return null;
  }
}

function bindSubmittedGoManifest(sample, path) {
  if (sample?.path !== path || typeof sample.revisionSha256 !== 'string' ||
      !/^[a-f0-9]{64}$/.test(sample.revisionSha256) || !(sample.source instanceof Uint8Array) ||
      sample.source.length < 2 || sample.source.length > 1024 * 1024) {
    throw Error('Invalid submitted Go type manifest');
  }
  const manifest = submittedTypeManifest(Buffer.from(sample.source));
  return Object.freeze({
    path, revisionSha256: sample.revisionSha256,
    sourceSha256: digest(manifest.canonical), source: manifest.canonical
  });
}

export function goSubmittedTypesSampleAdapter({binary} = {}) {
  const worker = pinnedBinary(binary);
  return {
    id: 'isolated-go-1.27.5-submitted-types',
    language: 'go',
    mode: 'submitted-module-types',
    toolchain: 'go1.27.5',
    passingStatuses: Object.freeze(['CHECKED']),
    bind: sample => bindSubmittedGoManifest(sample, 'submitted-types.json'),
    canonicalize: canonicalSubmittedTypeReport,
    observe: async bound => observeSubmittedGo(worker, '--submitted-types', bound)
  };
}

function observeSubmittedGo(worker, mode, bound) {
  const manifest = submittedTypeManifest(Buffer.from(bound.source));
  const output = spawnSync(worker, [mode], {
    input: JSON.stringify({
      schemaVersion: 1, modulePath: manifest.modulePath, revisionSha256: bound.revisionSha256, files: manifest.files
    }),
    encoding: 'utf8', timeout: 5000, maxBuffer: 512 * 1024,
    env: {PATH: '/usr/bin:/bin', LANG: 'C.UTF-8'}, shell: false
  });
  if (output.error || output.status !== 0 || !output.stdout) throw Error('Go submitted-type worker failed');
  return JSON.parse(output.stdout);
}

function validGoBindingStatus(status, typeStatus) {
  return typeStatus === 'CHECKED'
    ? status === 'RECORDED' || status === 'TRUNCATED'
    : status === 'NOT_APPLICABLE' && typeStatuses.has(typeStatus);
}

function goSubmittedBindingsSampleAdapter({binary} = {}) {
  const worker = pinnedBinary(binary);
  const toolchain = 'go1.27.5';
  const evidence = (bound, status, typeStatus, bindingsSha256) => ({
    schemaVersion: 1, status, typeStatus, scope: 'SUBMITTED_USE_DECLARATION_BINDINGS',
    sourceSha256: bound.sourceSha256, revisionSha256: bound.revisionSha256, bindingsSha256,
    toolchain, buildSelection: 'NOT_EVALUATED', executed: false, semanticAnalysis: 'NOT_IMPLEMENTED',
    reachingDefinitions: 'NOT_DECIDED', proof: 'NOT_A_PROOF',
  });
  return {
    id: 'isolated-go-1.27.5-submitted-bindings',
    language: 'go',
    mode: 'submitted-identifier-bindings',
    toolchain,
    passingStatuses: Object.freeze(['RECORDED']),
    bind: sample => bindSubmittedGoManifest(sample, 'submitted-go-bindings.json'),
    canonicalize(report, bound) {
      if (!report || !validGoBindingStatus(report.status, report.typeStatus) ||
          typeof report.bindingsSha256 !== 'string' || !sha256.test(report.bindingsSha256)) return null;
      const canonical = evidence(bound, report.status, report.typeStatus, report.bindingsSha256);
      return JSON.stringify(canonical) === JSON.stringify(report) ? canonical : null;
    },
    async observe(bound) {
      const {bindings, ...typed} = observeSubmittedGo(worker, '--submitted-bindings', bound);
      if (!canonicalSubmittedTypeReport(typed, bound) || !validGoBindingStatus(bindings?.status, typed.status) ||
          !Array.isArray(bindings.uses) || bindings.uses.length > 2000 ||
          (bindings.status !== 'RECORDED' && bindings.uses.length)) throw Error('Invalid Go identifier binding evidence');

      const sizes = submittedTypeManifest(bound.source).files.map(file => Buffer.from(file.sourceBase64, 'base64').length);
      const validLocation = item => Number.isInteger(item?.fileIndex) && Number.isInteger(item.byteOffset) &&
        item.fileIndex >= 0 && item.fileIndex < sizes.length && item.byteOffset >= 0 &&
        item.byteOffset < sizes[item.fileIndex] && Object.keys(item).length === 2;
      let previous;
      for (const {use, declaration} of bindings.uses) {
        if (!validLocation(use) || (declaration !== null && !validLocation(declaration)) ||
            (previous && (use.fileIndex < previous.fileIndex ||
              (use.fileIndex === previous.fileIndex && use.byteOffset <= previous.byteOffset)))) {
          throw Error('Invalid Go identifier binding location');
        }
        previous = use;
      }
      return evidence(bound, bindings.status, typed.status, digest(JSON.stringify(bindings)));
    }
  };
}

function goSubmittedDependenciesSampleAdapter(options) {
  const parser = goSyntaxSampleAdapter(options);
  const report = (bound, status, graphSha256) => ({
    schemaVersion: 1, status, scope: 'SUBMITTED_PACKAGE_IMPORT_DECLARATIONS',
    sourceSha256: bound.sourceSha256, revisionSha256: bound.revisionSha256,
    graphSha256, executed: false, toolchain: parser.toolchain,
    buildSelection: 'NOT_EVALUATED', semanticAnalysis: 'NOT_IMPLEMENTED', proof: 'NOT_A_PROOF',
  });
  return {
    id: 'isolated-go-1.27.5-submitted-dependencies',
    language: 'go',
    mode: 'submitted-package-dependencies',
    toolchain: parser.toolchain,
    passingStatuses: Object.freeze(['RECORDED']),
    bind: sample => bindSubmittedGoManifest(sample, 'submitted-go-dependencies.json'),
    canonicalize(candidate, bound) {
      if (!['RECORDED', 'PARTIAL', 'CYCLE_OBSERVED', 'SYNTAX_ERROR'].includes(candidate?.status) ||
          (candidate.status === 'SYNTAX_ERROR'
            ? candidate.graphSha256 !== null
            : typeof candidate.graphSha256 !== 'string' || !sha256.test(candidate.graphSha256))) return null;
      const canonical = report(bound, candidate.status, candidate.graphSha256);
      return JSON.stringify(canonical) === JSON.stringify(candidate) ? canonical : null;
    },
    async observe(bound) {
      const {modulePath, files} = submittedTypeManifest(bound.source);
      const reports = [];
      for (const file of files) {
        const input = parser.bind({
          path: file.path, revisionSha256: bound.revisionSha256, source: Buffer.from(file.sourceBase64, 'base64'),
        });
        const parsed = parser.canonicalize(await parser.observe(input), input);
        if (!parsed) throw Error('Go parser evidence did not match the submitted file');
        reports.push(parsed);
      }
      if (reports.some(parsed => parsed.status === 'FAILED')) return report(bound, 'SYNTAX_ERROR', null);
      const analysis = summarizeParsedGoDependencies({modulePath, revisionSha256: bound.revisionSha256, files, reports});
      return report(bound, analysis.graph.status, digest(JSON.stringify(analysis)));
    },
  };
}

function typescriptRelativePath(path) {
  return typeof path === 'string' && path.length > 0 && path.length <= 4096 && !path.startsWith('/') &&
    !path.includes('\\') && !/[\u0000-\u001f\u007f]/.test(path) &&
    path.split('/').every(part => part && part !== '.' && part !== '..');
}

function submittedTypeScriptManifest(source) {
  const parsed = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(source));
  if (!parsed || parsed.schemaVersion !== 1 || !Array.isArray(parsed.files) ||
      parsed.files.length < 1 || parsed.files.length > 32) {
    throw Error('Invalid submitted TypeScript manifest');
  }
  const seen = new Set();
  let total = 0;
  const files = parsed.files.map(file => {
    if (!typescriptRelativePath(file?.path) || typeof file.source !== 'string' || seen.has(file.path)) {
      throw Error('Invalid submitted TypeScript manifest');
    }
    const bytes = Buffer.byteLength(file.source);
    if (bytes < 1 || bytes > 1024 * 1024) throw Error('Invalid submitted TypeScript manifest');
    total += bytes;
    seen.add(file.path);
    return {path: file.path, source: file.source};
  });
  if (total > 1024 * 1024) throw Error('Invalid submitted TypeScript manifest');
  files.sort((left, right) => left.path < right.path ? -1 : left.path > right.path ? 1 : 0);
  let bindings;
  if (parsed.bindings != null) {
    if (typeof parsed.bindings !== 'object' || Array.isArray(parsed.bindings)) throw Error('Invalid submitted TypeScript manifest');
    bindings = {};
    for (const specifier of Object.keys(parsed.bindings).sort()) {
      const target = parsed.bindings[specifier];
      if (typeof specifier !== 'string' || specifier.length < 1 || specifier.length > 4096 ||
          specifier.startsWith('./') || specifier.startsWith('../') || specifier.includes('\\') || specifier.includes('\0') ||
          !typescriptRelativePath(target) || !seen.has(target) || Object.hasOwn(bindings, specifier)) {
        throw Error('Invalid submitted TypeScript manifest');
      }
      bindings[specifier] = target;
    }
    if (Object.keys(bindings).length > 32) throw Error('Invalid submitted TypeScript manifest');
    if (!Object.keys(bindings).length) bindings = undefined;
  }
  const canonical = Buffer.from(JSON.stringify({schemaVersion: 1, files, ...(bindings ? {bindings} : {})}));
  return {files, bindings, canonical};
}

function canonicalSubmittedTypeScriptReport(report, bound, includeJavaScript) {
  try {
    const manifest = JSON.parse(Buffer.from(bound.source).toString('utf8'));
    const language = includeJavaScript ? 'javascript-typescript' : 'typescript';
    const allowed = new Set(['CHECKED', 'FAILED', 'UNRESOLVED_REMAINS', 'UNSUPPORTED']);
    if (!report || report.schemaVersion !== 1 || report.status !== report.typeStatus || !allowed.has(report.status) ||
        report.executed !== false || report.semanticAnalysis !== 'NOT_IMPLEMENTED' || report.language !== language ||
        report.languageVersion !== `typescript@${PINNED_TYPESCRIPT_VERSION}` ||
        report.compiler?.name !== 'typescript' || report.compiler.version !== PINNED_TYPESCRIPT_VERSION ||
        report.compiler.implementationSha256 !== PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256 ||
        !Array.isArray(report.files) || !Array.isArray(report.diagnostics) || report.diagnostics.length > 20) return null;
    const expected = new Set(manifest.files.map(file => file.path));
    if (report.files.length !== expected.size) return null;
    const seen = new Set();
    const files = [];
    for (const file of report.files) {
      const supported = typeof file?.path === 'string' && submittedTypeExtension(file.path, includeJavaScript) !== null;
      if (!expected.has(file?.path) || seen.has(file.path) || !['CHECKED', 'FAILED', 'UNSUPPORTED'].includes(file.status) ||
          (supported && file.status === 'UNSUPPORTED') || (!supported && file.status !== 'UNSUPPORTED')) return null;
      seen.add(file.path);
      files.push({path: file.path, status: file.status});
    }
    const diagnostics = [];
    for (const item of report.diagnostics) {
      if (item?.severity !== 'error' || !Number.isSafeInteger(item.code) || item.code < 0 ||
          !(item.path === null || expected.has(item.path)) || typeof item.message !== 'string' ||
          item.message.length < 1 || item.message.length > 180 ||
          !Number.isSafeInteger(item.start) || item.start < 0 || !Number.isSafeInteger(item.length) || item.length < 0 ||
          Object.keys(item).length !== 6) return null;
      diagnostics.push({severity: 'error', code: item.code, path: item.path, message: item.message, start: item.start, length: item.length});
    }
    const sourceBytes = manifest.files.reduce((sum, file) => sum + Buffer.byteLength(file.source), 0);
    if (report.sourceBytes !== sourceBytes || !Number.isSafeInteger(report.coverage?.omittedLibTypes) ||
        report.coverage.omittedLibTypes < 0 || !Number.isSafeInteger(report.coverage.omittedDiagnostics) ||
        report.coverage.omittedDiagnostics < 0 || report.coverage.omittedDiagnostics > 100000) return null;
    if (report.status === 'CHECKED' && (files.some(file => file.status !== 'CHECKED') || diagnostics.length || report.coverage.omittedDiagnostics)) return null;
    if (report.status === 'FAILED' && !diagnostics.length && !report.coverage.omittedDiagnostics) return null;
    if (report.status === 'UNRESOLVED_REMAINS' && (files.every(file => file.status !== 'UNSUPPORTED') ||
        files.some(file => file.status === 'FAILED') || diagnostics.length || report.coverage.omittedDiagnostics)) return null;
    if (report.status === 'UNSUPPORTED' && (files.some(file => file.status !== 'UNSUPPORTED') || diagnostics.length)) return null;
    const canonical = {
      schemaVersion: 1, status: report.status, typeStatus: report.typeStatus, executed: false,
      semanticAnalysis: 'NOT_IMPLEMENTED', files, diagnostics, sourceBytes, language,
      languageVersion: report.languageVersion,
      compiler: {
        name: 'typescript', version: PINNED_TYPESCRIPT_VERSION,
        implementationSha256: PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256
      },
      coverage: {
        scope: 'SUBMITTED_SET', typeChecking: includeJavaScript ? 'SUBMITTED_SET_CHECK_JS_NO_LIB' : 'SUBMITTED_SET_NO_LIB',
        moduleResolution: 'SUBMITTED_RELATIVE_OR_CALLER_BOUND', hostFilesystem: 'NOT_READ',
        omittedLibTypes: report.coverage.omittedLibTypes, omittedDiagnostics: report.coverage.omittedDiagnostics,
        libTypes: 'OMITTED', jsx: 'UNSUPPORTED', semanticAnalysis: 'NOT_IMPLEMENTED',
        catalogSemanticAnalysis: 'NOT_IMPLEMENTED'
      }
    };
    if (report.coverage.scope !== canonical.coverage.scope || report.coverage.typeChecking !== canonical.coverage.typeChecking ||
        report.coverage.moduleResolution !== canonical.coverage.moduleResolution ||
        report.coverage.hostFilesystem !== canonical.coverage.hostFilesystem || report.coverage.libTypes !== 'OMITTED' ||
        report.coverage.jsx !== 'UNSUPPORTED' || report.coverage.semanticAnalysis !== 'NOT_IMPLEMENTED' ||
        report.coverage.catalogSemanticAnalysis !== 'NOT_IMPLEMENTED') return null;
    return JSON.stringify(canonical) === JSON.stringify(report) ? canonical : null;
  } catch {
    return null;
  }
}

export function typeScriptSubmittedTypesSampleAdapter() {
  return submittedTypesSampleAdapter(false);
}

function submittedTypesSampleAdapter(includeJavaScript) {
  const path = includeJavaScript ? 'submitted-javascript-typescript.json' : 'submitted-typescript.json';
  const checkTypes = includeJavaScript ? typeCheckSubmittedJavaScriptAndTypeScript : typeCheckSubmittedTypeScript;
  return {
    id: includeJavaScript ? 'isolated-js-ts-6.0.3-submitted-types' : 'isolated-typescript-6.0.3-submitted-types',
    language: includeJavaScript ? 'javascript-typescript' : 'typescript',
    mode: 'submitted-set-types',
    toolchain: `typescript@${PINNED_TYPESCRIPT_VERSION}`,
    passingStatuses: Object.freeze(['CHECKED']),
    bind(sample) {
      if (sample?.path !== path || typeof sample.revisionSha256 !== 'string' ||
          !/^[a-f0-9]{64}$/.test(sample.revisionSha256) || !(sample.source instanceof Uint8Array) ||
          sample.source.length < 2 || sample.source.length > 1024 * 1024) {
        throw Error('Invalid submitted TypeScript manifest');
      }
      const manifest = submittedTypeScriptManifest(Buffer.from(sample.source));
      return Object.freeze({
        path, revisionSha256: sample.revisionSha256,
        sourceSha256: digest(manifest.canonical), source: manifest.canonical
      });
    },
    canonicalize: (report, bound) => canonicalSubmittedTypeScriptReport(report, bound, includeJavaScript),
    async observe(bound) {
      const manifest = submittedTypeScriptManifest(Buffer.from(bound.source));
      return checkTypes(manifest.files, manifest.bindings);
    }
  };
}

function mixedProgramSampleAdapter() {
  const types = submittedTypesSampleAdapter(true);
  const evidence = (bound, status, analysisSha256) => ({
    schemaVersion: 1, status,
    sourceSha256: bound.sourceSha256, revisionSha256: bound.revisionSha256,
    analysisSha256, compilerVersion: PINNED_TYPESCRIPT_VERSION,
    compilerSha256: PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,
    scope: 'SUBMITTED_SET', executed: false, semanticAnalysis: 'NOT_IMPLEMENTED',
    implementationLinked: false, proof: 'NOT_A_PROOF', wholeSystem: 'NOT_ASSURED',
  });
  return {
    id: 'isolated-js-ts-6.0.3-submitted-program',
    language: types.language,
    mode: 'submitted-set-program-observations',
    toolchain: types.toolchain,
    passingStatuses: Object.freeze(['BOUNDED']),
    bind: types.bind,
    canonicalize(report, bound) {
      if (!['BOUNDED', 'UNRESOLVED_REMAINS'].includes(report?.status) ||
          typeof report.analysisSha256 !== 'string' || !sha256.test(report.analysisSha256)) return null;
      // Compare every field while accepting only the bound source and fixed scope.
      const canonical = evidence(bound, report.status, report.analysisSha256);
      return JSON.stringify(canonical) === JSON.stringify(report) ? canonical : null;
    },
    async observe(bound) {
      const manifest = submittedTypeScriptManifest(Buffer.from(bound.source));
      const analysis = summarizeSubmittedJavaScriptAndTypeScriptProgram(manifest.files, manifest.bindings);
      return evidence(bound, analysis.status, digest(JSON.stringify(analysis)));
    }
  };
}

function scriptSecuritySampleAdapter() {
  const statuses=['FINDINGS_OBSERVED','NO_FINDINGS_OBSERVED','PARTIAL','COMPILER_REJECTED','BLOCKED'];
  const evidence=(bound,status,analysisSha256)=>({
    schemaVersion:1,status,path:bound.path,revisionSha256:bound.revisionSha256,sourceSha256:bound.sourceSha256,
    compilerVersion:PINNED_TYPESCRIPT_VERSION,compilerSha256:PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,
    analysisSha256,scope:'CLOSED_SCRIPT_DYNAMIC_CODE_OBSERVATIONS',executed:false,securityProved:false,
  });
  return {
    id:'isolated-js-ts-6.0.3-dynamic-code-observations',language:'javascript-typescript',
    mode:'closed-script-dynamic-code-observations',toolchain:'typescript@6.0.3',
    passingStatuses:Object.freeze(['NO_FINDINGS_OBSERVED']),
    bind(sample){
      if(typeof sample?.path!=='string'||sample.path.length>256||
         !/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.(?:ts|js)$/.test(sample.path)||
         !sha256.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||
         sample.source.length<1||sample.source.length>32768)throw Error('Invalid immutable script security sample');
      const source=Buffer.from(sample.source);
      if(!Buffer.from(source.toString('utf8')).equals(source))throw Error('Invalid UTF-8 script security sample');
      return {path:sample.path,revisionSha256:sample.revisionSha256,sourceSha256:digest(source),source};
    },
    canonicalize(report,bound){
      if(!statuses.includes(report?.status)||!sha256.test(report.analysisSha256??''))return null;
      const canonical=evidence(bound,report.status,report.analysisSha256);
      return JSON.stringify(report)===JSON.stringify(canonical)?canonical:null;
    },
    async observe(bound){
      const result=observeClosedScriptSecurity({path:bound.path,source:Buffer.from(bound.source).toString('utf8'),
        sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256});
      if(!statuses.includes(result.status)||result.executedCustomerSource!==false||result.securityProved!==false)throw Error('Unbound script security result');
      return evidence(bound,result.status,digest(JSON.stringify(result)));
    }
  };
}

function asyncPromiseSampleAdapter() {
  const statuses = ['OBSERVED', 'FLOATING_PROMISE', 'PARTIAL', 'COMPILER_REJECTED', 'BLOCKED'];
  const evidence = (bound, status, analysisSha256) => ({
    schemaVersion: 1, status, path: bound.path, revisionSha256: bound.revisionSha256,
    sourceSha256: bound.sourceSha256, analysisSha256,
    compilerVersion: PINNED_TYPESCRIPT_VERSION, compilerSha256: PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,
    scope: 'CLOSED_SINGLE_FILE_ASYNC_OBSERVATIONS', executed: false, proof: 'NOT_A_PROOF',
  });
  return {
    id: 'isolated-js-ts-6.0.3-async-promise-observations',
    language: 'javascript-typescript', mode: 'closed-async-promise-observations',
    toolchain: 'typescript@6.0.3', passingStatuses: Object.freeze(['OBSERVED']),
    bind(sample) {
      if (typeof sample?.path !== 'string' || sample.path.length > 256 ||
          !/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.(?:ts|js)$/.test(sample.path) ||
          !sha256.test(sample.revisionSha256 ?? '') || !(sample.source instanceof Uint8Array) ||
          sample.source.length < 1 || sample.source.length > 32768) throw Error('Invalid immutable async sample');
      const source = Buffer.from(sample.source);
      if (!Buffer.from(source.toString('utf8')).equals(source)) throw Error('Invalid UTF-8 async sample');
      return Object.freeze({path: sample.path, revisionSha256: sample.revisionSha256, sourceSha256: digest(source), source});
    },
    canonicalize(report, bound) {
      if (!statuses.includes(report?.status) || typeof report.analysisSha256 !== 'string' ||
          !sha256.test(report.analysisSha256)) return null;
      const canonical = evidence(bound, report.status, report.analysisSha256);
      return JSON.stringify(report) === JSON.stringify(canonical) ? canonical : null;
    },
    async observe(bound) {
      const analysis = observeSubmittedAsyncSemantics({path: bound.path, revisionSha256: bound.revisionSha256,
        sourceSha256: bound.sourceSha256, source: Buffer.from(bound.source).toString('utf8')});
      const status = analysis.findings.some(f => f.code === 'FLOATING_PROMISE') ? 'FLOATING_PROMISE' :
        analysis.status === 'ANALYZED' ? 'OBSERVED' : analysis.status;
      return evidence(bound, status, digest(JSON.stringify(analysis)));
    },
  };
}

const sha256 = /^[a-f0-9]{64}$/;
const pythonCapabilities = ['AST', 'SYMBOLS', 'REFERENCES', 'IMPORTS'];

function absoluteGuestPath(value) {
  if (typeof value !== 'string' || !isAbsolute(value) || value.includes('\0') || value.split('/').includes('..')) {
    throw Error('Pinned Python guest path required');
  }
  return value;
}

function pythonRelativePath(path) {
  return typeof path === 'string' && path.length > 0 && path.length <= 4096 && path.endsWith('.py') &&
    !path.startsWith('/') && !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) &&
    path.split('/').every(part => part && part !== '.' && part !== '..');
}

function pythonLocation(node, sourceLength) {
  const {startByte, endByte, startLine, endLine} = node ?? {};
  if (![startByte, endByte, startLine, endLine].every(Number.isSafeInteger)) return null;
  if (startByte < 0 || endByte <= startByte || endByte > sourceLength || startLine < 1 || endLine < startLine) return null;
  return {startByte, endByte, startLine, endLine};
}

function pythonDiagnostic(item) {
  const codes = ['SYNTAX_ERROR', 'UNSUPPORTED_ENCODING', 'PARSER_LIMIT_OR_ERROR', 'ANALYSIS_BUDGET_REACHED', 'OUTPUT_LIMIT'];
  if (!item || !codes.includes(item.code) || typeof item.message !== 'string' || item.message.length < 1 || item.message.length > 512) return null;
  const diagnostic = {code: item.code, message: item.message};
  if (item.code === 'SYNTAX_ERROR') {
    for (const key of ['line', 'column', 'endLine', 'endColumn']) {
      if (item[key] !== null && item[key] !== undefined && !Number.isSafeInteger(item[key])) return null;
      diagnostic[key] = item[key] ?? null;
    }
  } else if (item.code === 'UNSUPPORTED_ENCODING') {
    if (!Number.isSafeInteger(item.byteOffset) || item.byteOffset < 0) return null;
    diagnostic.byteOffset = item.byteOffset;
  }
  return diagnostic;
}

function canonicalPythonParse(report, bound, toolchain) {
  try {
    const path = bound.path;
    const sourceLength = bound.source.length;
    const status = report?.parseStatus;
    if (!report || !['PARSED', 'PARTIAL', 'FAILED', 'UNSUPPORTED'].includes(status) ||
        (report.status !== undefined && report.status !== status) ||
        (report.executed !== undefined && report.executed !== false) ||
        (report.semanticAnalysis !== undefined && report.semanticAnalysis !== 'NOT_IMPLEMENTED') ||
        report.sourceSha256 !== bound.sourceSha256 || report.sourceBytes !== sourceLength) return null;
    const file = report.sourceFile;
    const toolchainReport = file?.toolchain;
    if (file?.path !== path || file.sourceSha256 !== bound.sourceSha256 || file.bytes !== sourceLength ||
        file.language !== 'python' || file.languageVersion !== '3.12.8' || file.parseStatus !== status ||
        !Array.isArray(file.frameworks) || file.frameworks.length !== 0 ||
        toolchainReport?.analyzerId !== 'testlab-python-ast' || toolchainReport.analyzerVersion !== '0.1.0' ||
        toolchainReport.grammarId !== 'cpython-peg-python' || toolchainReport.grammarVersion !== '3.12.8' ||
        toolchainReport.analyzerSha256 !== toolchain.analyzerSha256 ||
        toolchainReport.grammarSha256 !== toolchain.grammarSha256 ||
        toolchainReport.runtimeSha256 !== toolchain.runtimeSha256) return null;
    const runtime = report.runtime;
    if (runtime?.implementation !== 'CPython' || runtime.version !== '3.12.8' || runtime.uid !== 1000 || runtime.gid !== 1000 ||
        runtime.runtimeSha256 !== toolchain.runtimeSha256 || !sha256.test(runtime.executableSha256 ?? '') ||
        (runtime.librarySha256 !== null && !sha256.test(runtime.librarySha256 ?? ''))) return null;
    if (report.classification && (report.classification.syntaxParsing !== status ||
        report.classification.typeChecking !== 'NOT_PERFORMED' ||
        report.classification.semanticAnalysis !== 'NOT_IMPLEMENTED' ||
        report.classification.runtimeVerification !== 'NOT_PERFORMED' ||
        report.classification.formalVerification !== 'NOT_PERFORMED' ||
        report.classification.sourceExecuted !== false)) return null;
    const rawNodes = Array.isArray(report.topLevelNodes) ? report.topLevelNodes
      : Array.isArray(report.parserEvidence?.topLevelNodes) ? report.parserEvidence.topLevelNodes : [];
    if (rawNodes.length > 200000) return null;
    let previousEnd = 0;
    const topLevelNodes = [];
    for (const node of rawNodes) {
      const location = pythonLocation(node, sourceLength);
      if (!location || !sha256.test(node.nodeId ?? '') || typeof node.kind !== 'string' || !node.kind || node.kind.length > 64 ||
          location.startByte < previousEnd) return null;
      previousEnd = location.endByte;
      topLevelNodes.push({nodeId: node.nodeId, kind: node.kind, ...location});
    }
    if (!Array.isArray(report.symbols) || report.symbols.length > 100000) return null;
    const symbols = [];
    for (const symbol of report.symbols) {
      const location = pythonLocation(symbol, sourceLength);
      if (!location || !['function', 'class', 'variable', 'parameter'].includes(symbol.kind) ||
          typeof symbol.name !== 'string' || !symbol.name || symbol.name.length > 512 ||
          !sha256.test(symbol.symbolId ?? '') || symbol.path !== path || symbol.sourceSha256 !== bound.sourceSha256 ||
          (symbol.scopeId !== null && !sha256.test(symbol.scopeId ?? '')) || typeof symbol.exported !== 'boolean' ||
          symbol.visibilityBasis !== 'PYTHON_PUBLIC_NAME_CONVENTION') return null;
      symbols.push({
        symbolId: symbol.symbolId, name: symbol.name, kind: symbol.kind, path, sourceSha256: bound.sourceSha256,
        ...location, scopeId: symbol.scopeId, exported: symbol.exported, visibilityBasis: symbol.visibilityBasis
      });
    }
    if (!Array.isArray(report.references) || report.references.length > 200000) return null;
    const references = [];
    for (const reference of report.references) {
      const location = pythonLocation(reference, sourceLength);
      if (!location || reference.kind !== 'NAME_READ' || reference.resolution !== 'UNRESOLVED' ||
          reference.unresolvedReason !== 'PYTHON_LEXICAL_AND_DYNAMIC_BINDING_ANALYSIS_NOT_QUALIFIED' ||
          !Array.isArray(reference.targetSymbolIds) || reference.targetSymbolIds.length !== 0 ||
          typeof reference.name !== 'string' || !reference.name || !sha256.test(reference.referenceId ?? '') ||
          reference.path !== path || reference.sourceSha256 !== bound.sourceSha256) return null;
      references.push({
        referenceId: reference.referenceId, name: reference.name, kind: 'NAME_READ', path,
        sourceSha256: bound.sourceSha256, ...location, resolution: 'UNRESOLVED', targetSymbolIds: [],
        unresolvedReason: reference.unresolvedReason
      });
    }
    if (!Array.isArray(report.dependencies) || report.dependencies.length > 50000) return null;
    const dependencies = [];
    for (const dependency of report.dependencies) {
      const location = pythonLocation(dependency, sourceLength);
      if (!location || dependency.kind !== 'PYTHON_IMPORT' || dependency.status !== 'UNRESOLVED' || dependency.toPath !== null ||
          dependency.unresolvedReason !== 'PROJECT_AND_ENVIRONMENT_MODULE_RESOLUTION_REQUIRED' ||
          dependency.fromPath !== path || typeof dependency.requested !== 'string' || !dependency.requested ||
          !sha256.test(dependency.dependencyId ?? '')) return null;
      const copied = {
        dependencyId: dependency.dependencyId, fromPath: path, toPath: null, kind: 'PYTHON_IMPORT', status: 'UNRESOLVED',
        requested: dependency.requested, unresolvedReason: dependency.unresolvedReason, ...location
      };
      if (dependency.importedMembers !== undefined) {
        if (!Array.isArray(dependency.importedMembers) || dependency.importedMembers.length > 4096) return null;
        copied.importedMembers = dependency.importedMembers.map(member => {
          if (typeof member?.name !== 'string' || !member.name || member.name.length > 512 ||
              (member.alias !== null && (typeof member.alias !== 'string' || !member.alias || member.alias.length > 512))) {
            throw Error('Invalid Python import member');
          }
          return {name: member.name, alias: member.alias};
        });
      }
      dependencies.push(copied);
    }
    if (!Array.isArray(report.completedCapabilities) || report.completedCapabilities.length > pythonCapabilities.length ||
        new Set(report.completedCapabilities).size !== report.completedCapabilities.length ||
        report.completedCapabilities.some(item => !pythonCapabilities.includes(item))) return null;
    if (!Array.isArray(report.diagnostics) || report.diagnostics.length > 20) return null;
    const diagnostics = report.diagnostics.map(pythonDiagnostic);
    if (diagnostics.some(item => !item)) return null;
    const coverage = report.coverage;
    if (!coverage || typeof coverage.truncated !== 'boolean' ||
        !['astNodesVisited', 'topLevelNodes', 'symbols', 'references', 'dependencies'].every(key =>
          Number.isSafeInteger(coverage[key]) && coverage[key] >= 0)) return null;
    const parsedClean = status === 'PARSED' && coverage.truncated === false;
    if (parsedClean && (diagnostics.length !== 0 || report.parserEvidence == null)) return null;
    if (!parsedClean && report.parserEvidence !== null) return null;
    if (report.parserEvidence) {
      const evidence = report.parserEvidence;
      if (evidence.schemaVersion !== 1 || evidence.revisionSha256 !== bound.revisionSha256 || evidence.sourcePath !== path ||
          evidence.sourceSha256 !== bound.sourceSha256 || evidence.language !== 'python' || evidence.languageVersion !== '3.12.8' ||
          evidence.analyzerSha256 !== toolchain.analyzerSha256 || evidence.grammarSha256 !== toolchain.grammarSha256 ||
          evidence.runtimeSha256 !== toolchain.runtimeSha256 ||
          JSON.stringify(evidence.topLevelNodes) !== JSON.stringify(topLevelNodes)) return null;
    }
    return {
      schemaVersion: 1, status, parseStatus: status, executed: false, semanticAnalysis: 'NOT_IMPLEMENTED',
      classification: {
        syntaxParsing: status, typeChecking: 'NOT_PERFORMED', semanticAnalysis: 'NOT_IMPLEMENTED',
        runtimeVerification: 'NOT_PERFORMED', formalVerification: 'NOT_PERFORMED', sourceExecuted: false
      },
      sourcePath: path, sourceSha256: bound.sourceSha256, sourceBytes: sourceLength,
      sourceFile: {
        path, sourceSha256: bound.sourceSha256, bytes: sourceLength, language: 'python', languageVersion: '3.12.8',
        frameworks: [], parseStatus: status,
        toolchain: {
          analyzerId: 'testlab-python-ast', analyzerVersion: '0.1.0', analyzerSha256: toolchain.analyzerSha256,
          runtimeSha256: toolchain.runtimeSha256, grammarId: 'cpython-peg-python', grammarVersion: '3.12.8',
          grammarSha256: toolchain.grammarSha256
        }
      },
      parserEvidence: parsedClean ? {
        schemaVersion: 1, revisionSha256: bound.revisionSha256, sourcePath: path, sourceSha256: bound.sourceSha256,
        language: 'python', languageVersion: '3.12.8', analyzerSha256: toolchain.analyzerSha256,
        runtimeSha256: toolchain.runtimeSha256, grammarSha256: toolchain.grammarSha256, topLevelNodes
      } : null,
      topLevelNodes, symbols, references, dependencies, completedCapabilities: [...report.completedCapabilities], diagnostics,
      coverage: {
        astNodesVisited: coverage.astNodesVisited, topLevelNodes: coverage.topLevelNodes, symbols: coverage.symbols,
        references: coverage.references, dependencies: coverage.dependencies, truncated: coverage.truncated
      },
      runtime: {
        implementation: 'CPython', version: '3.12.8', uid: 1000, gid: 1000,
        executableSha256: runtime.executableSha256, librarySha256: runtime.librarySha256,
        runtimeSha256: toolchain.runtimeSha256
      }
    };
  } catch {
    return null;
  }
}

function pythonGuestAdapterOptions(options) {
  const manifest = JSON.parse(readFileSync(absoluteGuestPath(options?.manifestPath), 'utf8'));
  return {
    approvedToolchain: manifest,
    kernel: absoluteGuestPath(options.kernel),
    initrd: absoluteGuestPath(options.initrd),
    toolchainManifest: manifest,
    toolchainApproval: JSON.parse(readFileSync(absoluteGuestPath(options.approvalPath), 'utf8')),
    toolchainTrust: {publicKey: createPublicKey(readFileSync(absoluteGuestPath(options.trustPublicKeyPath)))},
    workspaceRoot: absoluteGuestPath(options.workspaceRoot),
    reportRoot: absoluteGuestPath(options.reportRoot),
    acceleration: options.acceleration ?? 'tcg'
  };
}

export function pythonAstSampleAdapter(options = {}) {
  const approvedToolchain = options.approvedToolchain;
  if (!approvedToolchain || approvedToolchain.pythonVersion !== '3.12.8' ||
      ![approvedToolchain.analyzerSha256, approvedToolchain.grammarSha256, approvedToolchain.runtimeSha256].every(value => sha256.test(value ?? ''))) {
    throw Error('Pinned Python sample toolchain required');
  }
  const execute = typeof options.execute === 'function' ? options.execute : createPythonVmExecutor({
    toolchainManifest: options.toolchainManifest, toolchainTrust: options.toolchainTrust,
    toolchainApproval: options.toolchainApproval, kernel: options.kernel, initrd: options.initrd,
    workspaceRoot: options.workspaceRoot, reportRoot: options.reportRoot,
    project: 'testlab-python-sample', acceleration: options.acceleration ?? 'tcg', timeoutMs: 120000
  });
  const parse = createPythonAstAdapter({
    execute, workerPath: '/testlab/backend/tools/python-ast-worker.py', approvedToolchain
  });
  return {
    id: 'isolated-python-3.12.8-ast',
    language: 'python',
    mode: 'single-file-syntax',
    toolchain: 'CPython 3.12.8',
    executionEnvironment: 'QEMU_PYTHON_AST_V1',
    passingStatuses: Object.freeze(['PARSED']),
    bind(sample) {
      const source = sample?.source;
      if (!pythonRelativePath(sample?.path) || typeof sample?.revisionSha256 !== 'string' || !sha256.test(sample.revisionSha256) ||
          !(source instanceof Uint8Array) || source.length < 1 || source.length > 1024 * 1024) {
        throw Error('Invalid immutable Python sample');
      }
      const bytes = Buffer.from(source);
      new TextDecoder('utf-8', {fatal: true}).decode(bytes);
      return {path: sample.path, revisionSha256: sample.revisionSha256, sourceSha256: digest(bytes), source: bytes};
    },
    canonicalize: (report, bound) => canonicalPythonParse(report, bound, approvedToolchain),
    observe(bound) {
      return parse({path: bound.path, sourceBytes: bound.source, revisionSha256: bound.revisionSha256});
    }
  };
}

const flowAssurance = {
  wholeSystem: 'NOT_ASSURED', proof: 'NOT_A_PROOF', semanticAnalysis: 'NOT_IMPLEMENTED',
  scope: 'SINGLE_FILE', imports: 'NOT_FOLLOWED', exceptions: 'NOT_MODELED', concurrency: 'NOT_MODELED',
  reachability: 'NOT_DECIDED', order: 'SYNTACTIC_LINE_ORDER_NOT_PATH_SENSITIVE',
  executed: false, customerRunStatus: 'NOT_EXECUTED'
};

function pythonFlowDiagnostic(item) {
  if (!item || typeof item !== 'object' || !['SYNTAX_ERROR', 'UNSUPPORTED_ENCODING', 'PARSER_LIMIT_OR_ERROR', 'OUTPUT_LIMIT', 'TRUNCATED'].includes(item.code) ||
      typeof item.message !== 'string' || !item.message || item.message.length > 512) return null;
  const diagnostic = {code: item.code, message: item.message};
  for (const key of ['line', 'column', 'endLine', 'endColumn', 'byteOffset']) {
    if (item[key] === undefined) continue;
    if (item[key] !== null && (!Number.isSafeInteger(item[key]) || item[key] < 0 || item[key] > 10000000)) return null;
    diagnostic[key] = item[key];
  }
  return diagnostic;
}

function canonicalPythonFlow(report, bound, manifest) {
  try {
    const path = bound.path;
    const sourceLength = bound.source.length;
    const status = report?.status;
    if (!['STRUCTURED', 'UNRESOLVED_REMAINS', 'FAILED', 'TRUNCATED'].includes(status) ||
        report.executed !== false || report.semanticAnalysis !== 'NOT_IMPLEMENTED' ||
        report.sourceSha256 !== bound.sourceSha256 || report.sourceBytes !== sourceLength) return null;
    const runtime = report.runtime;
    if (runtime?.implementation !== 'CPython' || runtime.version !== '3.12.8' || runtime.uid !== 1000 || runtime.gid !== 1000 ||
        runtime.runtimeSha256 !== manifest.runtimeSha256 || !sha256.test(runtime.executableSha256 ?? '') ||
        (runtime.librarySha256 !== null && !sha256.test(runtime.librarySha256 ?? ''))) return null;
    const assurance = report.assurance;
    if (!assurance || Object.keys(flowAssurance).some(key => assurance[key] !== flowAssurance[key])) return null;
    const coverage = report.coverage;
    if (!coverage || coverage.semanticAnalysis !== 'NOT_IMPLEMENTED' || coverage.proof !== 'NOT_A_PROOF' ||
        coverage.wholeSystem !== 'NOT_ASSURED' || coverage.reachability !== 'NOT_DECIDED' ||
        typeof coverage.truncated !== 'boolean' || !Number.isSafeInteger(coverage.astNodesVisited) || coverage.astNodesVisited < 0) return null;
    if (!Array.isArray(report.diagnostics) || report.diagnostics.length > 20) return null;
    const diagnostics = report.diagnostics.map(pythonFlowDiagnostic);
    if (diagnostics.some(item => !item)) return null;
    const settled = status === 'STRUCTURED' || status === 'UNRESOLVED_REMAINS';
    const evidence = report.flowEvidence ?? null;
    if (settled !== (evidence !== null) || (status === 'STRUCTURED' && (coverage.truncated || diagnostics.length !== 0)) ||
        (status === 'UNRESOLVED_REMAINS' && coverage.truncated) || (status === 'TRUNCATED' && !coverage.truncated) ||
        (status === 'FAILED' && diagnostics.length < 1)) return null;
    let flowEvidence = null;
    if (evidence) {
      if (evidence.schemaVersion !== 1 || evidence.revisionSha256 !== bound.revisionSha256 || evidence.sourcePath !== path ||
          evidence.sourceSha256 !== bound.sourceSha256 || evidence.status !== status ||
          !Array.isArray(evidence.functions) || evidence.functions.length > 2000 ||
          !Array.isArray(evidence.mutations) || evidence.mutations.length > 8000 ||
          !Array.isArray(evidence.properties) || evidence.properties.length > 8000 ||
          !Array.isArray(evidence.calls) || evidence.calls.length > 8000 ||
          !Array.isArray(evidence.flows) || evidence.flows.length > 8000 ||
          !Array.isArray(evidence.recursion) || evidence.recursion.length > 2000 ||
          !Array.isArray(evidence.dependencies) || evidence.dependencies.length > 50000 ||
          evidence.dependencies.some(item => item?.followed !== false || typeof item.requested !== 'string' || !item.requested || item.requested.length > 4096) ||
          !evidence.assurance || Object.keys(flowAssurance).some(key => evidence.assurance[key] !== flowAssurance[key]) ||
          evidence.coverage?.truncated !== false || evidence.coverage?.semanticAnalysis !== 'NOT_IMPLEMENTED' ||
          evidence.coverage?.proof !== 'NOT_A_PROOF' || evidence.coverage?.wholeSystem !== 'NOT_ASSURED' ||
          evidence.coverage?.reachability !== 'NOT_DECIDED' ||
          !Number.isSafeInteger(evidence.coverage?.astNodesVisited) || evidence.coverage.astNodesVisited < 0) return null;
      flowEvidence = {
        schemaVersion: 1, revisionSha256: bound.revisionSha256, sourcePath: path, sourceSha256: bound.sourceSha256, status,
        functions: evidence.functions, mutations: evidence.mutations, properties: evidence.properties,
        calls: evidence.calls, flows: evidence.flows, recursion: evidence.recursion,
        dependencies: evidence.dependencies.map(item => ({requested: item.requested, followed: false})),
        assurance: {...flowAssurance},
        coverage: {
          astNodesVisited: evidence.coverage.astNodesVisited, truncated: false,
          semanticAnalysis: 'NOT_IMPLEMENTED', proof: 'NOT_A_PROOF', wholeSystem: 'NOT_ASSURED', reachability: 'NOT_DECIDED'
        }
      };
    }
    return {
      schemaVersion: 1, status, executed: false, semanticAnalysis: 'NOT_IMPLEMENTED',
      classification: {
        syntaxParsing: 'NOT_A_SYNTAX_CERTIFICATE', boundedFlow: status, typeChecking: 'NOT_PERFORMED',
        semanticAnalysis: 'NOT_IMPLEMENTED', runtimeVerification: 'NOT_PERFORMED', formalVerification: 'NOT_PERFORMED',
        sourceExecuted: false
      },
      sourcePath: path, sourceSha256: bound.sourceSha256, sourceBytes: sourceLength,
      flowEvidence, diagnostics, assurance: {...flowAssurance},
      coverage: {
        astNodesVisited: coverage.astNodesVisited, truncated: coverage.truncated,
        semanticAnalysis: 'NOT_IMPLEMENTED', proof: 'NOT_A_PROOF', wholeSystem: 'NOT_ASSURED', reachability: 'NOT_DECIDED'
      },
      runtime: {
        implementation: 'CPython', version: '3.12.8', uid: 1000, gid: 1000,
        executableSha256: runtime.executableSha256, librarySha256: runtime.librarySha256,
        runtimeSha256: manifest.runtimeSha256
      }
    };
  } catch {
    return null;
  }
}

export function pythonBoundedFlowSampleAdapter(options = {}) {
  const manifest = options.approvedToolchain;
  if (!manifest || manifest.pythonVersion !== '3.12.8' ||
      ![manifest.analyzerSha256, manifest.grammarSha256, manifest.runtimeSha256, manifest.flowAnalyzerSha256].every(value => sha256.test(value ?? ''))) {
    throw Error('Pinned Python sample toolchain required');
  }
  const approvedToolchain = {
    pythonVersion: '3.12.8', analyzerSha256: manifest.flowAnalyzerSha256, runtimeSha256: manifest.runtimeSha256
  };
  const execute = typeof options.execute === 'function' ? options.execute : createPythonBoundedFlowVmExecutor({
    toolchainManifest: options.toolchainManifest, toolchainTrust: options.toolchainTrust,
    toolchainApproval: options.toolchainApproval, kernel: options.kernel, initrd: options.initrd,
    workspaceRoot: options.workspaceRoot, reportRoot: options.reportRoot,
    project: 'testlab-python-flow', acceleration: options.acceleration ?? 'tcg', timeoutMs: 120000
  });
  const analyze = createPythonBoundedFlowAdapter({
    execute, workerPath: '/testlab/backend/tools/python-bounded-flow.py', approvedToolchain
  });
  return {
    id: 'isolated-python-3.12.8-bounded-flow',
    language: 'python',
    mode: 'single-file-bounded-flow',
    toolchain: 'CPython 3.12.8',
    executionEnvironment: 'QEMU_PYTHON_FLOW_V1',
    passingStatuses: Object.freeze(['STRUCTURED']),
    bind(sample) {
      const source = sample?.source;
      if (!pythonRelativePath(sample?.path) || typeof sample?.revisionSha256 !== 'string' || !sha256.test(sample.revisionSha256) ||
          !(source instanceof Uint8Array) || source.length < 1 || source.length > 1024 * 1024) {
        throw Error('Invalid immutable Python sample');
      }
      const bytes = Buffer.from(source);
      new TextDecoder('utf-8', {fatal: true}).decode(bytes);
      return {path: sample.path, revisionSha256: sample.revisionSha256, sourceSha256: digest(bytes), source: bytes};
    },
    canonicalize: (report, bound) => canonicalPythonFlow(report, bound, manifest),
    observe(bound) {
      return analyze({path: bound.path, sourceBytes: bound.source, revisionSha256: bound.revisionSha256});
    }
  };
}

const exceptionCodes = new Set(['SYNTAX_ERROR', 'UNSUPPORTED_ENCODING', 'PARSER_LIMIT_OR_ERROR', 'OUTPUT_LIMIT', 'TRUNCATED']);
const scopeClasses = new Set(['BOUND_TO_PARAMETER', 'REACHING_DEFINITION_NOT_DECIDED', 'OUTSIDE_SCOPE_UNRESOLVED']);

async function pinnedGuestStdout(execute, workerPath, body) {
  const result = await execute({
    command: '/usr/local/bin/python3', args: ['-I', '-S', '-B', workerPath],
    input: Buffer.from(JSON.stringify(body)), timeoutMs: 15000, outputLimit: 384 * 1024,
    network: 'none', memoryMiB: 256, cpuSeconds: 10, readOnlySource: true, noSecrets: true
  });
  if (result?.cleanupVerified !== true || result.exitCode !== 0 || result.error || result.timedOut === true ||
      result.truncated === true || typeof result.stdout !== 'string' || Buffer.byteLength(result.stdout) > 384 * 1024) {
    throw Error('Isolated Python guest execution or cleanup was not verified');
  }
  try {
    return {parsed: JSON.parse(result.stdout), reportId: result.reportId ?? null};
  } catch {
    throw Error('Python guest worker returned invalid JSON');
  }
}

function pythonGuestRequest(bound, schemaVersion = 1) {
  return {
    schemaVersion, path: bound.path, revisionSha256: bound.revisionSha256,
    sourceSha256: bound.sourceSha256, sourceBase64: Buffer.from(bound.source).toString('base64')
  };
}

function canonicalPythonException(report, bound, manifest) {
  try {
    const status = report?.status;
    if (!['STRUCTURED', 'UNRESOLVED_REMAINS', 'FAILED', 'TRUNCATED'].includes(status)) return null;
    if (report.executed !== false || report.semanticAnalysis !== 'NOT_IMPLEMENTED' || report.language !== 'python' ||
        report.languageVersion !== '3.12.8' || report.sourceSha256 !== bound.sourceSha256 ||
        report.revisionSha256 !== bound.revisionSha256 || report.sourcePath !== bound.path) return null;
    const analyzer = report.analyzer;
    const runtime = report.runtime;
    if (analyzer?.analyzerId !== 'testlab-python-exception-flow' || analyzer.analyzerVersion !== '0.1.0' ||
        analyzer.analyzerSha256 !== manifest.exceptionAnalyzerSha256 || analyzer.grammarId !== 'cpython-ast' ||
        analyzer.runtimeSha256 !== manifest.runtimeSha256 ||
        runtime?.implementation !== 'CPython' || runtime.version !== '3.12.8' || runtime.uid !== 1000 || runtime.gid !== 1000 ||
        runtime.runtimeSha256 !== manifest.runtimeSha256 ||
        !sha256.test(runtime.executableSha256 ?? '') || (runtime.librarySha256 !== null && !sha256.test(runtime.librarySha256 ?? ''))) return null;
    const assurance = report.assurance;
    const coverage = report.coverage;
    if (assurance?.wholeSystem !== 'NOT_ASSURED' || assurance.proof !== 'NOT_A_PROOF' || assurance.semanticAnalysis !== 'NOT_IMPLEMENTED' ||
        assurance.reachability !== 'NOT_DECIDED' || assurance.executed !== false || assurance.customerRunStatus !== 'NOT_EXECUTED' ||
        assurance.scope !== 'SINGLE_FILE' || coverage?.exceptions !== 'SYNTACTIC_HANDLER_NAMES' ||
        coverage.nameOverlap !== 'NOT_A_CATCH_DECISION' || coverage.reachability !== 'NOT_DECIDED' ||
        coverage.semanticAnalysis !== 'NOT_IMPLEMENTED' || coverage.proof !== 'NOT_A_PROOF' || coverage.wholeSystem !== 'NOT_ASSURED' ||
        typeof coverage.truncated !== 'boolean' || !Number.isSafeInteger(coverage.astNodesVisited) || coverage.astNodesVisited < 0) return null;
    if (!Array.isArray(report.tries) || report.tries.length > 8000 || !Array.isArray(report.unhandledRaises) ||
        report.unhandledRaises.length > 8000 || !Array.isArray(report.diagnostics) || report.diagnostics.length > 20) return null;
    const diagnostics = report.diagnostics.map(item => {
      if (!exceptionCodes.has(item?.code) || typeof item.message !== 'string' || item.message.length > 512) return null;
      return {code: item.code, message: item.message, ...(item.line === undefined ? {} : {line: item.line}),
        ...(item.column === undefined ? {} : {column: item.column})};
    });
    if (diagnostics.some(item => !item)) return null;
    const settled = status === 'STRUCTURED' || status === 'UNRESOLVED_REMAINS';
    if (status === 'STRUCTURED' && (coverage.truncated || diagnostics.length || report.tries.length || report.unhandledRaises.length)) return null;
    if (status === 'UNRESOLVED_REMAINS' && (coverage.truncated || (!report.tries.length && !report.unhandledRaises.length))) return null;
    if (status === 'FAILED' && diagnostics.length < 1) return null;
    if (status === 'TRUNCATED' && coverage.truncated !== true) return null;
    let successors = null;
    if (settled) {
      successors = derivePythonExceptionSuccessors(report, {
        sourceSha256: bound.sourceSha256, revisionSha256: bound.revisionSha256, analyzerSha256: manifest.exceptionAnalyzerSha256
      });
      if (successors?.reachability !== 'NOT_DECIDED' || successors.executed !== false) return null;
    }
    return {
      schemaVersion: 1, status, executed: false, semanticAnalysis: 'NOT_IMPLEMENTED',
      classification: {
        syntaxParsing: 'NOT_A_SYNTAX_CERTIFICATE', exceptionSyntax: status, catchDecision: 'NOT_MADE',
        reachability: 'NOT_DECIDED', typeChecking: 'NOT_PERFORMED', semanticAnalysis: 'NOT_IMPLEMENTED',
        runtimeVerification: 'NOT_PERFORMED', formalVerification: 'NOT_PERFORMED', sourceExecuted: false
      },
      sourcePath: bound.path, sourceSha256: bound.sourceSha256, sourceBytes: bound.source.length,
      revisionSha256: bound.revisionSha256, language: 'python', languageVersion: '3.12.8',
      analyzer: {
        analyzerId: analyzer.analyzerId, analyzerVersion: analyzer.analyzerVersion, analyzerSha256: analyzer.analyzerSha256,
        grammarId: analyzer.grammarId, grammarVersion: '3.12.8', runtimeSha256: analyzer.runtimeSha256
      },
      runtime: {
        implementation: 'CPython', version: '3.12.8', uid: 1000, gid: 1000,
        executableSha256: runtime.executableSha256, librarySha256: runtime.librarySha256, runtimeSha256: runtime.runtimeSha256
      },
      tries: report.tries, unhandledRaises: report.unhandledRaises, diagnostics, successors,
      assurance: {
        wholeSystem: 'NOT_ASSURED', proof: 'NOT_A_PROOF', semanticAnalysis: 'NOT_IMPLEMENTED', scope: 'SINGLE_FILE',
        reachability: 'NOT_DECIDED', executed: false, customerRunStatus: 'NOT_EXECUTED'
      },
      coverage: {
        astNodesVisited: coverage.astNodesVisited, truncated: coverage.truncated, exceptions: 'SYNTACTIC_HANDLER_NAMES',
        reachability: 'NOT_DECIDED', nameOverlap: 'NOT_A_CATCH_DECISION', semanticAnalysis: 'NOT_IMPLEMENTED',
        proof: 'NOT_A_PROOF', wholeSystem: 'NOT_ASSURED'
      }
    };
  } catch {
    return null;
  }
}

function canonicalPythonScope(report, bound, manifest) {
  try {
    const status = report?.status;
    if (!['CLASSIFIED', 'UNMODELED_SCOPE', 'FAILED', 'TRUNCATED'].includes(status)) return null;
    if (report.executed !== false || report.semanticAnalysis !== 'NOT_IMPLEMENTED' || report.reachingDefinitions !== 'NOT_DECIDED' ||
        report.scope !== 'SAME_SCOPE_NAME_LOADS' || report.languageVersion !== '3.12.8' ||
        report.analyzerSha256 !== manifest.sameScopeAnalyzerSha256 || report.sourceSha256 !== bound.sourceSha256 ||
        report.revisionSha256 !== bound.revisionSha256 || report.sourcePath !== bound.path || report.sourceBytes !== bound.source.length) return null;
    const runtime = report.runtime;
    if (runtime?.implementation !== 'CPython' || runtime.version !== '3.12.8' || runtime.uid !== 1000 || runtime.gid !== 1000) return null;
    if (!Array.isArray(report.uses) || report.uses.length > 1024) return null;
    const uses = report.uses.map(item => {
      if (typeof item?.name !== 'string' || !item.name || item.name.length > 512 || !Number.isSafeInteger(item.line) || item.line < 1 ||
          typeof item.scopeName !== 'string' || !item.scopeName || item.scopeName.length > 512 ||
          !Number.isSafeInteger(item.scopeLine) || item.scopeLine < 1 || !scopeClasses.has(item.classification)) return null;
      return {name: item.name, line: item.line, scopeName: item.scopeName, scopeLine: item.scopeLine, classification: item.classification};
    });
    if (uses.some(item => !item)) return null;
    if (status !== 'CLASSIFIED' && uses.length !== 0) return null;
    const reasons = {UNMODELED_SCOPE: 'LAMBDA_COMPREHENSION_OR_SCOPE_MISMATCH', FAILED: ['INVALID_PYTHON_SCOPE_OR_SYNTAX', 'COMPILER_LIMIT_OR_ERROR'], TRUNCATED: 'OUTPUT_BUDGET_EXCEEDED'};
    if (status === 'CLASSIFIED' && report.reason !== undefined) return null;
    if (status !== 'CLASSIFIED' && !(Array.isArray(reasons[status]) ? reasons[status].includes(report.reason) : report.reason === reasons[status])) return null;
    if (status === 'UNMODELED_SCOPE' && report.detail !== undefined && (typeof report.detail !== 'string' || report.detail.length > 300)) return null;
    return {
      schemaVersion: 1, status, executed: false, semanticAnalysis: 'NOT_IMPLEMENTED', reachingDefinitions: 'NOT_DECIDED',
      scope: 'SAME_SCOPE_NAME_LOADS',
      classification: {
        syntaxParsing: 'NOT_A_SYNTAX_CERTIFICATE', sameScopeLoads: status, reachingDefinitions: 'NOT_DECIDED',
        typeChecking: 'NOT_PERFORMED', semanticAnalysis: 'NOT_IMPLEMENTED', runtimeVerification: 'NOT_PERFORMED',
        formalVerification: 'NOT_PERFORMED', sourceExecuted: false
      },
      sourcePath: bound.path, sourceSha256: bound.sourceSha256, sourceBytes: bound.source.length,
      revisionSha256: bound.revisionSha256, languageVersion: '3.12.8', analyzerSha256: manifest.sameScopeAnalyzerSha256,
      ...(status === 'CLASSIFIED' ? {} : {reason: report.reason}),
      ...(status === 'UNMODELED_SCOPE' && report.detail !== undefined ? {detail: report.detail} : {}),
      uses,
      runtime: {implementation: 'CPython', version: '3.12.8', uid: 1000, gid: 1000}
    };
  } catch {
    return null;
  }
}

function pythonSampleToolchain(manifest, hashField) {
  if (!manifest || manifest.pythonVersion !== '3.12.8' ||
      ![manifest.analyzerSha256, manifest.grammarSha256, manifest.runtimeSha256, manifest[hashField]].every(value => sha256.test(value ?? ''))) {
    throw Error('Pinned Python sample toolchain required');
  }
  return manifest;
}

export function pythonExceptionSampleAdapter(options = {}) {
  const manifest = pythonSampleToolchain(options.approvedToolchain, 'exceptionAnalyzerSha256');
  const execute = typeof options.execute === 'function' ? options.execute : createPythonExceptionVmExecutor({
    toolchainManifest: options.toolchainManifest, toolchainTrust: options.toolchainTrust,
    toolchainApproval: options.toolchainApproval, kernel: options.kernel, initrd: options.initrd,
    workspaceRoot: options.workspaceRoot, reportRoot: options.reportRoot,
    project: 'testlab-python-exception', acceleration: options.acceleration ?? 'tcg', timeoutMs: 120000
  });
  return {
    id: 'isolated-python-3.12.8-exception-syntax',
    language: 'python', mode: 'single-file-exception-syntax', toolchain: 'CPython 3.12.8',
    executionEnvironment: 'QEMU_PYTHON_EXCEPTION_V1',
    passingStatuses: Object.freeze(['STRUCTURED', 'UNRESOLVED_REMAINS']),
    bind(sample) {
      const source = sample?.source;
      if (!pythonRelativePath(sample?.path) || typeof sample?.revisionSha256 !== 'string' || !sha256.test(sample.revisionSha256) ||
          !(source instanceof Uint8Array) || source.length < 1 || source.length > 1024 * 1024) throw Error('Invalid immutable Python sample');
      const bytes = Buffer.from(source);
      new TextDecoder('utf-8', {fatal: true}).decode(bytes);
      return {path: sample.path, revisionSha256: sample.revisionSha256, sourceSha256: digest(bytes), source: bytes};
    },
    canonicalize: (report, bound) => canonicalPythonException(report, bound, manifest),
    async observe(bound) {
      const {parsed, reportId} = await pinnedGuestStdout(execute, '/testlab/backend/tools/python-exception-flow.py', pythonGuestRequest(bound));
      if (parsed?.analyzer?.analyzerSha256 !== manifest.exceptionAnalyzerSha256 || parsed.runtime?.runtimeSha256 !== manifest.runtimeSha256) {
        throw Error('Python exception evidence does not match the approved toolchain and source');
      }
      return {...parsed, executionReportId: reportId};
    }
  };
}

export function pythonScopeSampleAdapter(options = {}) {
  const manifest = pythonSampleToolchain(options.approvedToolchain, 'sameScopeAnalyzerSha256');
  const execute = typeof options.execute === 'function' ? options.execute : createPythonScopeVmExecutor({
    toolchainManifest: options.toolchainManifest, toolchainTrust: options.toolchainTrust,
    toolchainApproval: options.toolchainApproval, kernel: options.kernel, initrd: options.initrd,
    workspaceRoot: options.workspaceRoot, reportRoot: options.reportRoot,
    project: 'testlab-python-scope', acceleration: options.acceleration ?? 'tcg', timeoutMs: 120000
  });
  return {
    id: 'isolated-python-3.12.8-same-scope',
    language: 'python', mode: 'single-file-same-scope-loads', toolchain: 'CPython 3.12.8',
    executionEnvironment: 'QEMU_PYTHON_SCOPE_V1',
    passingStatuses: Object.freeze(['CLASSIFIED']),
    bind(sample) {
      const source = sample?.source;
      if (!pythonRelativePath(sample?.path) || typeof sample?.revisionSha256 !== 'string' || !sha256.test(sample.revisionSha256) ||
          !(source instanceof Uint8Array) || source.length < 1 || source.length > 1024 * 1024) throw Error('Invalid immutable Python sample');
      const bytes = Buffer.from(source);
      new TextDecoder('utf-8', {fatal: true}).decode(bytes);
      return {path: sample.path, revisionSha256: sample.revisionSha256, sourceSha256: digest(bytes), source: bytes};
    },
    canonicalize: (report, bound) => canonicalPythonScope(report, bound, manifest),
    async observe(bound) {
      const {parsed, reportId} = await pinnedGuestStdout(execute, '/testlab/backend/tools/python-same-scope-loads.py', pythonGuestRequest(bound));
      if (parsed?.analyzerSha256 !== manifest.sameScopeAnalyzerSha256 || parsed.reachingDefinitions !== 'NOT_DECIDED' ||
          parsed.semanticAnalysis !== 'NOT_IMPLEMENTED' || parsed.executed !== false) {
        throw Error('Python same-scope evidence does not match the approved toolchain and source');
      }
      return {...parsed, executionReportId: reportId};
    }
  };
}

const lexicalFlags = ['local', 'global', 'declaredGlobal', 'nonlocal', 'free', 'parameter', 'imported', 'assigned', 'referenced', 'namespace'];
const lexicalReasons = {FAILED: ['INVALID_PYTHON_SCOPE_OR_SYNTAX', 'COMPILER_LIMIT_OR_ERROR'], TRUNCATED: ['SCOPE_OR_SYMBOL_BUDGET_EXCEEDED', 'OUTPUT_BUDGET_EXCEEDED']};

function canonicalPythonLexical(report, bound, manifest) {
  try {
    const status = report?.status;
    if (!['CLASSIFIED', 'FAILED', 'TRUNCATED'].includes(status)) return null;
    if (report.executed !== false || report.runtimeDispatch !== 'NOT_EVALUATED' || report.scope !== 'SINGLE_FILE_LEXICAL_SYMBOLS' ||
        report.languageVersion !== '3.12.8' || report.analyzerSha256 !== manifest.lexicalAnalyzerSha256 ||
        report.sourceSha256 !== bound.sourceSha256 || report.revisionSha256 !== bound.revisionSha256 ||
        report.sourcePath !== bound.path || report.sourceBytes !== bound.source.length) return null;
    if (report.semanticAnalysis !== undefined && report.semanticAnalysis !== 'NOT_IMPLEMENTED') return null;
    const runtime = report.runtime;
    if (runtime?.implementation !== 'CPython' || runtime.version !== '3.12.8' || runtime.uid !== 1000 || runtime.gid !== 1000) return null;
    if (!Array.isArray(report.scopes) || report.scopes.length > 2048) return null;
    if (status === 'CLASSIFIED' && (report.reason !== undefined || report.scopes.length < 1)) return null;
    if (status !== 'CLASSIFIED' && (!lexicalReasons[status].includes(report.reason) || report.scopes.length !== 0)) return null;
    let symbols = 0;
    const scopes = report.scopes.map((scope, index) => {
      if (!scope || scope.id !== index || (scope.parentId !== null && (!Number.isSafeInteger(scope.parentId) || scope.parentId < 0 || scope.parentId >= index)) ||
          typeof scope.name !== 'string' || !scope.name || scope.name.length > 512 ||
          !['module', 'function', 'class', 'annotation', 'type'].includes(scope.kind) ||
          !Number.isSafeInteger(scope.line) || scope.line < 0 || !Array.isArray(scope.symbols)) return null;
      const copied = scope.symbols.map(item => {
        if (typeof item?.name !== 'string' || !item.name || item.name.length > 512) return null;
        const symbol = {name: item.name};
        for (const flag of lexicalFlags) {
          if (typeof item[flag] !== 'boolean') return null;
          symbol[flag] = item[flag];
        }
        return symbol;
      });
      if (copied.some(item => !item)) return null;
      symbols += copied.length;
      if (symbols > 16384) return null;
      return {id: index, parentId: scope.parentId, name: scope.name, kind: scope.kind, line: scope.line, symbols: copied};
    });
    if (scopes.some(item => !item)) return null;
    return {
      schemaVersion: 1, status, executed: false, runtimeDispatch: 'NOT_EVALUATED', semanticAnalysis: 'NOT_IMPLEMENTED',
      scope: 'SINGLE_FILE_LEXICAL_SYMBOLS',
      classification: {
        syntaxParsing: 'NOT_A_SYNTAX_CERTIFICATE', lexicalSymbols: status, runtimeDispatch: 'NOT_EVALUATED',
        crossFileBinding: 'NOT_PERFORMED', typeChecking: 'NOT_PERFORMED', semanticAnalysis: 'NOT_IMPLEMENTED',
        runtimeVerification: 'NOT_PERFORMED', formalVerification: 'NOT_PERFORMED', sourceExecuted: false
      },
      sourcePath: bound.path, sourceSha256: bound.sourceSha256, sourceBytes: bound.source.length,
      revisionSha256: bound.revisionSha256, languageVersion: '3.12.8', analyzerSha256: manifest.lexicalAnalyzerSha256,
      ...(status === 'CLASSIFIED' ? {} : {reason: report.reason}),
      ...(status === 'FAILED' && Number.isSafeInteger(report.line) && report.line > 0 ? {line: report.line} : {}),
      scopes, runtime: {implementation: 'CPython', version: '3.12.8', uid: 1000, gid: 1000}
    };
  } catch {
    return null;
  }
}

export function pythonLexicalSampleAdapter(options = {}) {
  const manifest = pythonSampleToolchain(options.approvedToolchain, 'lexicalAnalyzerSha256');
  const execute = typeof options.execute === 'function' ? options.execute : createPythonLexicalVmExecutor({
    toolchainManifest: options.toolchainManifest, toolchainTrust: options.toolchainTrust,
    toolchainApproval: options.toolchainApproval, kernel: options.kernel, initrd: options.initrd,
    workspaceRoot: options.workspaceRoot, reportRoot: options.reportRoot,
    project: 'testlab-python-lexical', acceleration: options.acceleration ?? 'tcg', timeoutMs: 120000
  });
  return {
    id: 'isolated-python-3.12.8-lexical-scopes',
    language: 'python', mode: 'single-file-lexical-symbols', toolchain: 'CPython 3.12.8',
    executionEnvironment: 'QEMU_PYTHON_LEXICAL_V1',
    passingStatuses: Object.freeze(['CLASSIFIED']),
    bind(sample) {
      const source = sample?.source;
      if (!pythonRelativePath(sample?.path) || typeof sample?.revisionSha256 !== 'string' || !sha256.test(sample.revisionSha256) ||
          !(source instanceof Uint8Array) || source.length < 1 || source.length > 1024 * 1024) throw Error('Invalid immutable Python sample');
      const bytes = Buffer.from(source);
      new TextDecoder('utf-8', {fatal: true}).decode(bytes);
      return {path: sample.path, revisionSha256: sample.revisionSha256, sourceSha256: digest(bytes), source: bytes};
    },
    canonicalize: (report, bound) => canonicalPythonLexical(report, bound, manifest),
    async observe(bound) {
      const {parsed, reportId} = await pinnedGuestStdout(execute, '/testlab/backend/tools/python-lexical-scopes.py', pythonGuestRequest(bound));
      if (parsed?.analyzerSha256 !== manifest.lexicalAnalyzerSha256 || parsed.runtimeDispatch !== 'NOT_EVALUATED' || parsed.executed !== false) {
        throw Error('Python lexical evidence does not match the approved toolchain and source');
      }
      return {...parsed, executionReportId: reportId};
    }
  };
}

const straightReasons = {
  FAILED: ['INVALID_PYTHON_SCOPE_OR_SYNTAX', 'COMPILER_LIMIT_OR_ERROR'],
  TRUNCATED: 'OUTPUT_BUDGET_EXCEEDED'
};

function canonicalPythonStraight(report, bound, manifest, schemaVersion) {
  try {
    const status = report?.status;
    if (!['CLASSIFIED', 'UNMODELED_SCOPE', 'FAILED', 'TRUNCATED'].includes(status)) return null;
    const structured = schemaVersion === 2;
    const scope = structured ? 'STRUCTURED_LOCAL_DEFINITIONS' : 'STRAIGHT_LINE_LOCAL_DEFINITIONS';
    const reaching = status === 'CLASSIFIED'
      ? (structured ? 'BOUNDED_SYNTACTIC_CONTROL_FLOW' : 'BOUNDED_STRAIGHT_LINE_ONLY') : 'NOT_DECIDED';
    if (report.schemaVersion !== schemaVersion || report.executed !== false || report.implementationLinked !== false ||
        report.proof !== 'NOT_A_PROOF' || report.semanticAnalysis !== 'NOT_IMPLEMENTED' ||
        report.reachingDefinitions !== reaching || report.scope !== scope ||
        report.languageVersion !== '3.12.8' || report.analyzerSha256 !== manifest.straightLineAnalyzerSha256 ||
        report.sourceSha256 !== bound.sourceSha256 || report.revisionSha256 !== bound.revisionSha256 ||
        report.sourcePath !== bound.path || report.sourceBytes !== bound.source.length) return null;
    const runtime = report.runtime;
    if (runtime?.implementation !== 'CPython' || runtime.version !== '3.12.8' || runtime.uid !== 1000 || runtime.gid !== 1000) return null;
    if (!straightUsesOk(report.uses, status, schemaVersion)) return null;
    if (status === 'CLASSIFIED' && report.reason !== undefined) return null;
    if (status === 'UNMODELED_SCOPE' &&
        (report.reason !== (structured ? 'OUTSIDE_STRUCTURED_SUBSET' : 'OUTSIDE_STRAIGHT_LINE_SUBSET') ||
         (report.detail !== undefined && (typeof report.detail !== 'string' || report.detail.length > 300)))) return null;
    if (status === 'FAILED' && !straightReasons.FAILED.includes(report.reason)) return null;
    if (status === 'TRUNCATED' && report.reason !== straightReasons.TRUNCATED) return null;
    const canonicalDefinition = ({kind, line, column}) => ({kind, line, column});
    const uses = report.uses.map(item => ({
      name: item.name, line: item.line, column: item.column, scopeName: item.scopeName, scopeLine: item.scopeLine,
      classification: item.classification,
      ...(structured
        ? {definitions: item.definitions.map(canonicalDefinition), mayBeUnbound: item.mayBeUnbound}
        : {definition: item.definition === null ? null : canonicalDefinition(item.definition)})
    }));
    return {
      schemaVersion, status, executed: false, implementationLinked: false, proof: 'NOT_A_PROOF',
      semanticAnalysis: 'NOT_IMPLEMENTED', reachingDefinitions: reaching, scope,
      classification: {
        syntaxParsing: 'NOT_A_SYNTAX_CERTIFICATE',
        [structured ? 'syntacticControlFlow' : 'straightLineDefinitions']: status, reachingDefinitions: reaching,
        typeChecking: 'NOT_PERFORMED', semanticAnalysis: 'NOT_IMPLEMENTED', runtimeVerification: 'NOT_PERFORMED',
        formalVerification: 'NOT_PERFORMED', sourceExecuted: false
      },
      sourcePath: bound.path, sourceSha256: bound.sourceSha256, sourceBytes: bound.source.length,
      revisionSha256: bound.revisionSha256, languageVersion: '3.12.8', analyzerSha256: manifest.straightLineAnalyzerSha256,
      ...(status === 'CLASSIFIED' ? {} : {reason: report.reason}),
      ...(status === 'UNMODELED_SCOPE' && report.detail !== undefined ? {detail: report.detail} : {}),
      uses, runtime: {implementation: 'CPython', version: '3.12.8', uid: 1000, gid: 1000}
    };
  } catch {
    return null;
  }
}

export function pythonStraightSampleAdapter(options = {}) {
  const schemaVersion = options.schemaVersion === 2 ? 2 : 1;
  const structured = schemaVersion === 2;
  const manifest = pythonSampleToolchain(options.approvedToolchain, 'straightLineAnalyzerSha256');
  const execute = typeof options.execute === 'function' ? options.execute : createPythonStraightVmExecutor({
    toolchainManifest: options.toolchainManifest, toolchainTrust: options.toolchainTrust,
    toolchainApproval: options.toolchainApproval, kernel: options.kernel, initrd: options.initrd,
    workspaceRoot: options.workspaceRoot, reportRoot: options.reportRoot,
    project: 'testlab-python-straight', acceleration: options.acceleration ?? 'tcg', timeoutMs: 120000
  });
  return {
    id: structured ? 'isolated-python-3.12.8-syntactic-control-flow' : 'isolated-python-3.12.8-straight-line',
    language: 'python', mode: structured ? 'single-file-syntactic-control-flow' : 'single-file-straight-line-definitions',
    toolchain: 'CPython 3.12.8',
    executionEnvironment: 'QEMU_PYTHON_STRAIGHT_V1',
    passingStatuses: Object.freeze(['CLASSIFIED']),
    bind(sample) {
      const source = sample?.source;
      if (!pythonRelativePath(sample?.path) || typeof sample?.revisionSha256 !== 'string' || !sha256.test(sample.revisionSha256) ||
          !(source instanceof Uint8Array) || source.length < 1 || source.length > 1024 * 1024) throw Error('Invalid immutable Python sample');
      const bytes = Buffer.from(source);
      new TextDecoder('utf-8', {fatal: true}).decode(bytes);
      return {path: sample.path, revisionSha256: sample.revisionSha256, sourceSha256: digest(bytes), source: bytes};
    },
    canonicalize: (report, bound) => canonicalPythonStraight(report, bound, manifest, schemaVersion),
    async observe(bound) {
      const {parsed, reportId} = await pinnedGuestStdout(execute, '/testlab/backend/tools/python-straight-line-definitions.py', pythonGuestRequest(bound, schemaVersion));
      if (parsed?.analyzerSha256 !== manifest.straightLineAnalyzerSha256 || parsed.reachingDefinitions === 'DECIDED' ||
          parsed.semanticAnalysis !== 'NOT_IMPLEMENTED' || parsed.executed !== false || parsed.proof !== 'NOT_A_PROOF' ||
          parsed.implementationLinked !== false || parsed.schemaVersion !== schemaVersion) {
        throw Error('Python straight-line evidence does not match the approved toolchain and source');
      }
      return {...parsed, executionReportId: reportId};
    }
  };
}

export function sampleAssuranceAdapter(id, options = {}) {
  if (['javascript','typescript','python','go','c','cpp','java','csharp','dart','rust'].some(language=>id===language+'-closed-loop-progress')) return createLoopProgressSampleAdapter(id.replace('-closed-loop-progress',''),options);
  if(id==='fixed-jvm-language-artifact') return createFixedJvmLanguageArtifactSampleAdapter(options);
  if(id==='fixed-csharp-il-provenance') return createFixedCSharpIlSampleAdapter(options);
  if(id==='fixed-dart-aot-provenance') return createFixedDartAotSampleAdapter(options);
  for(const language of ['zig','fortran'])if(id==='fixed-'+language+'-object-provenance')return createFixedSystemsObjectSampleAdapter(language,options);
  if(id==='fixed-rust-object-provenance') return createFixedRustObjectSampleAdapter(options);
  for(const language of ['c','cpp'])if(id===language+'-native-include-closure')return createNativeCDependencySampleAdapter(language,options);
  for(const language of ['c','cpp'])if(id===language+'-native-privacy-flow')return createNativeCPrivacyFlowSampleAdapter(language,options);
  for(const language of ['c','cpp'])if(id==='fixed-'+language+'-privacy')return createFixedNativeCPrivacySampleAdapter(language,options);
  for(const language of ['javascript','typescript'])if(id==='fixed-'+language+'-v8-cache')return createFixedV8CacheSampleAdapter(language,options);
  if(id==='fixed-java-generated-origin') return createFixedJavaGeneratedSampleAdapter(options);
  if(id==='fixed-go-generated-origin') return createFixedGoGeneratedSampleAdapter(options);
  if(id==='fixed-python-generated-ast') return createFixedPythonGeneratedSampleAdapter(options);
  if(id==='fixed-python-bytecode-provenance') return createFixedPythonBytecodeSampleAdapter(options);
  if(id==='java-native-dependency-review') return createJavaDependencySampleAdapter(options);
  if(id==='fixed-java-classfile-provenance') return createFixedJavaClassfileSampleAdapter(options);
  if(id==='csharp-native-security-api-review') return createCSharpSecuritySampleAdapter(options);
  if(id==='java-native-security-api-review') return createJavaSecuritySampleAdapter(options);
  if(id==='csharp-native-privacy-flow') return createCSharpPrivacySampleAdapter(options);
  if(id==='java-native-privacy-flow') return createJavaPrivacySampleAdapter(options);
  if(id==='go-native-privacy-flow') return createGoPrivacySampleAdapter(options);
  if(id==='go-enrolled-security-api-review') return createGoSecuritySampleAdapter(options);
  if(id==='closed-finite-source-specification') return createFiniteSourceSpecificationSampleAdapter(options);
  if(id==='closed-integer-pipeline') return createIntegerPipelineSampleAdapter(options);
  if (integerModelLanguages.some(language=>id===language+'-closed-integer-interval')) return createIntegerIntervalSampleAdapter(id.replace('-closed-integer-interval',''),options);
  if (id === 'go-syntax') return goSyntaxSampleAdapter(options);
  if (id === 'c-native-memory-analyzer') return nativeMemorySampleAdapter('c');
  if (id === 'cpp-native-memory-analyzer') return nativeMemorySampleAdapter('cpp');
  if (id === 'go-typed-channel-concurrency') return goConcurrencySampleAdapter(options);
  if (id === 'go-syntactic-control-flow') return goSyntacticFlowSampleAdapter(options);
  if (id === 'go-submitted-bindings') return goSubmittedBindingsSampleAdapter(options);
  if (id === 'go-submitted-dependencies') return goSubmittedDependenciesSampleAdapter(options);
  if (id === 'go-submitted-types') return goSubmittedTypesSampleAdapter(options);
  if (id === 'javascript-syntax') return scriptSyntaxSampleAdapter(true);
  if (id === 'typescript-syntax') return typeScriptSyntaxSampleAdapter();
  if (id === 'javascript-typescript-security') return scriptSecuritySampleAdapter();
  if (id === 'javascript-typescript-async-promises') return asyncPromiseSampleAdapter();
  if (id === 'javascript-typescript-submitted-program') return mixedProgramSampleAdapter();
  if (id === 'javascript-typescript-submitted-types') return submittedTypesSampleAdapter(true);
  if (id === 'typescript-submitted-types') return typeScriptSubmittedTypesSampleAdapter();
  if (id === 'python-ast') return pythonAstSampleAdapter(pythonGuestAdapterOptions(options));
  if (id === 'python-bounded-flow') return pythonBoundedFlowSampleAdapter(pythonGuestAdapterOptions(options));
  if (id === 'python-exception-syntax') return pythonExceptionSampleAdapter(pythonGuestAdapterOptions(options));
  if (id === 'python-same-scope') return pythonScopeSampleAdapter(pythonGuestAdapterOptions(options));
  if (id === 'python-lexical-scopes') return pythonLexicalSampleAdapter(pythonGuestAdapterOptions(options));
  if (id === 'python-straight-line') return pythonStraightSampleAdapter(pythonGuestAdapterOptions(options));
  if (id === 'python-syntactic-control-flow') return pythonStraightSampleAdapter({...pythonGuestAdapterOptions(options), schemaVersion: 2});
  if (id === 'c-bounded-syntax') return systemsSyntaxSampleAdapter('c');
  if (id === 'cpp-bounded-syntax') return systemsSyntaxSampleAdapter('cpp');
  if (id === 'rust-bounded-syntax') return systemsSyntaxSampleAdapter('rust');
  if (id === 'java-bounded-syntax') return systemsSyntaxSampleAdapter('java');
  if (id === 'shell-bounded-syntax') return systemsSyntaxSampleAdapter('shell');
  if (id === 'php-bounded-syntax') return scriptingSyntaxSampleAdapter('php');
  if (id === 'ruby-bounded-syntax') return scriptingSyntaxSampleAdapter('ruby');
  if (id === 'lua-bounded-syntax') return scriptingSyntaxSampleAdapter('lua');
  if (id === 'sql-bounded-syntax') return querySyntaxSampleAdapter('sql');
  if (id === 'graphql-bounded-syntax') return querySyntaxSampleAdapter('graphql');
  if (id === 'dart-bounded-syntax') return dartSyntaxSampleAdapter();
  if (id === 'zig-bounded-syntax') return zigSyntaxSampleAdapter();
  if (id === 'ada-bounded-syntax') return adaSyntaxSampleAdapter();
  if (id === 'assembly-bounded-syntax') return assemblySyntaxSampleAdapter();
  if (id === 'kotlin-bounded-syntax') return kotlinSyntaxSampleAdapter();
  if (id === 'csharp-bounded-syntax') return csharpSyntaxSampleAdapter();
  if (typeof id === 'string' && id.startsWith('grammar-syntax:')) return grammarSyntaxSampleAdapter(id.slice('grammar-syntax:'.length), options);
  if (id === 'scala-bounded-syntax') return scalaSyntaxSampleAdapter();
  if (id === 'yaml-static-configuration') return configurationSampleAdapter('yaml');
  if (id === 'dockerfile-static-configuration') return configurationSampleAdapter('dockerfile');
  throw Error('Unregistered sample adapter');
}

const systemsExtensions = {
  c: ['.c', '.h'],
  cpp: ['.cc', '.cpp', '.cxx', '.hh', '.hpp', '.hxx', '.h'],
  rust: ['.rs'],
  java: ['.java'],
  shell: ['.sh', '.bash'],
};

function systemsSyntaxSampleAdapter(language) {
  const extensions = systemsExtensions[language];
  return {
    id: `isolated-${language}-bounded-syntax`,
    language,
    mode: 'single-file-bounded-syntax',
    toolchain: 'testlab-bounded-frontend',
    passingStatuses: Object.freeze(['PARSED']),
    bind(sample) {
      const source = sample?.source;
      const path = sample?.path;
      const extension = typeof path === 'string' ? path.slice(path.lastIndexOf('.')) : '';
      if (!extensions.includes(extension) || path.length > 4096 || path.includes('\\') || path.includes('\0') ||
          path.split('/').some(part => !part || part === '.' || part === '..') ||
          typeof sample?.revisionSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(sample.revisionSha256) ||
          !(source instanceof Uint8Array) || source.length < 1 || source.length > 64 * 1024) {
        throw Error('Invalid immutable systems sample');
      }
      const bytes = Buffer.from(source);
      new TextDecoder('utf-8', {fatal: true}).decode(bytes);
      return Object.freeze({path, revisionSha256: sample.revisionSha256, sourceSha256: digest(bytes), source: bytes});
    },
    canonicalize(report, bound) {
      if (!report || report.schemaVersion !== 1 || report.executed !== false || report.nativeExecution !== 'NOT_PERFORMED' ||
          report.semanticAnalysis !== 'NOT_IMPLEMENTED' || report.language !== language || report.languageVersion !== 'NOT_DETERMINED' ||
          report.proof !== 'NOT_A_PROOF' || report.implementationLinked !== false || report.reachingDefinitions !== 'NOT_DECIDED' ||
          report.sourcePath !== bound.path || report.sourceSha256 !== bound.sourceSha256 || report.sourceBytes !== bound.source.length ||
          !['PARSED', 'SYNTAX_ERROR', 'REJECTED', 'UNSUPPORTED'].includes(report.status) ||
          !report.controlFlow || !report.dataFlow || !report.dependencies || !Array.isArray(report.symbols) || !Array.isArray(report.functions)) {
        return null;
      }
      return {
        schemaVersion: 1, status: report.status, language: report.language, languageVersion: 'NOT_DETERMINED',
        dialect: report.dialect, sourcePath: report.sourcePath, sourceSha256: report.sourceSha256, sourceBytes: report.sourceBytes,
        semanticAnalysis: 'NOT_IMPLEMENTED', executed: false, nativeExecution: 'NOT_PERFORMED', proof: 'NOT_A_PROOF',
        implementationLinked: false, reachingDefinitions: 'NOT_DECIDED', diagnostics: report.diagnostics,
        className: report.className ?? null, symbols: report.symbols, functions: report.functions, nodes: report.nodes,
        controlFlow: report.controlFlow, dataFlow: report.dataFlow, dependencies: report.dependencies,
        completedCapabilities: report.completedCapabilities,
      };
    },
    async observe(bound) {
      return systemsSampleObservation(language, new TextDecoder('utf-8', {fatal: true}).decode(bound.source), bound.path);
    },
  };
}

const scriptingExtensions = {
  php: ['.php', '.phtml'],
  ruby: ['.rb'],
  lua: ['.lua'],
};

function scriptingSyntaxSampleAdapter(language) {
  const extensions = scriptingExtensions[language];
  return {
    id: `isolated-${language}-bounded-syntax`,
    language,
    mode: 'single-file-bounded-syntax',
    toolchain: 'testlab-bounded-frontend',
    passingStatuses: Object.freeze(['PARSED']),
    bind(sample) {
      const source = sample?.source;
      const path = sample?.path;
      const extension = typeof path === 'string' ? path.slice(path.lastIndexOf('.')) : '';
      if (!extensions.includes(extension) || path.length > 4096 || path.includes('\\') || path.includes('\0') ||
          path.split('/').some(part => !part || part === '.' || part === '..') ||
          typeof sample?.revisionSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(sample.revisionSha256) ||
          !(source instanceof Uint8Array) || source.length < 1 || source.length > 64 * 1024) {
        throw Error('Invalid immutable scripting sample');
      }
      const bytes = Buffer.from(source);
      new TextDecoder('utf-8', {fatal: true}).decode(bytes);
      return Object.freeze({path, revisionSha256: sample.revisionSha256, sourceSha256: digest(bytes), source: bytes});
    },
    canonicalize(report, bound) {
      if (!report || report.schemaVersion !== 1 || report.executed !== false || report.nativeExecution !== 'NOT_PERFORMED' ||
          report.semanticAnalysis !== 'NOT_IMPLEMENTED' || report.language !== language || report.languageVersion !== 'NOT_DETERMINED' ||
          report.proof !== 'NOT_A_PROOF' || report.implementationLinked !== false || report.reachingDefinitions !== 'NOT_DECIDED' ||
          report.sourcePath !== bound.path || report.sourceSha256 !== bound.sourceSha256 || report.sourceBytes !== bound.source.length ||
          !['PARSED', 'SYNTAX_ERROR', 'REJECTED', 'UNSUPPORTED'].includes(report.status) ||
          !report.controlFlow || !report.dataFlow || !report.dependencies || !Array.isArray(report.symbols) || !Array.isArray(report.functions)) {
        return null;
      }
      return {
        schemaVersion: 1, status: report.status, language: report.language, languageVersion: 'NOT_DETERMINED',
        dialect: report.dialect, sourcePath: report.sourcePath, sourceSha256: report.sourceSha256, sourceBytes: report.sourceBytes,
        semanticAnalysis: 'NOT_IMPLEMENTED', executed: false, nativeExecution: 'NOT_PERFORMED', proof: 'NOT_A_PROOF',
        implementationLinked: false, reachingDefinitions: 'NOT_DECIDED', diagnostics: report.diagnostics,
        symbols: report.symbols, functions: report.functions, nodes: report.nodes,
        controlFlow: report.controlFlow, dataFlow: report.dataFlow, dependencies: report.dependencies,
        completedCapabilities: report.completedCapabilities,
      };
    },
    async observe(bound) {
      return scriptingSampleObservation(language, new TextDecoder('utf-8', {fatal: true}).decode(bound.source), bound.path);
    },
  };
}

function dartSyntaxSampleAdapter() {
  return {
    id: 'isolated-dart-bounded-syntax',
    language: 'dart',
    mode: 'single-file-bounded-syntax',
    toolchain: 'testlab-bounded-frontend',
    passingStatuses: Object.freeze(['PARSED']),
    bind(sample) {
      const source = sample?.source;
      const path = sample?.path;
      if (typeof path !== 'string' || !path.endsWith('.dart') || path.length > 4096 || path.includes('\\') || path.includes('\0') ||
          path.split('/').some(part => !part || part === '.' || part === '..') ||
          typeof sample?.revisionSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(sample.revisionSha256) ||
          !(source instanceof Uint8Array) || source.length < 1 || source.length > 64 * 1024) {
        throw Error('Invalid immutable Dart sample');
      }
      const bytes = Buffer.from(source);
      new TextDecoder('utf-8', {fatal: true}).decode(bytes);
      return Object.freeze({path, revisionSha256: sample.revisionSha256, sourceSha256: digest(bytes), source: bytes});
    },
    canonicalize(report, bound) {
      if (!report || report.schemaVersion !== 1 || report.executed !== false || report.nativeExecution !== 'NOT_PERFORMED' ||
          report.semanticAnalysis !== 'NOT_IMPLEMENTED' || report.language !== 'dart' || report.languageVersion !== 'NOT_DETERMINED' ||
          report.proof !== 'NOT_A_PROOF' || report.implementationLinked !== false || report.reachingDefinitions !== 'NOT_DECIDED' ||
          report.sourcePath !== bound.path || report.sourceSha256 !== bound.sourceSha256 || report.sourceBytes !== bound.source.length ||
          !['PARSED', 'SYNTAX_ERROR', 'REJECTED', 'UNSUPPORTED'].includes(report.status) ||
          !report.controlFlow || !report.dataFlow || !report.dependencies || !Array.isArray(report.symbols) || !Array.isArray(report.functions)) {
        return null;
      }
      return {
        schemaVersion: 1, status: report.status, language: report.language, languageVersion: 'NOT_DETERMINED',
        dialect: report.dialect, sourcePath: report.sourcePath, sourceSha256: report.sourceSha256, sourceBytes: report.sourceBytes,
        semanticAnalysis: 'NOT_IMPLEMENTED', executed: false, nativeExecution: 'NOT_PERFORMED', proof: 'NOT_A_PROOF',
        implementationLinked: false, reachingDefinitions: 'NOT_DECIDED', diagnostics: report.diagnostics,
        symbols: report.symbols, functions: report.functions, nodes: report.nodes,
        controlFlow: report.controlFlow, dataFlow: report.dataFlow, dependencies: report.dependencies,
        completedCapabilities: report.completedCapabilities,
      };
    },
    async observe(bound) {
      return dartSampleObservation(new TextDecoder('utf-8', {fatal: true}).decode(bound.source), bound.path);
    },
  };
}

function zigSyntaxSampleAdapter() {
  return {
    id: 'isolated-zig-bounded-syntax',
    language: 'zig',
    mode: 'single-file-bounded-syntax',
    toolchain: 'testlab-bounded-frontend',
    passingStatuses: Object.freeze(['PARSED']),
    bind(sample) {
      const source = sample?.source;
      const path = sample?.path;
      if (typeof path !== 'string' || !path.endsWith('.zig') || path.length > 4096 || path.includes('\\') || path.includes('\0') ||
          path.split('/').some(part => !part || part === '.' || part === '..') ||
          typeof sample?.revisionSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(sample.revisionSha256) ||
          !(source instanceof Uint8Array) || source.length < 1 || source.length > 64 * 1024) {
        throw Error('Invalid immutable Zig sample');
      }
      const bytes = Buffer.from(source);
      new TextDecoder('utf-8', {fatal: true}).decode(bytes);
      return Object.freeze({path, revisionSha256: sample.revisionSha256, sourceSha256: digest(bytes), source: bytes});
    },
    canonicalize(report, bound) {
      if (!report || report.schemaVersion !== 1 || report.executed !== false || report.nativeExecution !== 'NOT_PERFORMED' ||
          report.semanticAnalysis !== 'NOT_IMPLEMENTED' || report.language !== 'zig' || report.languageVersion !== 'NOT_DETERMINED' ||
          report.proof !== 'NOT_A_PROOF' || report.implementationLinked !== false || report.reachingDefinitions !== 'NOT_DECIDED' ||
          report.sourcePath !== bound.path || report.sourceSha256 !== bound.sourceSha256 || report.sourceBytes !== bound.source.length ||
          !['PARSED', 'SYNTAX_ERROR', 'REJECTED', 'UNSUPPORTED'].includes(report.status) ||
          !report.controlFlow || !report.dataFlow || !report.dependencies || !Array.isArray(report.symbols) || !Array.isArray(report.functions)) {
        return null;
      }
      return {
        schemaVersion: 1, status: report.status, language: report.language, languageVersion: 'NOT_DETERMINED',
        dialect: report.dialect, sourcePath: report.sourcePath, sourceSha256: report.sourceSha256, sourceBytes: report.sourceBytes,
        semanticAnalysis: 'NOT_IMPLEMENTED', executed: false, nativeExecution: 'NOT_PERFORMED', proof: 'NOT_A_PROOF',
        implementationLinked: false, reachingDefinitions: 'NOT_DECIDED', diagnostics: report.diagnostics,
        symbols: report.symbols, functions: report.functions, nodes: report.nodes,
        controlFlow: report.controlFlow, dataFlow: report.dataFlow, dependencies: report.dependencies,
        completedCapabilities: report.completedCapabilities,
      };
    },
    async observe(bound) {
      return zigSampleObservation(new TextDecoder('utf-8', {fatal: true}).decode(bound.source), bound.path);
    },
  };
}

function adaSyntaxSampleAdapter() {
  return {
    id: 'isolated-ada-bounded-syntax',
    language: 'ada',
    mode: 'single-file-bounded-syntax',
    toolchain: 'testlab-bounded-frontend',
    passingStatuses: Object.freeze(['PARSED']),
    bind(sample) {
      const source = sample?.source;
      const path = sample?.path;
      const extension = typeof path === 'string' ? path.slice(path.lastIndexOf('.')).toLowerCase() : '';
      if ((extension !== '.adb' && extension !== '.ads') || path.length > 4096 || path.includes('\\') || path.includes('\0') ||
          path.split('/').some(part => !part || part === '.' || part === '..') ||
          typeof sample?.revisionSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(sample.revisionSha256) ||
          !(source instanceof Uint8Array) || source.length < 1 || source.length > 64 * 1024) {
        throw Error('Invalid immutable Ada sample');
      }
      const bytes = Buffer.from(source);
      new TextDecoder('utf-8', {fatal: true}).decode(bytes);
      return Object.freeze({path, revisionSha256: sample.revisionSha256, sourceSha256: digest(bytes), source: bytes});
    },
    canonicalize(report, bound) {
      if (!report || report.schemaVersion !== 1 || report.executed !== false || report.nativeExecution !== 'NOT_PERFORMED' ||
          report.semanticAnalysis !== 'NOT_IMPLEMENTED' || report.language !== 'ada' || report.languageVersion !== 'NOT_DETERMINED' ||
          report.proof !== 'NOT_A_PROOF' || report.implementationLinked !== false || report.reachingDefinitions !== 'NOT_DECIDED' ||
          report.sourcePath !== bound.path || report.sourceSha256 !== bound.sourceSha256 || report.sourceBytes !== bound.source.length ||
          !['PARSED', 'SYNTAX_ERROR', 'REJECTED', 'UNSUPPORTED'].includes(report.status) ||
          !report.controlFlow || !report.dataFlow || !report.dependencies || !Array.isArray(report.symbols) || !Array.isArray(report.functions)) {
        return null;
      }
      return {
        schemaVersion: 1, status: report.status, language: report.language, languageVersion: 'NOT_DETERMINED',
        dialect: report.dialect, sourcePath: report.sourcePath, sourceSha256: report.sourceSha256, sourceBytes: report.sourceBytes,
        semanticAnalysis: 'NOT_IMPLEMENTED', executed: false, nativeExecution: 'NOT_PERFORMED', proof: 'NOT_A_PROOF',
        implementationLinked: false, reachingDefinitions: 'NOT_DECIDED', diagnostics: report.diagnostics,
        symbols: report.symbols, functions: report.functions, nodes: report.nodes,
        controlFlow: report.controlFlow, dataFlow: report.dataFlow, dependencies: report.dependencies,
        completedCapabilities: report.completedCapabilities,
      };
    },
    async observe(bound) {
      return adaSampleObservation(new TextDecoder('utf-8', {fatal: true}).decode(bound.source), bound.path);
    },
  };
}

function assemblySyntaxSampleAdapter() {
  return {
    id: 'isolated-assembly-bounded-syntax',
    language: 'assembly',
    mode: 'single-file-bounded-syntax',
    toolchain: 'testlab-bounded-frontend',
    passingStatuses: Object.freeze(['PARSED']),
    bind(sample) {
      const source = sample?.source;
      const path = sample?.path;
      const extension = typeof path === 'string' ? path.slice(path.lastIndexOf('.')) : '';
      if (!['.s', '.S', '.asm'].includes(extension) || path.length > 4096 || path.includes('\\') || path.includes('\0') ||
          path.split('/').some(part => !part || part === '.' || part === '..') ||
          typeof sample?.revisionSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(sample.revisionSha256) ||
          !(source instanceof Uint8Array) || source.length < 1 || source.length > 64 * 1024) {
        throw Error('Invalid immutable assembly sample');
      }
      const bytes = Buffer.from(source);
      new TextDecoder('utf-8', {fatal: true}).decode(bytes);
      return Object.freeze({path, revisionSha256: sample.revisionSha256, sourceSha256: digest(bytes), source: bytes});
    },
    canonicalize(report, bound) {
      if (!report || report.schemaVersion !== 1 || report.executed !== false || report.nativeExecution !== 'NOT_PERFORMED' ||
          report.semanticAnalysis !== 'NOT_IMPLEMENTED' || report.language !== 'assembly' || report.languageVersion !== 'NOT_DETERMINED' ||
          report.architecture !== 'NOT_DETERMINED' ||
          report.proof !== 'NOT_A_PROOF' || report.implementationLinked !== false || report.reachingDefinitions !== 'NOT_DECIDED' ||
          report.sourcePath !== bound.path || report.sourceSha256 !== bound.sourceSha256 || report.sourceBytes !== bound.source.length ||
          !['PARSED', 'SYNTAX_ERROR', 'REJECTED', 'UNSUPPORTED'].includes(report.status) ||
          !report.controlFlow || !report.dataFlow || !report.dependencies || !Array.isArray(report.symbols) || !Array.isArray(report.functions)) {
        return null;
      }
      return {
        schemaVersion: 1, status: report.status, language: report.language, languageVersion: 'NOT_DETERMINED',
        architecture: 'NOT_DETERMINED', dialect: report.dialect, sourcePath: report.sourcePath, sourceSha256: report.sourceSha256,
        sourceBytes: report.sourceBytes, semanticAnalysis: 'NOT_IMPLEMENTED', executed: false, nativeExecution: 'NOT_PERFORMED',
        proof: 'NOT_A_PROOF', implementationLinked: false, reachingDefinitions: 'NOT_DECIDED', diagnostics: report.diagnostics,
        symbols: report.symbols, functions: report.functions, nodes: report.nodes,
        controlFlow: report.controlFlow, dataFlow: report.dataFlow, dependencies: report.dependencies,
        completedCapabilities: report.completedCapabilities,
      };
    },
    async observe(bound) {
      return assemblySampleObservation(new TextDecoder('utf-8', {fatal: true}).decode(bound.source), bound.path);
    },
  };
}

function kotlinSyntaxSampleAdapter() {
  return {
    id: 'isolated-kotlin-bounded-syntax',
    language: 'kotlin',
    mode: 'single-file-bounded-syntax',
    toolchain: 'testlab-bounded-frontend',
    passingStatuses: Object.freeze(['PARSED']),
    bind(sample) {
      const source = sample?.source;
      const path = sample?.path;
      const extension = typeof path === 'string' ? path.slice(path.lastIndexOf('.')) : '';
      if (extension !== '.kt' || path.length > 4096 || path.includes('\\') || path.includes('\0') ||
          path.split('/').some(part => !part || part === '.' || part === '..') ||
          typeof sample?.revisionSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(sample.revisionSha256) ||
          !(source instanceof Uint8Array) || source.length < 1 || source.length > 64 * 1024) {
        throw Error('Invalid immutable Kotlin sample');
      }
      const bytes = Buffer.from(source);
      new TextDecoder('utf-8', {fatal: true}).decode(bytes);
      return Object.freeze({path, revisionSha256: sample.revisionSha256, sourceSha256: digest(bytes), source: bytes});
    },
    canonicalize(report, bound) {
      if (!report || report.schemaVersion !== 1 || report.executed !== false || report.nativeExecution !== 'NOT_PERFORMED' ||
          report.semanticAnalysis !== 'NOT_IMPLEMENTED' || report.language !== 'kotlin' || report.languageVersion !== 'NOT_DETERMINED' ||
          report.proof !== 'NOT_A_PROOF' || report.implementationLinked !== false || report.reachingDefinitions !== 'NOT_DECIDED' ||
          report.sourcePath !== bound.path || report.sourceSha256 !== bound.sourceSha256 || report.sourceBytes !== bound.source.length ||
          !['PARSED', 'SYNTAX_ERROR', 'REJECTED', 'UNSUPPORTED'].includes(report.status) ||
          !report.controlFlow || !report.dataFlow || !report.dependencies || !Array.isArray(report.symbols) || !Array.isArray(report.functions)) {
        return null;
      }
      return {
        schemaVersion: 1, status: report.status, language: report.language, languageVersion: 'NOT_DETERMINED',
        dialect: report.dialect, sourcePath: report.sourcePath, sourceSha256: report.sourceSha256, sourceBytes: report.sourceBytes,
        semanticAnalysis: 'NOT_IMPLEMENTED', executed: false, nativeExecution: 'NOT_PERFORMED', proof: 'NOT_A_PROOF',
        implementationLinked: false, reachingDefinitions: 'NOT_DECIDED', diagnostics: report.diagnostics,
        symbols: report.symbols, functions: report.functions, nodes: report.nodes,
        controlFlow: report.controlFlow, dataFlow: report.dataFlow, dependencies: report.dependencies,
        completedCapabilities: report.completedCapabilities,
      };
    },
    async observe(bound) {
      return kotlinSampleObservation(new TextDecoder('utf-8', {fatal: true}).decode(bound.source), bound.path);
    },
  };
}

function csharpSyntaxSampleAdapter() {
  return {
    id: 'isolated-csharp-bounded-syntax',
    language: 'csharp',
    mode: 'single-file-bounded-syntax',
    toolchain: 'testlab-bounded-frontend',
    passingStatuses: Object.freeze(['PARSED']),
    bind(sample) {
      const source = sample?.source;
      const path = sample?.path;
      const extension = typeof path === 'string' ? path.slice(path.lastIndexOf('.')) : '';
      if (extension !== '.cs' || path.length > 4096 || path.includes('\\') || path.includes('\0') ||
          path.split('/').some(part => !part || part === '.' || part === '..') ||
          typeof sample?.revisionSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(sample.revisionSha256) ||
          !(source instanceof Uint8Array) || source.length < 1 || source.length > 64 * 1024) {
        throw Error('Invalid immutable C# sample');
      }
      const bytes = Buffer.from(source);
      new TextDecoder('utf-8', {fatal: true}).decode(bytes);
      return Object.freeze({path, revisionSha256: sample.revisionSha256, sourceSha256: digest(bytes), source: bytes});
    },
    canonicalize(report, bound) {
      if (!report || report.schemaVersion !== 1 || report.executed !== false || report.nativeExecution !== 'NOT_PERFORMED' ||
          report.semanticAnalysis !== 'NOT_IMPLEMENTED' || report.language !== 'csharp' || report.languageVersion !== 'NOT_DETERMINED' ||
          report.proof !== 'NOT_A_PROOF' || report.implementationLinked !== false || report.reachingDefinitions !== 'NOT_DECIDED' ||
          report.sourcePath !== bound.path || report.sourceSha256 !== bound.sourceSha256 || report.sourceBytes !== bound.source.length ||
          !['PARSED', 'SYNTAX_ERROR', 'REJECTED', 'UNSUPPORTED'].includes(report.status) ||
          !report.controlFlow || !report.dataFlow || !report.dependencies || !Array.isArray(report.symbols) || !Array.isArray(report.functions)) {
        return null;
      }
      return {
        schemaVersion: 1, status: report.status, language: report.language, languageVersion: 'NOT_DETERMINED',
        dialect: report.dialect, sourcePath: report.sourcePath, sourceSha256: report.sourceSha256, sourceBytes: report.sourceBytes,
        semanticAnalysis: 'NOT_IMPLEMENTED', executed: false, nativeExecution: 'NOT_PERFORMED', proof: 'NOT_A_PROOF',
        implementationLinked: false, reachingDefinitions: 'NOT_DECIDED', diagnostics: report.diagnostics,
        symbols: report.symbols, functions: report.functions, nodes: report.nodes,
        controlFlow: report.controlFlow, dataFlow: report.dataFlow, dependencies: report.dependencies,
        completedCapabilities: report.completedCapabilities,
      };
    },
    async observe(bound) {
      return csharpSampleObservation(new TextDecoder('utf-8', {fatal: true}).decode(bound.source), bound.path);
    },
  };
}

function scalaSyntaxSampleAdapter() {
  const decoder = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});
  return {
    id: 'isolated-scala-bounded-syntax',
    language: 'scala',
    mode: 'single-file-bounded-syntax',
    toolchain: 'testlab-bounded-frontend',
    passingStatuses: Object.freeze(['PARSED']),
    bind(sample) {
      const {path, source, revisionSha256} = sample ?? {};
      if (typeof path !== 'string' || !path.endsWith('.scala') || path.length > 4096 ||
          path.includes('\\') || path.includes('\0') || path.split('/').some(part => !part || part === '.' || part === '..') ||
          typeof revisionSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(revisionSha256) ||
          !(source instanceof Uint8Array) || source.length < 1 || source.length > 64 * 1024) {
        throw Error('Invalid immutable Scala sample');
      }
      const bytes = Buffer.from(source);
      decoder.decode(bytes);
      return Object.freeze({path, revisionSha256, sourceSha256: digest(bytes), source: bytes});
    },
    canonicalize(report, bound) {
      if (!report || report.schemaVersion !== 1 || report.language !== 'scala' ||
          report.languageVersion !== 'NOT_DETERMINED' || report.dialect !== 'bounded-scala-3-top-level-1' ||
          !['PARSED', 'SYNTAX_ERROR', 'REJECTED', 'UNSUPPORTED'].includes(report.status) ||
          report.executed !== false || report.nativeExecution !== 'NOT_PERFORMED' || report.proof !== 'NOT_A_PROOF' ||
          report.semanticAnalysis !== 'NOT_IMPLEMENTED' || report.sourcePath !== bound.path ||
          report.sourceSha256 !== bound.sourceSha256 || report.sourceBytes !== bound.source.length ||
          !Array.isArray(report.declarations) || !Array.isArray(report.diagnostics)) return null;
      const {schemaVersion, language, languageVersion, dialect, status, sourcePath, sourceSha256, sourceBytes,
        diagnostics, declarations, semanticAnalysis, executed, nativeExecution, proof} = report;
      return {schemaVersion, language, languageVersion, dialect, status, sourcePath, sourceSha256, sourceBytes,
        diagnostics, declarations, semanticAnalysis, executed, nativeExecution, proof};
    },
    async observe(bound) {
      return scalaSampleObservation(decoder.decode(bound.source), bound.path);
    },
  };
}

const queryExtensions = {
  sql: ['.sql'],
  graphql: ['.graphql', '.gql'],
};

function querySyntaxSampleAdapter(language) {
  const extensions = queryExtensions[language];
  return {
    id: `isolated-${language}-bounded-syntax`,
    language,
    mode: 'single-file-bounded-syntax',
    toolchain: 'testlab-bounded-frontend',
    passingStatuses: Object.freeze(['PARSED']),
    bind(sample) {
      const source = sample?.source;
      const path = sample?.path;
      const extension = typeof path === 'string' ? path.slice(path.lastIndexOf('.')) : '';
      if (!extensions.includes(extension) || path.length > 4096 || path.includes('\\') || path.includes('\0') ||
          path.split('/').some(part => !part || part === '.' || part === '..') ||
          typeof sample?.revisionSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(sample.revisionSha256) ||
          !(source instanceof Uint8Array) || source.length < 1 || source.length > 64 * 1024) {
        throw Error('Invalid immutable query sample');
      }
      const bytes = Buffer.from(source);
      new TextDecoder('utf-8', {fatal: true}).decode(bytes);
      return Object.freeze({path, revisionSha256: sample.revisionSha256, sourceSha256: digest(bytes), source: bytes});
    },
    canonicalize(report, bound) {
      if (!report || report.schemaVersion !== 1 || report.executed !== false || report.nativeExecution !== 'NOT_PERFORMED' ||
          report.semanticAnalysis !== 'NOT_IMPLEMENTED' || report.language !== language || report.languageVersion !== 'NOT_DETERMINED' ||
          report.proof !== 'NOT_A_PROOF' || report.implementationLinked !== false || report.reachingDefinitions !== 'NOT_DECIDED' ||
          report.sourcePath !== bound.path || report.sourceSha256 !== bound.sourceSha256 || report.sourceBytes !== bound.source.length ||
          !['PARSED', 'SYNTAX_ERROR', 'REJECTED', 'UNSUPPORTED'].includes(report.status) ||
          !report.controlFlow || !report.dataFlow || !report.dependencies || !Array.isArray(report.symbols) || !Array.isArray(report.functions)) {
        return null;
      }
      return {
        schemaVersion: 1, status: report.status, language: report.language, languageVersion: 'NOT_DETERMINED',
        dialect: report.dialect, sourcePath: report.sourcePath, sourceSha256: report.sourceSha256, sourceBytes: report.sourceBytes,
        semanticAnalysis: 'NOT_IMPLEMENTED', executed: false, nativeExecution: 'NOT_PERFORMED', proof: 'NOT_A_PROOF',
        implementationLinked: false, reachingDefinitions: 'NOT_DECIDED', diagnostics: report.diagnostics,
        symbols: report.symbols, functions: report.functions, nodes: report.nodes,
        controlFlow: report.controlFlow, dataFlow: report.dataFlow, dependencies: report.dependencies,
        completedCapabilities: report.completedCapabilities,
      };
    },
    async observe(bound) {
      return querySampleObservation(language, new TextDecoder('utf-8', {fatal: true}).decode(bound.source), bound.path);
    },
  };
}
