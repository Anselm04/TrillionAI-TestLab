import {createHash, randomUUID} from 'node:crypto';
import {constants} from 'node:fs';
import {mkdtemp, open, realpath, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute, join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
import {inspectElfArtifact} from './elf-artifact.js';

// Operator-owned, fixed fixtures only. This profile compiles objects as data;
// it never accepts or executes customer code and does not imply host isolation.
const profiles = Object.freeze({
  c: Object.freeze({driver: '/usr/bin/gcc', frontend: 'cc1', filename: 'fixture.c', standard: 'c11'}),
  cpp: Object.freeze({driver: '/usr/bin/g++', frontend: 'cc1plus', filename: 'fixture.cpp', standard: 'c++17'}),
});
const fixtures = Object.freeze({
  increment: 'int testlab_fixture(int value) { return value + 1; }\n',
  'increment-drift': 'int testlab_fixture(int value) { return value + 2; }\n',
  'invalid-syntax': 'int testlab_fixture(int value) { return value + ; }\n',
});
const sha = /^[a-f0-9]{64}$/;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const maxArtifact = 1024 * 1024;
const completed = observation => observation.status === 'COMMAND_SUCCEEDED' &&
  observation.exitCode === 0 && observation.terminationConfirmed && !observation.outputTruncated;
const allowedInput = new Set(['language', 'fixtureId', 'revisionSha256', 'expectedToolchainSha256', 'signal']);

async function trustedDigest(path, maxBytes = 128 * 1024 * 1024) {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const before = await file.stat();
    if (!before.isFile() || before.size < 1 || before.size > maxBytes) throw Error('Invalid toolchain component');
    const hash = createHash('sha256');
    const buffer = Buffer.alloc(64 * 1024);
    let position = 0;
    while (position < before.size) {
      const {bytesRead} = await file.read(buffer, 0, Math.min(buffer.length, before.size - position), position);
      if (!bytesRead) throw Error('Toolchain component was truncated');
      hash.update(buffer.subarray(0, bytesRead));
      position += bytesRead;
    }
    const {bytesRead} = await file.read(Buffer.alloc(1), 0, 1, before.size);
    if (bytesRead) throw Error('Toolchain component grew during inspection');
    const after = await file.stat();
    if (before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ino !== after.ino) {
      throw Error('Toolchain component changed during inspection');
    }
    return hash.digest('hex');
  } finally {
    await file.close();
  }
}

async function readBoundedObject(path) {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.size < 1 || stat.size > maxArtifact) throw Error('Object exceeds artifact budget');
    const artifact = Buffer.alloc(stat.size);
    let read = 0;
    while (read < artifact.length) {
      const {bytesRead} = await file.read(artifact, read, artifact.length - read, read);
      if (!bytesRead) throw Error('Object was truncated');
      read += bytesRead;
    }
    const {bytesRead} = await file.read(Buffer.alloc(1), 0, 1, stat.size);
    const after = await file.stat();
    if (bytesRead || after.size !== stat.size || after.mtimeMs !== stat.mtimeMs) throw Error('Object changed during inspection');
    return artifact;
  } finally { await file.close(); }
}

async function readToolField(binary, args, signal) {
  const response = await runBoundedProcess({binary, args, timeoutMs: 5000, outputLimit: 4000, signal});
  if (!completed(response)) throw Error('Toolchain metadata unavailable');
  const value = response.output.trim();
  if (!value || value.length > 4000 || value.includes('\0')) throw Error('Invalid toolchain metadata');
  return value;
}

/** Observe the local fixed compiler driver, frontend and assembler for operator enrollment.
 * Enrollment is not an independent trust verdict or a production toolchain pin.
 */
export async function registerNativeObjectToolchain(language, {signal} = {}) {
  const profile = Object.hasOwn(profiles, language) ? profiles[language] : null;
  if (!profile || process.platform !== 'linux') throw Error('Unsupported registered native build profile');
  const driver = await realpath(profile.driver);
  if (!driver.startsWith('/usr/bin/')) throw Error('Unregistered compiler driver path');
  const driverSha256 = await trustedDigest(driver);
  const frontendValue = await readToolField(driver, ['-print-prog-name=' + profile.frontend], signal);
  if (!isAbsolute(frontendValue)) throw Error('Unregistered compiler frontend path');
  const frontend = await realpath(frontendValue);
  if (!(frontend.startsWith('/usr/lib/gcc/') || frontend.startsWith('/usr/libexec/gcc/')) ||
      !frontend.endsWith('/' + profile.frontend)) throw Error('Unregistered compiler frontend path');
  const assemblerValue = await readToolField(driver, ['-print-prog-name=as'], signal);
  const assembler = await realpath(assemblerValue === 'as' ? '/usr/bin/as' : assemblerValue);
  if (!assembler.startsWith('/usr/bin/')) throw Error('Unregistered assembler path');
  const version = (await readToolField(driver, ['--version'], signal)).split('\n')[0].slice(0, 160);
  const target = await readToolField(driver, ['-dumpmachine'], signal);
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$/.test(target)) throw Error('Invalid compiler target');
  const components = [
    {role: 'driver', path: driver, sha256: driverSha256},
    {role: 'frontend', path: frontend, sha256: await trustedDigest(frontend)},
    {role: 'assembler', path: assembler, sha256: await trustedDigest(assembler)},
  ];
  if (await trustedDigest(driver) !== driverSha256) throw Error('Compiler changed during enrollment');
  const enrollment = {schemaVersion: 1, language, target, version, components};
  return {...enrollment, toolchainSha256: digest(JSON.stringify(enrollment))};
}

function blocked(reason, compilerInvoked = false) {
  return {status: 'BLOCKED', reason, compilerInvoked, executed: false, productionReady: false, deploymentAuthorized: false};
}

/** Compile a registered object fixture, retaining scope for independent replay.
 * The expected pin must be enrolled by the trusted operator, not customer input.
 */
export async function observeRegisteredNativeBuild(input = {}) {
  if (!input || Object.keys(input).some(key => !allowedInput.has(key)) ||
      !Object.hasOwn(profiles, input.language) || !Object.hasOwn(fixtures, input.fixtureId) ||
      typeof input.revisionSha256 !== 'string' || typeof input.expectedToolchainSha256 !== 'string' ||
      !sha.test(input.revisionSha256) || !sha.test(input.expectedToolchainSha256)) return blocked('UNREGISTERED_BUILD_INPUT');
  const {language, fixtureId, revisionSha256, expectedToolchainSha256, signal} = input;
  if (signal?.aborted) return blocked('CANCELLED');
  const profile = profiles[language];
  let enrolled;
  try { enrolled = await registerNativeObjectToolchain(language, {signal}); }
  catch { return blocked('TOOLCHAIN_UNAVAILABLE'); }
  if (enrolled.toolchainSha256 !== expectedToolchainSha256) return blocked('TOOLCHAIN_MISMATCH');
  if (signal?.aborted) return blocked('CANCELLED');
  const source = fixtures[fixtureId];
  const args = ['-std=' + profile.standard, '-c', '-g0', '-fno-ident', '-nostdinc',
    ...(language === 'cpp' ? ['-nostdinc++', '-fno-exceptions', '-fno-rtti'] : []),
    '-o', 'fixture.o', profile.filename];
  const configuration = {args, target: enrolled.target, format: 'ELF_RELOCATABLE', fixtureId};
  const scope = {revisionSha256, inputsSha256: digest(JSON.stringify([[profile.filename, digest(source)]])),
    dependenciesSha256: digest(JSON.stringify({fixtureId, externalIncludes: [], linkedLibraries: [], stage: 'compile-only'})),
    configurationSha256: digest(JSON.stringify(configuration)), toolchainSha256: enrolled.toolchainSha256,
    target: enrolled.target};
  const directory = await mkdtemp(join(tmpdir(), 'testlab-native-object-'));
  let compilerInvoked = false;
  try {
    const sourcePath = join(directory, profile.filename);
    await writeFile(sourcePath, source, {mode: 0o600, flag: 'wx'});
    if (signal?.aborted) return blocked('CANCELLED');
    compilerInvoked = true;
    const result = await runBoundedProcess({binary: enrolled.components[0].path, args, cwd: directory,
      timeoutMs: 15000, outputLimit: 16000, signal});
    if (!completed(result)) return blocked('COMPILER_REJECTED_OR_UNCONFIRMED', true);
    if (signal?.aborted) return blocked('CANCELLED', true);
    if (await trustedDigest(sourcePath, 65536) !== digest(source)) return blocked('SOURCE_CHANGED', true);
    const fresh = await registerNativeObjectToolchain(language, {signal});
    if (fresh.toolchainSha256 !== enrolled.toolchainSha256) return blocked('TOOLCHAIN_CHANGED', true);
    const artifact = await readBoundedObject(join(directory, 'fixture.o'));
    const elf = inspectElfArtifact(artifact);
    if (elf.fileType !== 1 || !elf.sections.some(section => section.name === '.text' && section.occupiesFileBytes && section.size !== '0')) {
      return blocked('INVALID_RELOCATABLE_OBJECT', true);
    }
    if (signal?.aborted) return blocked('CANCELLED', true);
    return {status: 'OBJECT_OBSERVED', observationId: randomUUID(), language, fixtureId, scope, artifact, elf,
      compilerInvoked: true, executed: false, proof: 'NOT_A_PROOF', productionReady: false, deploymentAuthorized: false,
      toolchain: enrolled, configuration, outputSha256: digest(result.output),
      limitations: ['Fixed local fixture only', 'No customer execution', 'Shared host and compiler dependencies remain unqualified']};
  } catch { return blocked('BUILD_EVIDENCE_UNCONFIRMED', compilerInvoked); }
  finally { await rm(directory, {recursive: true, force: true}); }
}

// Fixed C/C++ declaration-and-link profiles. Linked artifacts are inspected,
// never launched. The matching declaration is a bounded source-level check,
// not a proof of runtime ABI compatibility, layout, or arbitrary FFI behavior.
const interfaceHeader = '#ifdef __cplusplus\nextern "C" {\n#endif\nint testlab_value(int value);\n#ifdef __cplusplus\n}\n#endif\n';
const interfaceProvider = '#include "interface.h"\nint testlab_value(int value) { return value + 1; }\n';
const interfaceCaller = '#include "interface.h"\nextern "C" int testlab_call(int value) { return testlab_value(value); }\n';
const interfaceFixtures = Object.freeze({
  compatible: Object.freeze([interfaceHeader, interfaceProvider, interfaceCaller]),
  'incompatible-declaration': Object.freeze([interfaceHeader, interfaceProvider,
    '#include "interface.h"\nextern "C" int testlab_call(int value) { return testlab_value(&value); }\n']),
  'missing-export': Object.freeze([interfaceHeader, '#include "interface.h"\nint other_value(int value) { return value; }\n', interfaceCaller]),
  'cpp-mangling': Object.freeze([interfaceHeader, interfaceProvider,
    'int testlab_value(int value);\nextern "C" int testlab_call(int value) { return testlab_value(value); }\n']),
});
const interfaceNames = ['interface.h', 'provider.c', 'caller.cpp'];
const interfaceInput = new Set(['fixtureId', 'revisionSha256', 'expectedToolchainSha256', 'signal']);

export async function registerNativeInterfaceToolchain({signal} = {}) {
  const compilers = await Promise.all(['c','cpp'].map(language => registerNativeObjectToolchain(language, {signal})));
  if (compilers[0].target !== compilers[1].target) throw Error('Compiler targets differ');
  const linkerPath = await realpath('/usr/bin/ld');
  if (!linkerPath.startsWith('/usr/bin/')) throw Error('Unregistered linker path');
  const linker = {path:linkerPath, sha256:await trustedDigest(linkerPath),
    version:(await readToolField(linkerPath, ['--version'], signal)).split('\n')[0].slice(0,160)};
  if (!linker.version.startsWith('GNU ld ') || await trustedDigest(linkerPath) !== linker.sha256) throw Error('Unregistered linker');
  const enrollment = {schemaVersion:1, target:compilers[0].target, compilers, linker};
  return {...enrollment, toolchainSha256:digest(JSON.stringify(enrollment))};
}

const confirmedRejection = response => response.status === 'COMMAND_FAILED' && response.exitCode === 1 &&
  response.terminationConfirmed && !response.outputTruncated;

export async function observeRegisteredNativeInterface(input = {}) {
  if (!input || Object.keys(input).some(key => !interfaceInput.has(key)) ||
      !Object.hasOwn(interfaceFixtures, input.fixtureId) || typeof input.revisionSha256 !== 'string' ||
      typeof input.expectedToolchainSha256 !== 'string' || !sha.test(input.revisionSha256) ||
      !sha.test(input.expectedToolchainSha256)) return blocked('UNREGISTERED_INTERFACE_INPUT');
  const {fixtureId, revisionSha256, expectedToolchainSha256, signal} = input;
  if (signal?.aborted) return blocked('CANCELLED');
  let enrolled;
  try { enrolled = await registerNativeInterfaceToolchain({signal}); }
  catch { return blocked('TOOLCHAIN_UNAVAILABLE'); }
  if (enrolled.toolchainSha256 !== expectedToolchainSha256) return blocked('TOOLCHAIN_MISMATCH');
  if (signal?.aborted) return blocked('CANCELLED');
  const sources = interfaceFixtures[fixtureId];
  const common = ['-c','-g0','-fno-ident','-nostdinc','-fno-stack-protector','-fno-pie','-Wall','-Wextra','-Werror'];
  const cArgs = ['-std=c11',...common,'-o','provider.o','provider.c'];
  const cppArgs = ['-std=c++17',...common,'-nostdinc++','-fno-exceptions','-fno-rtti','-o','caller.o','caller.cpp'];
  const linkArgs = ['-static','-nostdlib','--no-undefined','--build-id=none','-z','noexecstack','-e','testlab_call','-o','interface.elf','provider.o','caller.o'];
  const configuration = {fixtureId,target:enrolled.target,format:'ELF_EXECUTABLE_NOT_LAUNCHED',cArgs,cppArgs,linkArgs};
  const scope = {revisionSha256, inputsSha256:digest(JSON.stringify(interfaceNames.map((name,index)=>[name,digest(sources[index])]))),
    dependenciesSha256:digest(JSON.stringify({localHeader:digest(sources[0]),externalIncludes:[],linkedLibraries:[]})),
    configurationSha256:digest(JSON.stringify(configuration)),toolchainSha256:enrolled.toolchainSha256,target:enrolled.target};
  const root = await mkdtemp(join(tmpdir(),'testlab-native-interface-'));
  let compilerInvoked = false;
  const report = (status,reason,extra={}) => ({status,reason,fixtureId,scope,configuration,compilerInvoked,
    executed:false,runtimeAbi:'NOT_EVALUATED',proof:'NOT_A_PROOF',productionReady:false,deploymentAuthorized:false,...extra});
  async function run(binary,args) {
    return runBoundedProcess({binary,args,cwd:root,timeoutMs:15000,outputLimit:16000,signal});
  }
  async function exactInputs() {
    if (signal?.aborted) return false;
    for (let index=0;index<interfaceNames.length;index++) {
      if (await trustedDigest(join(root,interfaceNames[index]),65536)!==digest(sources[index])) return false;
    }
    return (await registerNativeInterfaceToolchain({signal})).toolchainSha256===enrolled.toolchainSha256 && !signal?.aborted;
  }
  try {
    for (let index=0;index<interfaceNames.length;index++) await writeFile(join(root,interfaceNames[index]),sources[index],{flag:'wx',mode:0o600});
    if (signal?.aborted) return blocked('CANCELLED');
    compilerInvoked = true;
    const provider = await run(enrolled.compilers[0].components[0].path,cArgs);
    if (!completed(provider)) return blocked('PROVIDER_COMPILATION_UNCONFIRMED',true);
    const caller = await run(enrolled.compilers[1].components[0].path,cppArgs);
    if (!completed(caller)) {
      if (fixtureId === 'incompatible-declaration' && confirmedRejection(caller) && caller.output.includes('testlab_value') && await exactInputs())
        return report('INTERFACE_REJECTED','DECLARATION_REJECTED');
      return blocked('CALLER_COMPILATION_UNCONFIRMED',true);
    }
    const objects = await Promise.all(['provider.o','caller.o'].map(name=>readBoundedObject(join(root,name))));
    const records = objects.map(inspectElfArtifact);
    if (records.some(item=>item.fileType!==1) || records[0].machine!==records[1].machine || records[0].bits!==records[1].bits ||
        records[0].byteOrder!==records[1].byteOrder) return blocked('INCOMPATIBLE_OBJECT_FORMAT',true);
    const objectSha256 = objects.map(digest);
    const linked = await run(enrolled.linker.path,linkArgs);
    if (!completed(linked)) {
      if (['missing-export','cpp-mangling'].includes(fixtureId) && confirmedRejection(linked) &&
          linked.output.includes('undefined reference') && linked.output.includes('testlab_value') && await exactInputs())
        return report('INTERFACE_REJECTED','SYMBOL_LINK_REJECTED',{objectSha256});
      return blocked('LINK_UNCONFIRMED',true);
    }
    if (fixtureId!=='compatible' || !await exactInputs()) return blocked('LINK_EVIDENCE_UNCONFIRMED',true);
    for (const [index,name] of ['provider.o','caller.o'].entries()) {
      if (digest(await readBoundedObject(join(root,name)))!==objectSha256[index]) return blocked('OBJECT_CHANGED',true);
    }
    const artifact = await readBoundedObject(join(root,'interface.elf'));
    const elf = inspectElfArtifact(artifact);
    if (elf.fileType!==2 || elf.machine!==records[0].machine || elf.bits!==records[0].bits || elf.byteOrder!==records[0].byteOrder ||
        elf.entryPoint==='0' || !elf.sections.some(section=>section.name==='.text' && section.occupiesFileBytes && section.size!=='0'))
      return blocked('INVALID_LINKED_ARTIFACT',true);
    if(signal?.aborted) return blocked('CANCELLED',true);
    return report('LINK_OBSERVED','FIXED_DECLARATION_AND_SYMBOL_LINK_CONFIRMED',{artifact,elf,objectSha256,toolchain:enrolled});
  } catch { return blocked('INTERFACE_EVIDENCE_UNCONFIRMED',compilerInvoked); }
  finally { await rm(root,{recursive:true,force:true}); }
}

// Compiler-resolved declarations and direct calls from approved fixed scalar
// fixtures. No arbitrary source, compilation artifact, object launch or ABI
// claim. Local replay does not qualify independent production hosts.
const bindingFixtures=Object.freeze({
 c:Object.freeze({
  'direct-call':'int choose(int value){return value+1;}\nint run(int input){int selected=choose(input);return selected;}\n',
  'invalid-type':'int choose(int value){return value+1;}\nint run(int input){int selected=choose();return selected;}\n',
 }),
 cpp:Object.freeze({
  'overload-long':'int choose(int value){return value+1;}\nlong choose(long value){return value+2;}\nlong run(long input){long selected=choose(input);return selected;}\n',
  'overload-int':'int choose(int value){return value+1;}\nlong choose(long value){return value+2;}\nint run(int input){int selected=choose(input);return selected;}\n',
  'invalid-type':'int choose(int value){return value+1;}\nint run(int input){int selected=choose();return selected;}\n',
 }),
});
export const registeredNativeBindingSource=(language,fixtureId)=>bindingFixtures[language]?.[fixtureId];
export async function observeRegisteredNativeBindings(input={}){
 if(!input||Object.keys(input).some(k=>!allowedInput.has(k))||!Object.hasOwn(bindingFixtures,input.language)||
    !Object.hasOwn(bindingFixtures[input.language],input.fixtureId)||typeof input.revisionSha256!=='string'||
    typeof input.expectedToolchainSha256!=='string'||!sha.test(input.revisionSha256)||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_BINDING_INPUT');
 const {language,fixtureId,revisionSha256,expectedToolchainSha256,signal}=input;
 if(signal?.aborted)return blocked('CANCELLED');
 let enrolled;try{enrolled=await registerNativeObjectToolchain(language,{signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(enrolled.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const profile=profiles[language],source=bindingFixtures[language][fixtureId];
 const args=['-std='+profile.standard,'-nostdinc','-fno-builtin',...(language==='cpp'?['-nostdinc++','-fno-exceptions','-fno-rtti']:[]),'-fsyntax-only','-fdump-tree-original-raw=tree.txt',profile.filename];
 const scope={revisionSha256,sourceSha256:digest(source),toolchainSha256:enrolled.toolchainSha256,configurationSha256:digest(JSON.stringify(args)),target:enrolled.target};
 const directory=await mkdtemp(join(tmpdir(),'testlab-native-binding-'));let invoked=false;
 try{
  const sourcePath=join(directory,profile.filename);
  await writeFile(sourcePath,source,{mode:0o600,flag:'wx'});
  if(signal?.aborted)return blocked('CANCELLED');
  invoked=true;
  const result=await runBoundedProcess({binary:enrolled.components[0].path,args,cwd:directory,timeoutMs:15000,outputLimit:16000,signal});
  if(signal?.aborted)return blocked('CANCELLED',true);
  if(await trustedDigest(sourcePath,65536)!==scope.sourceSha256)return blocked('SOURCE_CHANGED',true);
  if((await registerNativeObjectToolchain(language,{signal})).toolchainSha256!==enrolled.toolchainSha256)return blocked('TOOLCHAIN_CHANGED',true);
  if(!completed(result)){
   if(result.status==='COMMAND_FAILED'&&result.terminationConfirmed&&!result.outputTruncated&&Number.isInteger(result.exitCode)&&result.exitCode!==0&&/error:/i.test(result.output))
    return {status:'COMPILER_REJECTED',reason:'REGISTERED_SOURCE_REJECTED',scope,compilerInvoked:true,executed:false,productionReady:false,deploymentAuthorized:false};
   return blocked('COMPILER_OBSERVATION_UNCONFIRMED',true);
  }
  const dump=await readBoundedObject(join(directory,'tree.txt'));
  const {decodeNativeBindingDump}=await import('./native-compiler-binding-evidence.js');
  const bindings=decodeNativeBindingDump(dump,profile.filename);
  if(signal?.aborted)return blocked('CANCELLED',true);
  return {status:'BINDINGS_OBSERVED',language,fixtureId,scope,bindings,bindingsSha256:digest(JSON.stringify(bindings)),compilerInvoked:true,executed:false,proof:'NOT_A_PROOF',productionReady:false,deploymentAuthorized:false,limitations:['Registered scalar functions only','No exact source columns, general name resolution, indirect calls or host-independent qualification']};
 }catch{return blocked('BINDING_EVIDENCE_UNCONFIRMED',invoked);}
 finally{await rm(directory,{recursive:true,force:true});}
}
