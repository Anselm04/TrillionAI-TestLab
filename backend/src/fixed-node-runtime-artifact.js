import {createHash} from 'node:crypto';
import {lstat,readFile,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import ts from 'typescript';
import {typeCheckTypeScriptFile} from './typescript-syntax.js';
import {registerEngineRuntime} from './registered-engine-runtime.js';
import {registerFixedDependencyToolchain} from './fixed-dependency-simulation.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex');
const options={target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS,strict:true};
export const fixedNodeLanguages=Object.freeze(['javascript','typescript']);
export async function registerFixedNodeArtifact(language,signal){
 if(!fixedNodeLanguages.includes(language))throw Error('Unknown fixed Node language');
 const node=await registerFixedDependencyToolchain({language:'javascript',signal}),compiler=language==='typescript'?await registerEngineRuntime('typescript'):null;
 return {node,compiler,configuration:language==='typescript'?'STRICT_CLOSED_TYPE_CHECK_ES2022_COMMONJS':'DIRECT_COMMONJS'};
}
export function emitFixedNodeArtifact(language,source){
 if(!fixedNodeLanguages.includes(language)||typeof source!=='string'||Buffer.byteLength(source)>32768)throw Error('Fixed Node source budget');
 if(language==='javascript')return source;
 const check=typeCheckTypeScriptFile(source,'fixture.ts');
 if(check.status!=='CHECKED')throw Error('Fixed TypeScript typecheck failed: '+JSON.stringify(check.diagnostics));
 const compiled=ts.transpileModule(source,{fileName:'fixture.ts',compilerOptions:options,reportDiagnostics:true});
 if(compiled.diagnostics?.length||!compiled.outputText)throw Error('Fixed TypeScript emission unconfirmed');
 return compiled.outputText;
}
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
export async function runFixedNodeArtifact({language,source,tool,cwd,signal,outputLimit=16384}){
 const emitted=emitFixedNodeArtifact(language,source),original=join(cwd,language==='typescript'?'fixture.ts':'fixture.cjs'),artifact=join(cwd,'fixture.cjs'),artifactSha256=hash(emitted);
 await writeFile(original,source,{flag:'wx',mode:0o400});
 if(language==='typescript')await writeFile(artifact,emitted,{flag:'wx',mode:0o400});
 const binary=tool.node.binary.path;
 const syntax=await runBoundedProcess({binary,args:['--check',artifact],cwd,signal,timeoutMs:10000,outputLimit});
 if(!good(syntax))throw Error('Fixed emitted syntax unconfirmed');
 const runtime=await runBoundedProcess({binary,args:[artifact],cwd,signal,timeoutMs:10000,outputLimit});
 const st=await lstat(artifact);
 if(!good(runtime)||!st.isFile()||st.nlink!==1||st.size>32768||hash(await readFile(original))!==hash(source)||hash(await readFile(artifact))!==artifactSha256||signal?.aborted)throw Error('Fixed Node artifact unconfirmed');
 return {artifactSha256,output:runtime.output};
}
