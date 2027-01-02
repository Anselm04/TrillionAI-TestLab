import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,readdir,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const keys=new Set(['path','source','sourceSha256','revisionSha256','expectedToolchainSha256','signal']);
const namePattern=/^[a-z][a-z0-9-]*$/;
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Expected enrolled compiler artifact');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>128*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const chunk of createReadStream(resolved)){size+=chunk.length;if(size>128*1024*1024)throw Error('Artifact budget');h.update(chunk);}
 const after=await lstat(resolved);
 if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
function run(tool,args,cwd,signal,timeoutMs=15000){
 return runBoundedProcess({binary:'/usr/bin/env',args:['LD_LIBRARY_PATH='+tool.libDir,'COB_CONFIG_DIR='+tool.configDir,tool.driver.path,...args],cwd,signal,timeoutMs,outputLimit:65536});
}
export async function registerCobolClosedToolchain({signal}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Native unavailable');
 const driver=await pin(process.env.TESTLAB_COBOL_BIN??'/usr/bin/cobc'),libDir=await realpath(process.env.TESTLAB_COBOL_LIB_DIR??'/usr/lib/x86_64-linux-gnu'),configDir=await realpath(process.env.TESTLAB_COBOL_CONFIG_DIR??(await lstat('/usr/share/gnucobol/config').then(()=>'/usr/share/gnucobol/config',e=>{if(e.code!=='ENOENT')throw e;return '/etc/gnucobol';})));
 const library=await pin(join(libDir,'libcob.so.4'));
 const names=(await readdir(configDir)).sort(),configs=[];
 if(!names.length||names.length>128)throw Error('Config inventory budget');
 for(const name of names){const p=join(configDir,name),s=await lstat(p);if(s.isFile()||s.isSymbolicLink())configs.push({name,sha256:(await pin(p)).sha256});}
 const configManifestSha256=hash(JSON.stringify(configs)),tool={driver,library,libDir,configDir,configManifestSha256};
 const r=await run(tool,['-V'],undefined,signal,5000);
 if(!good(r)||!/^cobc \(GnuCOBOL\) 3\./.test(r.output))throw Error('Compiler version mismatch');
 const identity={schemaVersion:1,version:r.output.split('\n')[0],compiler:'GnuCOBOL',...tool};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
// Closed free-format scalar working-storage and simple procedure moves/
// arithmetic. Native listing is collected without generating or running code.
function admit(source){
 if(!/^[a-zA-Z0-9_\s().=+\-*/']+$/.test(source))return null;
 const rows=source.split('\n'),starts=[0];for(let i=0;i<rows.length-1;i++)starts.push(starts[i]+rows[i].length+1);
 if(rows.at(-1)==='')rows.pop();
 if(rows.some(r=>!r.trim()||r.length>100)||rows.length>256||rows[0]!=='identification division.'||
    rows[1]!=='program-id. fixture.'||rows[2]!=='data division.'||rows[3]!=='working-storage section.'||
    rows.at(-1)?.trim()!=='stop run.')return null;
 const symbols=new Map(),expected=[],lineRange=(idx,start,end)=>({path:'fixture.cob',startByte:starts[idx]+start,endByte:starts[idx]+end,line:idx+1});
 let i=4;
 for(;i<rows.length&&rows[i].trim()!=='procedure division.';i++){
  const m=/^\s*01\s+([a-z][a-z0-9-]*)\s+pic\s+(9|x)\(([1-9]|[1-9]\d)\)\.$/d.exec(rows[i]);
  if(!m||symbols.has(m[1])||symbols.size>=64||Number(m[3])>32)return null;
  const [a,b]=m.indices[1];symbols.set(m[1],{name:m[1],category:m[2]==='9'?'NUMERIC':'ALPHANUMERIC',picture:m[2].toUpperCase()+'('+m[3]+')',bytes:Number(m[3]),range:lineRange(i,a,b)});
 }
 if(!symbols.size||rows[i+1]?.trim()!=='main-section.')return null;
 const labelLine=i+2;
 const add=(m,group,role,line)=>{
  const name=m[group];if(!symbols.has(name))throw Error('Unknown data item');
  const [a,b]=m.indices[group];expected.push({name,role,range:lineRange(line,a,b),computeTarget:role==='WRITE'&&rows[line].trimStart().startsWith('compute ')});
 };
 try{
  for(i+=2;i<rows.length-1;i++){
   const line=rows[i],move=/^\s*move\s+(\d{1,7}|'[A-Z]'|[a-z][a-z0-9-]*)\s+to\s+([a-z][a-z0-9-]*)$/d.exec(line);
   const compute=/^\s*compute\s+([a-z][a-z0-9-]*)\s*=\s*([a-z][a-z0-9-]*|\d{1,7})\s*[+\-*/]\s*([a-z][a-z0-9-]*|\d{1,7})$/d.exec(line);
   if(move){if(namePattern.test(move[1]))add(move,1,'READ',i);add(move,2,'WRITE',i);}
   else if(compute){add(compute,1,'WRITE',i);for(const group of [2,3])if(namePattern.test(compute[group]))add(compute,group,'READ',i);}
   else return null;
  }
 }catch{return null;}
 return {rows,symbols,expected,labelLine};
}
function parseListing(raw,admitted,legacy){
 const lines=raw.split('\n'),seenSource=new Set(),xrefSeen=new Set(),symbols=[],references=[],labels=[];
 let section=null;
 for(const original of lines){
  const line=original.trim();if(!line||line.startsWith('GnuCOBOL ')||line.startsWith('LINE ')||line==='WORKING-STORAGE SECTION')continue;
  const source=/^(\d{6})  (.*)$/.exec(original);
  if(source){const n=Number(source[1]);if(n<1||n>admitted.rows.length||seenSource.has(n)||source[2]!==admitted.rows[n-1])throw Error('Source listing mismatch');seenSource.add(n);continue;}
  if(/^SIZE\s+TYPE\s+LVL\s+NAME\s+PICTURE$/.test(line)){section='symbols';continue;}
  if(/^NAME\s+DEFINED\s+REFERENCES$/.test(line)){section='xref';continue;}
  if(/^LABEL\s+DEFINED\s+REFERENCES$/.test(line)){section='labels';continue;}
  if(/^0 (?:warnings|errors) in compilation group$/.test(line))continue;
  if(section==='symbols'){
   const m=/^(\d+)\s+(NUMERIC|ALPHANUMERIC)\s+01\s+([a-z][a-z0-9-]*)\s+(9\(\d+\)|X\(\d+\))$/.exec(line),s=m&&admitted.symbols.get(m[3]);
   if(!s||s.category!==m[2]||s.bytes!==Number(m[1])||s.picture!==m[4]||symbols.some(x=>x.name===s.name))throw Error('Native field mismatch');
   symbols.push({...s});continue;
  }
  if(section==='xref'){
   const m=/^([a-z][a-z0-9-]*)\s+(\d+)\s+(.+)$/.exec(line),s=m&&admitted.symbols.get(m[1]);
   if(!s||s.range.line!==Number(m[2])||xrefSeen.has(s.name))throw Error('Native xref mismatch');
   xrefSeen.add(s.name);
   const x=m[3].trim().split(/\s+/),expected=admitted.expected.filter(e=>e.name===s.name);
   if(x.join(' ')==='not referenced'){if(expected.length)throw Error('Missing references');continue;}
   const total=x.pop();if(total!=='x'+expected.length||x.length!==expected.length)throw Error('Native xref count');
   const remaining=[...expected];
   for(const entry of x){
    const a=/^(\*?)(\d+)$/.exec(entry);if(!a)throw Error('Native xref token');
    const role=a[1]?'WRITE':'READ',line=Number(a[2]),index=remaining.findIndex(e=>e.range.line===line&&(e.role===role||(legacy&&!a[1]&&e.computeTarget)));
    if(index<0)throw Error('Source/native xref mismatch');
    const {computeTarget,...ref}=remaining.splice(index,1)[0];
    references.push({...ref,nativeRole:legacy&&!a[1]&&computeTarget?'UNSPECIFIED':role});
   }
   continue;
  }
  if(section==='labels'){
   const m=/^([EP])\s+(fixture|main-section)\s+(\d+)(?:\s+not referenced)?$/.exec(line);
   if(!m||Number(m[3])!==(legacy&&m[1]==='E'?admitted.labelLine-1:admitted.labelLine)||labels.some(l=>l.name===m[2]))throw Error('Native label mismatch');
   labels.push({kind:m[1]==='E'?'ENTRY':'PARAGRAPH',name:m[2],line:Number(m[3])});continue;
  }
  throw Error('Unsupported listing shape');
 }
 if(seenSource.size!==admitted.rows.length||symbols.length!==admitted.symbols.size||xrefSeen.size!==admitted.symbols.size||references.length!==admitted.expected.length||labels.length!==2)throw Error('Incomplete compiler listing');
 return {symbols:symbols.sort((a,b)=>a.range.startByte-b.range.startByte),references:references.sort((a,b)=>a.range.startByte-b.range.startByte),labels};
}
function diagnostics(raw,path,source){
 const rows=source.split('\n'),out=[];
 for(const line of raw.split('\n')){
  const m=/^fixture\.cob:(\d+): error: (.+)$/.exec(line);if(!m)continue;
  const n=Number(m[1]);if(n<1||n>rows.length||m[2].length>1024)throw Error('Diagnostic range');
  out.push({path,line:n,message:m[2]});
 }
 if(!out.length||out.length>64)throw Error('Compiler rejection unconfirmed');
 return out;
}
export async function observeClosedCobolSymbols(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||input.path!=='fixture.cob'||typeof input.source!=='string'||input.source.length<1||input.source.length>8192||
    !/^[\x0a\x20-\x7e]*$/.test(input.source)||typeof input.sourceSha256!=='string'||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input,admitted=admit(source);
 if(!admitted)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerCobolClosedToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const legacy=/^cobc \(GnuCOBOL\) 3\.1\./.test(tool.version);
 const args=['-free','-fsyntax-only','-T','listing.txt','-X','-ftsymbols',...(!legacy?['-fno-ttimestamp']:[]),path];
 const scope={revisionSha256,path,sourceSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify(args))};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-cobol-native-'));
 try{
  await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const r=await run(tool,args,cwd,signal);
  if(signal?.aborted)return blocked('CANCELLED');
  if(hash(await readFile(join(cwd,path)))!==sourceSha256||(await registerCobolClosedToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  if(r.status==='COMMAND_FAILED'&&r.exitCode===1&&r.terminationConfirmed&&!r.outputTruncated)return {status:'COMPILER_REJECTED',scope,diagnostics:diagnostics(r.output,path,source),...flags};
  if(!good(r))return blocked('COMPILER_UNCONFIRMED');
  const artifact=join(cwd,'listing.txt'),stat=await lstat(artifact);if(!stat.isFile()||stat.size<1||stat.size>262144)return blocked('LISTING_BUDGET');
  const raw=await readFile(artifact,'utf8'),observation=parseListing(raw,admitted,legacy);
  // GnuCOBOL 3.1 always emits volatile timestamps in page headers.
  const stable=legacy?raw.split('\n').filter(line=>!line.trimStart().startsWith('GnuCOBOL ')).join('\n'):raw;
  return {status:'SYMBOLS_OBSERVED',scope,observation,observationSha256:hash(JSON.stringify(observation)),nativeListingSha256:hash(stable),nativeListingDigestScope:legacy?'PAGE_HEADERS_EXCLUDED':'EXACT',...flags,
   limitations:['Actual native compiler listing categories/picture/storage and read/write source-line cross references; lexical range matched to native role and line; GnuCOBOL 3.1 compute targets have unspecified native role and source-derived WRITE; not invented compiler columns','Syntax check only, no output program or customer execution, no broad COBOL semantics']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
