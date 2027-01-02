import {createHash} from 'node:crypto';
import {basename} from 'node:path';
import {parseDocument,isMap,isScalar,isSeq} from 'yaml';
import ts from 'typescript';
import {PINNED_TYPESCRIPT_VERSION} from './typescript-syntax.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,packagesInstalled:false,dependencyResolution:'NOT_PERFORMED',frameworkRuntimeVerified:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const versions=/^[A-Za-z0-9.*+~^<>=|, _-]{1,80}$/;
const catalog={
 npm:{languages:['javascript','typescript'],packages:{react:'React',next:'Next.js',express:'Express',fastify:'Fastify',vitest:'Vitest',jest:'Jest'}},
 pub:{languages:['dart'],packages:{flutter:'Flutter',riverpod:'Riverpod',flutter_riverpod:'Flutter Riverpod',dio:'Dio',go_router:'Go Router'}},
 pip:{languages:['python'],packages:{django:'Django',flask:'Flask',fastapi:'FastAPI',pytest:'pytest'}},
 go:{languages:['go'],packages:{'github.com/gin-gonic/gin':'Gin','github.com/labstack/echo/v4':'Echo','github.com/stretchr/testify':'Testify'}},
 cargo:{languages:['rust'],packages:{tokio:'Tokio',axum:'Axum',serde:'Serde','actix-web':'Actix Web'}},
 composer:{languages:['php'],packages:{'laravel/framework':'Laravel','symfony/framework-bundle':'Symfony','phpunit/phpunit':'PHPUnit'}},
 ruby:{languages:['ruby'],packages:{rails:'Rails',rspec:'RSpec',sinatra:'Sinatra'}},
 julia:{languages:['julia'],packages:{DataFrames:'DataFrames.jl',Flux:'Flux.jl',Plots:'Plots.jl',JSON3:'JSON3.jl'}},
 r:{languages:['r'],packages:{ggplot2:'ggplot2',shiny:'Shiny',dplyr:'dplyr',testthat:'testthat'}},
 dotnet:{languages:['csharp','fsharp'],packages:{'Microsoft.AspNetCore.App':'ASP.NET Core','Microsoft.EntityFrameworkCore':'Entity Framework Core',xunit:'xUnit',NUnit:'NUnit'}},
 vcpkg:{languages:['c','cpp'],packages:{boost:'Boost',fmt:'fmt',openssl:'OpenSSL',sqlite3:'SQLite',zlib:'zlib',catch2:'Catch2',gtest:'GoogleTest',sdl2:'SDL2',qtbase:'Qt','nlohmann-json':'nlohmann/json'}},
 conan:{languages:['c','cpp'],packages:{boost:'Boost',fmt:'fmt',openssl:'OpenSSL',sqlite3:'SQLite',zlib:'zlib',catch2:'Catch2',gtest:'GoogleTest',sdl:'SDL',qt:'Qt',nlohmann_json:'nlohmann/json'}},
 cmake:{languages:['c','cpp'],packages:{Boost:'Boost',fmt:'fmt',OpenSSL:'OpenSSL',SQLite3:'SQLite',ZLIB:'zlib',Catch2:'Catch2',GTest:'GoogleTest',SDL2:'SDL2',Qt6:'Qt',nlohmann_json:'nlohmann/json'}},
 maven:{languages:['java','kotlin'],packages:{'org.springframework.boot:spring-boot-starter-web':'Spring Boot','org.junit.jupiter:junit-jupiter':'JUnit','io.ktor:ktor-server-core':'Ktor'}},
};
export const frameworkManifestLanguageIds=Object.freeze([...new Set(Object.values(catalog).flatMap(x=>x.languages))].sort());
const kinds={'package.json':'npm','pubspec.yaml':'pub','requirements.txt':'pip','go.mod':'go','Cargo.toml':'cargo','composer.json':'composer','Gemfile':'ruby','Project.toml':'julia',DESCRIPTION:'r','pom.xml':'maven','vcpkg.json':'vcpkg','conanfile.txt':'conan','CMakeLists.txt':'cmake'};
const kindOf=path=>kinds[basename(path)]??(/\.csproj$|\.fsproj$/.test(path)?'dotnet':null);
const safePath=path=>typeof path==='string'&&path.length<256&&!path.startsWith('/')&&!path.includes('\\')&&path.split('/').every(p=>p&&p!=='.'&&p!=='..'&&/^[A-Za-z0-9_.@-]+$/.test(p));
const own=(x,k)=>Object.hasOwn(x,k);
function range(source,start,end){return {startByte:Buffer.byteLength(source.slice(0,start)),endByte:Buffer.byteLength(source.slice(0,end))};}
function inspect(file,kind){
 const {source}=file,known=[],unresolved=[];let declarations=0;
 const seen=new Map(),packages=catalog[kind].packages;
 function add(name,version,where,location){
  declarations++;if(declarations>512)throw Error('Declaration budget');
  if(!own(packages,name))return;
  if(typeof version!=='string'||!(versions.test(version)||version==='SDK:flutter'||version==='DECLARED_UNRESOLVED')){unresolved.push('UNSUPPORTED_VERSION_CONSTRAINT');return;}
  const prior=seen.get(name);if(prior&&prior!==version){unresolved.push('CONFLICTING_DECLARATION');return;}if(prior){unresolved.push('DUPLICATE_DECLARATION');return;}
  seen.set(name,version);known.push({packageId:name,framework:packages[name],versionDeclaration:version,section:where,...location});
 }
 if(kind==='vcpkg'){
  JSON.parse(source);
  const doc=parseDocument(source,{uniqueKeys:true,strict:true,version:'1.2',schema:'json',maxAliasCount:0});
  if(doc.errors.length||doc.warnings.length||!isMap(doc.contents))throw Error('Invalid native manifest');
  const deps=doc.contents.get('dependencies',true),baseline=doc.contents.get('builtin-baseline',true);
  if(baseline!==undefined&&(!isScalar(baseline)||typeof baseline.value!=='string'||! /^[a-f0-9]{40}$/.test(baseline.value)))unresolved.push('VCPKG_BASELINE_UNRESOLVED');
  if(['features','default-features','overrides','configuration'].some(key=>doc.contents.get(key,true)!==undefined))unresolved.push('VCPKG_FEATURE_OR_OVERRIDE_CONTEXT_UNRESOLVED');
  if(deps!==undefined){
   if(!isSeq(deps))unresolved.push('UNSUPPORTED_DEPENDENCY_SECTION');
   else for(const item of deps.items){
    if(isScalar(item)&&typeof item.value==='string'&&Array.isArray(item.range))add(item.value,'DECLARED_UNRESOLVED','dependencies',range(source,item.range[0],item.range[1]));
    else if(isMap(item)){
     const n=item.get('name',true),v=item.get('version>=',true),conditional=item.items.some(pair=>!isScalar(pair.key)||!['name','version>='].includes(pair.key.value));
     if(conditional)unresolved.push('VCPKG_CONDITIONAL_OR_FEATURE_DEPENDENCY');
     if(!isScalar(n)||typeof n.value!=='string'||!Array.isArray(n.range)){unresolved.push('NON_LITERAL_DEPENDENCY');continue;}
     const version=v===undefined?'DECLARED_UNRESOLVED':isScalar(v)&&typeof v.value==='string'?'>='+v.value:null;
     add(n.value,version,'dependencies',range(source,n.range[0],n.range[1]));
    }else unresolved.push('NON_LITERAL_DEPENDENCY');
   }
  }
 }else if(kind==='conan'||kind==='cmake'){
  let offset=0,section='';
  for(const raw of source.split('\n')){
   const line=raw.trim(),where=range(source,offset,offset+raw.length);offset+=raw.length+1;
   if(!line||line.startsWith('#'))continue;
   if(kind==='conan'){
    const s=/^\[([a-z_]+)\]$/.exec(line);if(s){section=s[1];if(!['requires','tool_requires','generators'].includes(section))unresolved.push('CONAN_DYNAMIC_CONTEXT_UNRESOLVED');continue;}
    if(section==='requires'||section==='tool_requires'){
     const m=/^([a-z0-9_-]+)\/([A-Za-z0-9.*+~^<>=|,_-]+)$/.exec(line);
     if(m)add(m[1],m[2],section,where);else unresolved.push('UNSUPPORTED_CONAN_REFERENCE');
    }else if(section!=='generators')unresolved.push('CONAN_DYNAMIC_CONTEXT_UNRESOLVED');
   }else{
    const m=/^find_package\(\s*([A-Za-z0-9_]+)(?:\s+([0-9][A-Za-z0-9._-]*))?(?:\s+(EXACT))?(?:\s+REQUIRED)?\s*\)$/i.exec(line);
    if(m)add(m[1],m[2]?(m[3]?m[2]:'>='+m[2]):'DECLARED_UNRESOLVED','find_package',where);
    else if(!/^(?:cmake_minimum_required\(VERSION [0-9.]+\)|project\([A-Za-z0-9_-]+\))$/i.test(line))unresolved.push('CMAKE_BUILD_CONTEXT_NOT_EVALUATED');
   }
  }
 }else if(['npm','composer','pub'].includes(kind)){
  if(kind!=='pub')JSON.parse(source); // JSON syntax must also be strictly valid.
  const doc=parseDocument(source,{uniqueKeys:true,strict:true,version:'1.2',schema:kind==='pub'?'core':'json',maxAliasCount:0});
  if(doc.errors.length||doc.warnings.length||!isMap(doc.contents))throw Error('Invalid or ambiguous manifest');
  const sections=kind==='npm'?['dependencies','devDependencies','peerDependencies']:kind==='composer'?['require','require-dev']:['dependencies','dev_dependencies'];
  for(const section of sections){const map=doc.contents.get(section,true);if(map===undefined)continue;
   if(!isMap(map)){unresolved.push('UNSUPPORTED_DEPENDENCY_SECTION');continue;}
   for(const pair of map.items){
    if(!isScalar(pair.key)||typeof pair.key.value!=='string'||!Array.isArray(pair.key.range)){unresolved.push('NON_LITERAL_DEPENDENCY');continue;}
    let version;
    if(isScalar(pair.value)&&typeof pair.value.value==='string')version=pair.value.value;
    else if(kind==='pub'&&pair.key.value==='flutter'&&isMap(pair.value)&&pair.value.items.length===1&&pair.value.get('sdk')==='flutter')version='SDK:flutter';
    else version=null;
    add(pair.key.value,version,section,range(source,pair.key.range[0],pair.key.range[1]));
   }
  }
 }else if(['pip','go','cargo','ruby','julia','r'].includes(kind)){
  let offset=0,section='',inRequire=false,continuation=false;
  const juliaDeps=new Map(),juliaCompat=new Map();
  for(const line of source.split(/(?<=\n)/)){
   const raw=line.replace(/\r?\n$/,''),trim=raw.trim(),where=range(source,offset,offset+raw.length);offset+=line.length;
   if(!trim||trim.startsWith('#')||trim.startsWith('//'))continue;
   let m;
   if(kind==='pip'){
    m=/^([A-Za-z0-9_.-]+)==([A-Za-z0-9.+_-]+)(?:\s+#.*)?$/.exec(trim);
    if(m)add(m[1].toLowerCase().replace(/[_.]+/g,'-'),m[2],'requirements',where);else unresolved.push('NON_LITERAL_OR_NON_EXACT_REQUIREMENT');
   }else if(kind==='go'){
    if(trim==='require ('){if(inRequire)throw Error('Nested require');inRequire=true;continue;}
    if(trim===')'&&inRequire){inRequire=false;continue;}
    m=(inRequire?/^([^\s]+)\s+(v[0-9][A-Za-z0-9.+-]*)(?:\s+\/\/\s*indirect)?$/:/^require\s+([^\s]+)\s+(v[0-9][A-Za-z0-9.+-]*)(?:\s+\/\/\s*indirect)?$/).exec(trim);
    if(m)add(m[1],m[2],'require',where);else if(!/^(module|go|toolchain)\s+[^\s]+$/.test(trim))unresolved.push('UNSUPPORTED_GO_DIRECTIVE');
   }else if(kind==='ruby'){
    m=/^gem ['"]([A-Za-z0-9_-]+)['"]\s*,\s*['"]([A-Za-z0-9.*+~^<>=|, _-]+)['"](?:\s+#.*)?$/.exec(trim);
    if(m)add(m[1],m[2],'gem',where);else if(!/^source ['"]https:\/\/rubygems\.org\/?['"]$/.test(trim))unresolved.push('DYNAMIC_GEMFILE_NOT_EVALUATED');
   }else if(kind==='r'){
    m=/^(Imports|Depends|Suggests):\s*(.*)$/.exec(raw);
    if(m){section=m[1];continuation=true;}
    else if(continuation&&/^\s+/.test(raw))m=[raw,section,trim];
    else{continuation=false;continue;}
    for(const part of m[2].split(',').filter(x=>x.trim())){
     const dep=/^\s*([A-Za-z][A-Za-z0-9.]*)\s*(?:\(([<>= ]*[0-9][A-Za-z0-9. -]*)\))?\s*$/.exec(part);
     if(dep)add(dep[1],dep[2]??'DECLARED_UNRESOLVED',section,where);else unresolved.push('UNSUPPORTED_R_DEPENDENCY');
    }
   }else{
    m=/^\[([A-Za-z0-9_.-]+)\]$/.exec(trim);
    if(m){section=m[1];continue;}
    m=/^([A-Za-z0-9_.-]+)\s*=\s*"([^"\\]+)"(?:\s+#.*)?$/.exec(trim);
    if(kind==='cargo'&&['dependencies','dev-dependencies','build-dependencies'].includes(section)){
     if(m)add(m[1],m[2],section,where);else unresolved.push('UNSUPPORTED_CARGO_DEPENDENCY');
    }else if(kind==='julia'&&section==='deps'){
     if(m&&/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(m[2])){if(juliaDeps.has(m[1]))throw Error('Duplicate Julia dependency');juliaDeps.set(m[1],where);}else unresolved.push('UNSUPPORTED_JULIA_DEPENDENCY');
    }else if(kind==='julia'&&section==='compat'){if(m){if(juliaCompat.has(m[1]))throw Error('Duplicate Julia compatibility declaration');juliaCompat.set(m[1],m[2]);}else unresolved.push('UNSUPPORTED_JULIA_COMPAT');}
   }
  }
  if(inRequire)throw Error('Unclosed require section');
  if(kind==='julia')for(const [name,where] of juliaDeps)add(name,juliaCompat.get(name)??'DECLARED_UNRESOLVED','deps',where);
 }else{
  // Closed XML metadata: no DTD, entities, external imports or expansion.
  if(/<!|&|<\?/.test(source))throw Error('Unsupported executable XML constructs');
  const stack=[],nodes=[];let cursor=0,m,roots=0;
  const tags=/<(\/?)([A-Za-z][A-Za-z0-9_.-]*)([^<>]*?)(\/?)>/g;
  while((m=tags.exec(source))!==null){
   const text=source.slice(cursor,m.index);if(text.includes('<')||text.includes('>'))throw Error('Malformed XML');
   if(stack.length)stack.at(-1).text+=text;else if(text.trim())throw Error('Unexpected XML text');
   cursor=tags.lastIndex;const [,closing,name,attrs,self]=m;
   if(closing){const node=stack.pop();if(!node||node.name!==name||attrs.trim()||self)throw Error('XML nesting mismatch');node.end=cursor;nodes.push(node);}
   else{
    if(!stack.length){roots++;if(roots!==1||name!==(kind==='dotnet'?'Project':'project'))throw Error('XML root mismatch');}
    if(attrs.trim()&&!/^(?:[A-Za-z_:][A-Za-z0-9_.:-]*="[^"<>]*"\s*)+$/.test(attrs.trim()))throw Error('Unsupported XML attribute syntax');
    const node={name,attrs:attrs.trim(),parents:stack.map(n=>n.name).join('/'),text:'',start:m.index,end:cursor};
    if(stack.length>=16||nodes.length>1024)throw Error('XML budget');
    if(self)nodes.push(node);else stack.push(node);
   }
  }
  if(stack.length||roots!==1||source.slice(cursor).trim())throw Error('Unclosed XML');
  if(kind==='dotnet'){
   for(const n of nodes.filter(x=>x.name==='PackageReference'&&x.parents==='Project/ItemGroup')){
    const a=/^Include="([A-Za-z0-9_.-]+)"\s+Version="([^"<>]+)"$/.exec(n.attrs);
    if(a)add(a[1],a[2],'PackageReference',range(source,n.start,n.end));else unresolved.push('UNSUPPORTED_MSBUILD_REFERENCE');
   }
   if(nodes.some(n=>n.name==='Import'||n.name==='Choose'||/\bCondition\s*=/.test(n.attrs)))unresolved.push('MSBUILD_DYNAMIC_CONTEXT_UNRESOLVED');
  }else{
   for(const n of nodes.filter(x=>x.name==='dependency'&&x.parents==='project/dependencies')){
    const within=nodes.filter(x=>x.start>n.start&&x.end<n.end&&x.parents==='project/dependencies/dependency');
    const get=name=>{const found=within.filter(x=>x.name===name);return found.length===1?found[0].text.trim():null;};
    const group=get('groupId'),artifact=get('artifactId'),version=get('version');
    if(group&&artifact)add(group+':'+artifact,version??'DECLARED_UNRESOLVED','dependency',range(source,n.start,n.end));else unresolved.push('INCOMPLETE_MAVEN_DEPENDENCY');
   }
   if(nodes.some(n=>['profiles','parent','dependencyManagement','plugin'].includes(n.name)))unresolved.push('MAVEN_INHERITED_OR_PROFILE_CONTEXT_UNRESOLVED');
  }
 }
 // Conditional or conflicting context cannot be promoted as a complete
 // declaration; return scoped observations only and never resolve packages.
 return {path:file.path,sourceSha256:file.sourceSha256,ecosystem:kind,languages:catalog[kind].languages,known:known.sort((a,b)=>a.packageId<b.packageId?-1:1),declarations,unresolved:[...new Set(unresolved)].sort()};
}
function scriptReferences(files,manifests){
 const out=[];
 const npm=manifests.filter(m=>m.ecosystem==='npm').map(m=>({...m,root:m.path==='package.json'?'':m.path.slice(0,-'package.json'.length)})).sort((a,b)=>b.root.length-a.root.length);
 for(const file of files){
  if(!/\.(?:[cm]?[jt]s|[jt]sx)$/.test(file.path))continue;
  const manifest=npm.find(m=>file.path.startsWith(m.root));
  if(!manifest)continue;
  let source;try{source=ts.createSourceFile(file.path,file.source,ts.ScriptTarget.ES2022,true);}catch{out.push({path:file.path,sourceSha256:file.sourceSha256,status:'SOURCE_NOT_ANALYZED',references:[]});continue;}
  if(ts.version!==PINNED_TYPESCRIPT_VERSION||source.parseDiagnostics?.length){out.push({path:file.path,sourceSha256:file.sourceSha256,status:'SOURCE_NOT_ANALYZED',references:[]});continue;}
  const references=[];let dynamicUnresolved=0,nodes=0,limited=false;
  function direct(node){
   if(++nodes>20000){limited=true;return;}
   if(ts.isImportDeclaration(node)||ts.isExportDeclaration(node)){
    const s=node.moduleSpecifier;if(s&&ts.isStringLiteral(s)&&!s.text.startsWith('.')){
     const name=s.text.startsWith('@')?s.text.split('/').slice(0,2).join('/'):s.text.split('/')[0],framework=catalog.npm.packages[name];
     if(own(catalog.npm.packages,name)){
      if(s.text.length>512||!/^[A-Za-z0-9@_.\/-]+$/.test(s.text)){dynamicUnresolved++;return;}
      const declaration=manifest.known.find(p=>p.packageId===name);
      references.push({packageId:name,framework,specifier:s.text,kind:ts.isImportDeclaration(node)?'IMPORT':'REEXPORT',manifestPath:manifest.path,manifestSha256:manifest.sourceSha256,
       declarationStatus:declaration?(manifest.unresolved.length?'DECLARED_WITH_UNRESOLVED_CONTEXT':'DECLARED_CANDIDATE'):'UNDECLARED_FRAMEWORK_REFERENCE',...range(file.source,s.getStart(source),s.getEnd())});
     }
    }
   }else if(ts.isCallExpression(node)&&(node.expression.kind===ts.SyntaxKind.ImportKeyword||ts.isIdentifier(node.expression)&&node.expression.text==='require'))dynamicUnresolved++;
   if(!limited)ts.forEachChild(node,direct);
  }
  try{direct(source);}catch{limited=true;}if(limited||references.length>128){out.push({path:file.path,sourceSha256:file.sourceSha256,status:'SOURCE_REFERENCE_LIMIT',references:[]});continue;}
  out.push({path:file.path,sourceSha256:file.sourceSha256,status:dynamicUnresolved?'PARTIAL_STATIC_REFERENCES':'STATIC_REFERENCES_OBSERVED',dynamicUnresolved,references});
 }
 return out.sort((a,b)=>a.path<b.path?-1:1);
}
const nativeHeaderPackages={
 vcpkg:{boost:'boost',fmt:'fmt',openssl:'openssl','sqlite3.h':'sqlite3','zlib.h':'zlib',catch2:'catch2',gtest:'gtest',SDL2:'sdl2',QtCore:'qtbase',nlohmann:'nlohmann-json'},
 conan:{boost:'boost',fmt:'fmt',openssl:'openssl','sqlite3.h':'sqlite3','zlib.h':'zlib',catch2:'catch2',gtest:'gtest',SDL2:'sdl',QtCore:'qt',nlohmann:'nlohmann_json'},
 cmake:{boost:'Boost',fmt:'fmt',openssl:'OpenSSL','sqlite3.h':'SQLite3','zlib.h':'ZLIB',catch2:'Catch2',gtest:'GTest',SDL2:'SDL2',QtCore:'Qt6',nlohmann:'nlohmann_json'}
};
function nativeReferences(files,manifests){
 const out=[],contexts=manifests.filter(m=>own(nativeHeaderPackages,m.ecosystem)).map(m=>({...m,root:m.path.slice(0,-basename(m.path).length)}));
 for(const file of files){
  if(!/\.(?:c|cc|cpp|cxx|h|hpp)$/.test(file.path))continue;
  const candidates=contexts.filter(m=>file.path.startsWith(m.root));if(!candidates.length)continue;
  const max=Math.max(...candidates.map(m=>m.root.length)),near=candidates.filter(m=>m.root.length===max),packageManagers=near.filter(m=>m.ecosystem!=='cmake'),preferred=packageManagers.length?packageManagers:near;
  if(preferred.length!==1){out.push({path:file.path,sourceSha256:file.sourceSha256,status:'AMBIGUOUS_NATIVE_MANIFEST_CONTEXT',references:[]});continue;}
  const manifest=preferred[0],map=nativeHeaderPackages[manifest.ecosystem];
  if(/\\\r?\n|\/\*|\?\?|%:|R"/.test(file.source)){out.push({path:file.path,sourceSha256:file.sourceSha256,status:'SOURCE_NOT_ANALYZED',references:[]});continue;}
  const references=[];let offset=0,dynamicUnresolved=0;
  for(const line of file.source.split('\n')){
   const include=/^\s*#\s*include\s+<([A-Za-z0-9_./-]+)>\s*(?:\/\/.*)?$/.exec(line);
   if(include){
    const specifier=include[1],packageId=map[specifier.split('/')[0]];
    if(own(map,specifier.split('/')[0])){
     const start=line.indexOf('<'),declaration=manifest.known.find(p=>p.packageId===packageId);
     references.push({packageId,framework:catalog[manifest.ecosystem].packages[packageId],specifier,kind:'LITERAL_INCLUDE_CANDIDATE',manifestPath:manifest.path,manifestSha256:manifest.sourceSha256,declarationStatus:declaration?(manifest.unresolved.length?'DECLARED_WITH_UNRESOLVED_CONTEXT':'DECLARED_CANDIDATE'):'UNDECLARED_FRAMEWORK_REFERENCE',...range(file.source,offset+start,offset+start+specifier.length+2)});
    }
   }else if(/^\s*#/.test(line)&&!/^\s*#\s*include\s+"[A-Za-z0-9_./-]+"\s*(?:\/\/.*)?$/.test(line))dynamicUnresolved++;
   offset+=line.length+1;
   if(references.length>128)break;
  }
  if(references.length>128)out.push({path:file.path,sourceSha256:file.sourceSha256,status:'SOURCE_REFERENCE_LIMIT',references:[]});
  else out.push({path:file.path,sourceSha256:file.sourceSha256,status:dynamicUnresolved?'PARTIAL_STATIC_REFERENCES':'STATIC_REFERENCES_OBSERVED',dynamicUnresolved,references});
 }
 return out;
}
export function inventoryFrameworkManifests(input={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','files'].includes(k))||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||!Array.isArray(input.files)||input.files.length<1||input.files.length>32)return blocked('INVALID_MANIFEST_SCOPE');
 let bytes=0;const paths=new Set(),rows=[];
 for(const f of input.files){
  if(!f||Object.keys(f).sort().join(',')!=='path,source,sourceSha256'||!safePath(f.path)||paths.has(f.path)||typeof f.source!=='string'||!f.source.isWellFormed()||f.sourceSha256!==hash(f.source))return blocked('MANIFEST_IDENTITY_MISMATCH');
  paths.add(f.path);bytes+=Buffer.byteLength(f.source);if(bytes>128*1024)return blocked('MANIFEST_BUDGET_EXCEEDED');
  const kind=kindOf(f.path);if(!kind)continue;
  try{rows.push(inspect(f,kind));}catch{return blocked('MANIFEST_PARSE_UNCONFIRMED');}
 }
 rows.sort((a,b)=>a.path<b.path?-1:1);
 const references=[...scriptReferences(input.files,rows),...nativeReferences(input.files,rows)].sort((a,b)=>a.path<b.path?-1:1);
 return {status:!rows.length?'NO_DECLARED_MANIFESTS':rows.some(r=>r.unresolved.length)||references.some(r=>r.status!=='STATIC_REFERENCES_OBSERVED'||r.references.some(x=>x.declarationStatus!=='DECLARED_CANDIDATE'))?'PARTIAL_DECLARED_FRAMEWORKS':'DECLARED_FRAMEWORK_CANDIDATES',revisionSha256:input.revisionSha256,manifestSha256:hash(JSON.stringify(rows.map(r=>[r.path,r.sourceSha256]))),inputInventorySha256:hash(JSON.stringify(input.files.map(f=>[f.path,f.sourceSha256]).sort((a,b)=>a[0]<b[0]?-1:1))),manifests:rows,sourceReferences:references,...flags};
}
