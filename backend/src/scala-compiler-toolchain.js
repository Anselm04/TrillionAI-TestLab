import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,readdir,realpath} from 'node:fs/promises';
import {dirname,join,isAbsolute,delimiter} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
async function pin(path,max=128*1024*1024){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Registered absolute tool required');
 const resolved=await realpath(path),before=await lstat(resolved);if(!before.isFile()||before.size<1||before.size>max)throw Error('Tool artifact budget');
 const hasher=createHash('sha256');let size=0;for await(const content of createReadStream(resolved)){size+=content.length;if(size>max)throw Error('Tool artifact budget');hasher.update(content);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Tool artifact changed');
 return {path:resolved,sha256:hasher.digest('hex')};
}
export async function registerScalaCompilerToolchain({signal,javaPath=process.env.TESTLAB_SCALA_JAVA,distribution=process.env.TESTLAB_SCALA_DISTRIBUTION}={}){
 const java=await pin(javaPath),dist=distribution;
 if(typeof dist!=='string'||!isAbsolute(dist))throw Error('Pinned Scala distribution required');
 const lib=await realpath(join(dist,'lib')),names=(await readdir(lib)).sort();
 const jars=names.filter(n=>n.endsWith('.jar'));
 if(jars.length<2||jars.length>128||!jars.includes('scala3-compiler_3-3.3.8.jar'))throw Error('Unregistered Scala distribution');
 const artifacts=[];for(const n of jars)artifacts.push(await pin(join(lib,n)));
 const runtimes=jars.filter(n=>/^scala(?:3-library_3|\-library)-[0-9.]+\.jar$/.test(n)).map(n=>join(lib,n));
 if(runtimes.length!==2)throw Error('Scala runtime closure');
 const jdk=dirname(dirname(java.path)),jvm=[await pin(join(jdk,'lib/modules'),512*1024*1024),await pin(join(jdk,'lib/server/libjvm.so'))];
 const compiler=['-cp',artifacts.map(a=>a.path).join(delimiter),'dotty.tools.dotc.Main'];
 const version=await runBoundedProcess({binary:java.path,args:[...compiler,'-version'],timeoutMs:15000,signal});
 if(version.status!=='COMMAND_SUCCEEDED'||version.outputTruncated||!version.terminationConfirmed||!/Scala compiler version 3\.3\.8\b/.test(version.output))throw Error('Scala version mismatch');
 return {java,jvm,artifacts,runtimes,compiler,version:'3.3.8'};
}
