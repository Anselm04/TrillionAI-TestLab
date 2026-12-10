import {createHash} from 'node:crypto';
import {isAbsolute,normalize} from 'node:path';

const sha=/^[a-f0-9]{64}$/;
const relativePath=path=>typeof path==='string'&&path.length>0&&path.length<=4096&&
 !path.startsWith('/')&&!path.includes('\\')&&!/[\x00-\x1f\x7f]/.test(path)&&
 path.split('/').every(part=>part&&part!=='.'&&part!=='..');
const hash=value=>createHash('sha256').update(value).digest('hex');

/**
 * JavaScript syntax adapter. The executor must be the approved isolated worker.
 * This module never starts Node for customer source on the coordinator.
 */
export function createJavaScriptSyntaxAdapter({execute,workerPath,maxSourceBytes=1024*1024,timeoutMs=10000}={}){
 if(typeof execute!=='function'||typeof workerPath!=='string'||!isAbsolute(workerPath)||
    normalize(workerPath)!==workerPath||workerPath.includes('\0')||/[\r\n]/.test(workerPath)||
    !Number.isSafeInteger(maxSourceBytes)||maxSourceBytes<1||maxSourceBytes>1024*1024||timeoutMs!==10000){
  throw Error('Invalid JavaScript syntax adapter configuration');
 }
 return async function analyzeJavaScriptSource({path,sourceBytes,revisionSha256,signal}={}){
  if(!relativePath(path)||typeof revisionSha256!=='string'||!sha.test(revisionSha256)||
     !(Buffer.isBuffer(sourceBytes)||sourceBytes instanceof Uint8Array))throw Error('Invalid JavaScript source scope');
  const bytes=Buffer.from(sourceBytes);
  if(bytes.length>maxSourceBytes)throw Error('JavaScript source byte budget exceeded');
  if(signal?.aborted)throw Error('JavaScript syntax analysis cancelled');
  const sourceSha256=hash(bytes);
  const request=Buffer.from(JSON.stringify({schemaVersion:1,path,revisionSha256,sourceSha256,sourceBase64:bytes.toString('base64')}));
  const result=await execute({
   command:'/usr/local/bin/node',args:[workerPath],input:request,timeoutMs,outputLimit:256*1024,signal,
   network:'none',memoryMiB:256,cpuSeconds:10,readOnlySource:true,noSecrets:true
  });
  if(signal?.aborted||result?.cleanupVerified!==true||result.exitCode!==0||result.error||result.timedOut===true||
     typeof result.stdout!=='string')throw Error('Isolated JavaScript parser execution or cleanup was not verified');
  let parsed;
  try{parsed=JSON.parse(result.stdout);}catch{throw Error('JavaScript parser returned invalid JSON');}
  if(parsed?.schemaVersion!==1||parsed.executed!==false||parsed.sourcePath!==path||parsed.sourceSha256!==sourceSha256||
     parsed.revisionSha256!==revisionSha256||!['PARSED','FAILED','UNSUPPORTED'].includes(parsed.parseStatus)||
     parsed.coverage?.grammar!=='BOUNDED_NOT_ECMA_262'&&parsed.parseStatus==='PARSED'){
   throw Error('JavaScript parser evidence does not match the source');
  }
  if(parsed.parseStatus==='PARSED'&&parsed.language!=='javascript')throw Error('JavaScript parser evidence does not match the source');
  return {
   parseStatus:parsed.parseStatus,sourceSha256,executed:false,
   symbols:parsed.symbols??[],dependencies:parsed.dependencies??[],
   completedCapabilities:parsed.completedCapabilities??[],diagnostics:parsed.diagnostics??[],
   coverage:parsed.coverage??{grammar:'BOUNDED_NOT_ECMA_262',truncated:false},
   analyzer:parsed.analyzer??null
  };
 };
}
