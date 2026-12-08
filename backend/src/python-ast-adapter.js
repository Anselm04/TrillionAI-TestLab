import {createHash} from 'node:crypto';
import {isAbsolute,normalize} from 'node:path';

const sha=/^[a-f0-9]{64}$/;
const relativePath=path=>typeof path==='string'&&path.length>0&&path.length<=4096&&
 !path.startsWith('/')&&!path.includes('\\')&&!path.includes('\0')&&
 path.split('/').every(part=>part&&part!=='.'&&part!=='..');
const hash=value=>createHash('sha256').update(value).digest('hex');
const validId=value=>typeof value==='string'&&/^[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}$/.test(value);

/**
 * Python AST adapter. The executor MUST run the pinned parser inside TestLab's
 * approved isolated worker and return independently observed cleanup evidence.
 * This module never starts Python on the coordinator host.
 */
export function createPythonAstAdapter({
 execute,workerPath,approvedToolchain,maxSourceBytes=8*1024*1024,
 maxOutputBytes=384*1024,timeoutMs=15000
}={}){
 if(typeof execute!=='function'||typeof workerPath!=='string'||!isAbsolute(workerPath)||
    normalize(workerPath)!==workerPath||workerPath.split('/').includes('..')||workerPath.includes('\0')||/[\r\n]/.test(workerPath)||
    !approvedToolchain||approvedToolchain.pythonVersion!=='3.12.8'||
    ![approvedToolchain.analyzerSha256,approvedToolchain.grammarSha256,approvedToolchain.runtimeSha256].every(x=>typeof x==='string'&&sha.test(x))||
    !Number.isSafeInteger(maxSourceBytes)||maxSourceBytes<1||maxSourceBytes>8*1024*1024||
    !Number.isSafeInteger(maxOutputBytes)||maxOutputBytes<1024||maxOutputBytes>384*1024||
    !Number.isSafeInteger(timeoutMs)||timeoutMs<100||timeoutMs>30000){
  throw Error('Invalid pinned Python AST adapter configuration');
 }
 return async function analyzePythonSource({path,sourceBytes,revisionSha256,signal}={}){
  if(!relativePath(path)||typeof revisionSha256!=='string'||!sha.test(revisionSha256)||
     !(Buffer.isBuffer(sourceBytes)||sourceBytes instanceof Uint8Array))throw Error('Invalid Python source scope');
  const bytes=Buffer.from(sourceBytes);
  if(bytes.length>maxSourceBytes)throw Error('Python source byte budget exceeded');
  if(signal?.aborted)throw Error('Python AST analysis cancelled');
  const sourceSha256=hash(bytes);
  const request=Buffer.from(JSON.stringify({
   schemaVersion:1,path,revisionSha256,sourceSha256,sourceBase64:bytes.toString('base64')
  }));
  if(request.length>12*1024*1024)throw Error('Python AST request byte budget exceeded');
  const result=await execute({
   command:'/usr/local/bin/python3',
   args:['-I','-S','-B',workerPath],
   input:request,
   timeoutMs,outputLimit:maxOutputBytes,signal,
   network:'none',memoryMiB:256,cpuSeconds:10,
   readOnlySource:true,noSecrets:true
  });
  if(signal?.aborted||result?.cleanupVerified!==true||result.exitCode!==0||
     result.error||result.timedOut===true||result.truncated===true||
     typeof result.stdout!=='string'||Buffer.byteLength(result.stdout)>maxOutputBytes){
   throw Error('Isolated Python parser execution or cleanup was not verified');
  }
  let parsed;
  try{parsed=JSON.parse(result.stdout);}catch{throw Error('Python parser returned invalid JSON');}
  const analyzer=parsed?.analyzer,runtime=parsed?.runtime;
  if(parsed?.schemaVersion!==1||parsed.status!==parsed.parseStatus||
     !['PARSED','PARTIAL','FAILED','UNSUPPORTED'].includes(parsed.parseStatus)||
     parsed.sourcePath!==path||parsed.sourceSha256!==sourceSha256||
     parsed.sourceBytes!==bytes.length||parsed.revisionSha256!==revisionSha256||
     parsed.language!=='python'||parsed.languageVersion!==approvedToolchain.pythonVersion||
     analyzer?.analyzerId!=='testlab-python-ast'||analyzer?.analyzerVersion!=='0.1.0'||
     analyzer.analyzerSha256!==approvedToolchain.analyzerSha256||
     analyzer.grammarId!=='cpython-peg-python'||analyzer.grammarVersion!==approvedToolchain.pythonVersion||
     analyzer.grammarSha256!==approvedToolchain.grammarSha256||
     analyzer.runtimeSha256!==approvedToolchain.runtimeSha256||
     runtime?.version!==approvedToolchain.pythonVersion||runtime?.uid!==1000||runtime?.gid!==1000||
     runtime.runtimeSha256!==approvedToolchain.runtimeSha256||
     !Array.isArray(parsed.topLevelNodes)||!Array.isArray(parsed.symbols)||
     !Array.isArray(parsed.references)||!Array.isArray(parsed.dependencies)||
     !Array.isArray(parsed.completedCapabilities)||!Array.isArray(parsed.diagnostics)||
     typeof parsed.coverage?.truncated!=='boolean'){
   throw Error('Python parser evidence does not match the approved toolchain and source');
  }
  let previousEnd=0;
  for(const node of parsed.topLevelNodes){
   if(!validId(node?.nodeId)||typeof node.kind!=='string'||!node.kind||
      !Number.isSafeInteger(node.startByte)||node.startByte<previousEnd||
      !Number.isSafeInteger(node.endByte)||node.endByte<=node.startByte||node.endByte>bytes.length||
      !Number.isSafeInteger(node.startLine)||node.startLine<1||
      !Number.isSafeInteger(node.endLine)||node.endLine<node.startLine){
    throw Error('Python parser returned invalid or overlapping AST ranges');
   }
   previousEnd=node.endByte;
  }
  const parserEvidence=parsed.parseStatus==='PARSED'&&!parsed.coverage.truncated?{
   schemaVersion:1,revisionSha256,sourcePath:path,sourceSha256,
   language:'python',languageVersion:parsed.languageVersion,
   analyzerSha256:analyzer.analyzerSha256,runtimeSha256:analyzer.runtimeSha256,
   grammarSha256:analyzer.grammarSha256,
   topLevelNodes:parsed.topLevelNodes
  }:null;
  return {
   parseStatus:parsed.parseStatus,sourceSha256,sourceBytes:bytes.length,executionReportId:result.reportId??null,
   sourceFile:{
    path,sourceSha256,bytes:bytes.length,language:'python',
    languageVersion:parsed.languageVersion,frameworks:[],
    parseStatus:parsed.parseStatus,
    toolchain:{
     analyzerId:analyzer.analyzerId,analyzerVersion:analyzer.analyzerVersion,
     analyzerSha256:analyzer.analyzerSha256,runtimeSha256:analyzer.runtimeSha256,
     grammarId:analyzer.grammarId,
     grammarVersion:analyzer.grammarVersion,grammarSha256:analyzer.grammarSha256
    }
   },
   parserEvidence,symbols:parsed.symbols,references:parsed.references,
   dependencies:parsed.dependencies,completedCapabilities:parsed.completedCapabilities,
   diagnostics:parsed.diagnostics,coverage:parsed.coverage,
   runtime:parsed.runtime
  };
 };
}
