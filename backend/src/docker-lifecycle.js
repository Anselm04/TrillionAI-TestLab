import {access,constants} from 'node:fs/promises';
import {runBoundedProcess} from './bounded-process.js';
const namePattern=/^testlab-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
// Documented operator layouts only. Callers and submitted projects cannot choose the binary.
export const DOCKER_BINARIES=Object.freeze(['/usr/bin/docker','/usr/local/bin/docker']);

async function assertExecutable(path,accessFile){
 try{await accessFile(path,constants.X_OK);}
 catch(error){
  const unavailable=Error('Docker executable unavailable');
  unavailable.code='DOCKER_EXECUTABLE_UNAVAILABLE';
  unavailable.cause=error;
  throw unavailable;
 }
}

export async function resolveDockerBinary({configured,env=process.env,accessFile=access}={}){
 const explicit=configured!==undefined?configured:env.TESTLAB_DOCKER_BINARY;
 if(typeof explicit==='string'&&explicit!==''){
  if(!DOCKER_BINARIES.includes(explicit)){
   const error=Error('Untrusted Docker executable path');
   error.code='DOCKER_EXECUTABLE_UNTRUSTED';
   throw error;
  }
  await assertExecutable(explicit,accessFile);
  return explicit;
 }
 let unexpected=null;
 for(const candidate of DOCKER_BINARIES){
  try{await assertExecutable(candidate,accessFile);return candidate;}
  catch(error){
   if(error.code!=='DOCKER_EXECUTABLE_UNAVAILABLE')unexpected=error;
  }
 }
 if(unexpected)throw unexpected;
 const missing=Error('Docker executable unavailable');
 missing.code='DOCKER_EXECUTABLE_UNAVAILABLE';
 throw missing;
}

function launchRecord(message){
 return {exitCode:null,output:'',outputTruncated:false,timedOut:false,cleanupVerified:false,error:message};
}

// Only internally constructed Docker arguments and a trusted local daemon.
// Docker is not the isolation boundary for hostile customer code.
export async function runDockerLifecycle(args,{timeoutMs=120000,execute=runBoundedProcess,binary,resolveBinary}={}){
 if(!Array.isArray(args)||args[0]!=='run'||args.filter(a=>a==='--name').length!==1||!namePattern.test(args[args.indexOf('--name')+1]??'')||typeof execute!=='function')throw Error('Invalid Docker lifecycle configuration');
 let resolved=binary;
 if(resolved===undefined){
  try{resolved=await (resolveBinary??resolveDockerBinary)();}
  catch(error){
   return launchRecord(error?.code==='DOCKER_EXECUTABLE_UNTRUSTED'?'Untrusted Docker executable path':'Docker executable unavailable');
  }
 }else if(!DOCKER_BINARIES.includes(resolved))return launchRecord('Untrusted Docker executable path');
 const name=args[args.indexOf('--name')+1];
 const invoke=(argv,ms)=>execute({binary:resolved,args:argv,timeoutMs:ms});
 let result;
 try{result=await invoke(args,timeoutMs);}catch{result={status:'INFRASTRUCTURE_ERROR'};}
 // A spawn failure means the container was not started. Do not describe that as uncertain cleanup.
 if(result?.terminationConfirmed!==true&&result?.exitCode==null&&typeof result?.launchError==='string'){
  const unavailable=result.launchError==='ENOENT'||result.launchError==='EACCES';
  return {exitCode:null,output:typeof result.output==='string'?result.output:'',outputTruncated:result.outputTruncated===true,timedOut:false,cleanupVerified:false,error:unavailable?'Docker executable unavailable':'Docker launch failed'};
 }
 let clean=false;
 // Removal is scoped to the unique internally generated container name.
 // Do not infer absence from a failed inspect (daemon may be unavailable).
 try{
  await invoke(['rm','--force',name],15000);
  const listed=await invoke(['ps','--all','--filter','name=^/'+name+'$','--format','{{.Names}}'],15000);
  clean=listed.status==='COMMAND_SUCCEEDED'&&listed.exitCode===0&&listed.outputTruncated===false&&typeof listed.output==='string'&&listed.output.trim()==='';
 }catch{}
 const mapped={exitCode:result?.exitCode??null,output:result?.output??'',outputTruncated:result?.outputTruncated===true,timedOut:result?.status==='TIMEOUT',cleanupVerified:clean};
 if(!clean)return {...mapped,error:'Docker cleanup unconfirmed'};
 if(!['COMMAND_SUCCEEDED','COMMAND_FAILED','TIMEOUT'].includes(result?.status)||result.terminationConfirmed!==true)return {...mapped,error:'Docker execution unconfirmed'};
 return mapped;
}