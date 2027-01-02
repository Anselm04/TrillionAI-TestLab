import {createServer} from 'node:http';
import {createHash,timingSafeEqual} from 'node:crypto';
const tokenValid=t=>typeof t==='string'&&/^[a-f0-9]{64}$/.test(t);
const hash=t=>createHash('sha256').update(t).digest();
const limit=1024*1024;
async function bounded(stream){
 const chunks=[];let bytes=0;
 for await(const chunk of stream){bytes+=chunk.length;if(bytes>limit)throw Error('Worker body limit');chunks.push(Buffer.from(chunk));}
 return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}
function reply(res,status,body){if(res.destroyed||res.writableEnded)return;res.writeHead(status,{'content-type':'application/json','cache-control':'no-store','x-content-type-options':'nosniff'});res.end(JSON.stringify(body));}
export function createNodeWorkerService({token,execute,lookup,endpoint='/node-worker'}={}){
 if(!['/node-worker','/python-runtime-role'].includes(endpoint))throw Error('Unsupported protected worker endpoint');
 if(!tokenValid(token)||typeof execute!=='function'||(lookup!==undefined&&typeof lookup!=='function'))throw Error('Protected controller credential required');
 const credential=hash(token);let active=false;
 const server=createServer({requestTimeout:10000,headersTimeout:5000,maxHeaderSize:8192},async(req,res)=>{
  const receipt=req.url===endpoint+'/receipt'&&lookup!==undefined;
  if((req.url!==endpoint&&!receipt)||req.method!=='POST')return reply(res,404,{error:'NOT_FOUND'});
  const auth=req.headers.authorization;
  if(typeof auth!=='string'||!auth.startsWith('Bearer ')||!tokenValid(auth.slice(7))||!timingSafeEqual(hash(auth.slice(7)),credential))return reply(res,401,{error:'UNAUTHORIZED'});
  if(req.headers['content-type']!=='application/json')return reply(res,415,{error:'JSON_REQUIRED'});
  if(receipt){
   try{reply(res,200,await lookup(await bounded(req)));}
   catch{reply(res,400,{error:'WORKER_RECEIPT_REJECTED'});}
   return;
  }
  if(active)return reply(res,429,{error:'WORKER_BUSY'});
  active=true;const controller=new AbortController();const disconnected=()=>{if(!res.writableEnded)controller.abort();};res.once('close',disconnected);
  const timer=setTimeout(()=>controller.abort(),300000);
  try{const result=await execute(await bounded(req),controller.signal);if(!controller.signal.aborted)reply(res,200,result);else reply(res,503,{error:'WORKER_INTERRUPTED'});}
  catch{reply(res,400,{error:'WORKER_REJECTED'});}
  finally{clearTimeout(timer);res.off('close',disconnected);active=false;}
 });
 server.maxConnections=16;server.keepAliveTimeout=1000;
 return {server,listen(port=0){return new Promise((resolve,reject)=>{server.once('error',reject);server.listen(port,'127.0.0.1',()=>{server.off('error',reject);resolve(server.address());});});}};
}
export function createNodeWorkerClient({port,token,request=fetch,endpoint='/node-worker'}={}){
 if(!['/node-worker','/python-runtime-role'].includes(endpoint))throw Error('Unsupported protected worker endpoint');
 if(!Number.isInteger(port)||port<1||port>65535||!tokenValid(token)||typeof request!=='function')throw Error('Invalid protected worker endpoint');
 async function send(path,payload,signal,timeout){
  const body=JSON.stringify(payload);if(Buffer.byteLength(body)>limit)throw Error('Worker request limit');
  const deadline=AbortSignal.timeout(timeout);
  const res=await request('http://127.0.0.1:'+port+path,{method:'POST',redirect:'error',signal:signal?AbortSignal.any([signal,deadline]):deadline,headers:{authorization:'Bearer '+token,'content-type':'application/json'},body});
  if(!res.ok||!res.body){await res.body?.cancel();throw Error('Independent worker unavailable');}
  return bounded(res.body);
 }
 const execute=(payload,signal)=>send(endpoint,payload,signal,300000);
 execute.lookup=(payload,signal)=>send(endpoint+'/receipt',payload,signal,10000);
 return execute;
}
