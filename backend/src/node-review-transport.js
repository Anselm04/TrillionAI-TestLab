import {createServer} from 'node:http';
import {createHash,timingSafeEqual} from 'node:crypto';
const tokenValid=t=>typeof t==='string'&&/^[a-f0-9]{64}$/.test(t);
const hash=t=>createHash('sha256').update(t).digest();
const limit=1024*1024;
async function bounded(stream){
 const chunks=[];let bytes=0;
 for await(const chunk of stream){bytes+=chunk.length;if(bytes>limit)throw Error('Review body limit');chunks.push(Buffer.from(chunk));}
 return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}
function reply(res,status,body){if(res.destroyed||res.writableEnded)return;res.writeHead(status,{'content-type':'application/json','cache-control':'no-store','x-content-type-options':'nosniff'});res.end(JSON.stringify(body));}
export function createNodeReviewerService({token,review}={}){
 if(!tokenValid(token)||typeof review!=='function')throw Error('Protected controller credential required');
 const credential=hash(token);let active=false;
 const server=createServer({requestTimeout:10000,headersTimeout:5000,maxHeaderSize:8192},async(req,res)=>{
  if(req.url!=='/node-review'||req.method!=='POST')return reply(res,404,{error:'NOT_FOUND'});
  const auth=req.headers.authorization;
  if(typeof auth!=='string'||!auth.startsWith('Bearer ')||!tokenValid(auth.slice(7))||!timingSafeEqual(hash(auth.slice(7)),credential))return reply(res,401,{error:'UNAUTHORIZED'});
  if(req.headers['content-type']!=='application/json')return reply(res,415,{error:'JSON_REQUIRED'});
  if(active)return reply(res,429,{error:'REVIEWER_BUSY'});
  active=true;const controller=new AbortController();const disconnected=()=>{if(!res.writableEnded)controller.abort();};res.once('close',disconnected);
  const timer=setTimeout(()=>controller.abort(),300000);
  try{const result=await review(await bounded(req),controller.signal);if(!controller.signal.aborted)reply(res,200,result);else reply(res,503,{error:'REVIEW_INTERRUPTED'});}
  catch{reply(res,400,{error:'REVIEW_REJECTED'});}
  finally{clearTimeout(timer);res.off('close',disconnected);active=false;}
 });
 server.maxConnections=16;server.keepAliveTimeout=1000;
 return {server,listen(port=0){return new Promise((resolve,reject)=>{server.once('error',reject);server.listen(port,'127.0.0.1',()=>{server.off('error',reject);resolve(server.address());});});}};
}
export function createNodeReviewClient({port,token,request=fetch}={}){
 if(!Number.isInteger(port)||port<1||port>65535||!tokenValid(token)||typeof request!=='function')throw Error('Invalid protected reviewer endpoint');
 return async(payload,signal)=>{
  const body=JSON.stringify(payload);if(Buffer.byteLength(body)>limit)throw Error('Review request limit');
  const deadline=AbortSignal.timeout(300000);
  const res=await request('http://127.0.0.1:'+port+'/node-review',{method:'POST',redirect:'error',signal:signal?AbortSignal.any([signal,deadline]):deadline,headers:{authorization:'Bearer '+token,'content-type':'application/json'},body});
  if(!res.ok||!res.body){await res.body?.cancel();throw Error('Independent reviewer unavailable');}
  return bounded(res.body);
 };
}
