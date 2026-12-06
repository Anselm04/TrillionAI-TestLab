import {createServer} from 'node:http';
import {readJsonBody} from './http-boundary.js';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sha=/^[a-f0-9]{64}$/;
const lease=/^[a-f0-9-]{36}$/;
function reply(res,status,body){
 if(res.destroyed||res.writableEnded)return;
 res.writeHead(status,{'content-type':'application/json','cache-control':'no-store','x-content-type-options':'nosniff'});res.end(JSON.stringify(body));
}
// Private loopback transport only. Multi-host access requires an authenticated
// encrypted tunnel or a separately qualified TLS endpoint.
export function createHcieWorkerService({admission,maxRequests=64}={}){
 if(!['claim','renew','defer'].every(k=>typeof admission?.[k]==='function')||!Number.isInteger(maxRequests)||maxRequests<1||maxRequests>256)throw Error('Invalid worker transport policy');
 let active=0;
 const server=createServer({requestTimeout:10000,headersTimeout:5000,maxHeaderSize:8192},async(req,res)=>{
  const operation={'/hcie/claim':'claim','/hcie/renew':'renew','/hcie/defer':'defer'}[req.url];
  if(req.method!=='POST'||!['claim','renew','defer'].includes(operation))return reply(res,404,{error:'NOT_FOUND'});
  const worker=req.headers['x-worker-id'],auth=req.headers.authorization;
  if(typeof worker!=='string'||!id.test(worker)||typeof auth!=='string'||!/^Bearer [a-f0-9]{64}$/.test(auth))return reply(res,401,{error:'UNAUTHORIZED'});
  if(active>=maxRequests)return reply(res,429,{error:'BUSY'});
  active++;
  try{
   const body=await readJsonBody(req,{maxBytes:1024});
   if(operation==='claim'?Object.keys(body).length!==0:Object.keys(body).length!==2||typeof body.taskId!=='string'||!sha.test(body.taskId)||typeof body.token!=='string'||!lease.test(body.token))return reply(res,400,{error:'INVALID_REQUEST'});
   const result=await admission[operation](worker,auth.slice(7),body);
   return reply(res,200,{result});
  }catch(e){
   if(e?.message==='Worker unauthorized')return reply(res,401,{error:'UNAUTHORIZED'});
   const status=[400,413,415].includes(e?.status)?e.status:400;
   return reply(res,status,{error:'REQUEST_REJECTED'});
  }finally{active--;}
 });
 server.maxConnections=maxRequests;server.keepAliveTimeout=1000;
 return {server,listen(port=0){return new Promise((yes,no)=>{server.once('error',no);server.listen(port,'127.0.0.1',()=>{server.off('error',no);yes(server.address());});});}};
}
