import {createServer} from 'node:http';
import {readJsonBody} from './http-boundary.js';
import {isHcieWorkerObservation} from './hcie-worker-admission.js';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sha=/^[a-f0-9]{64}$/;
const lease=/^[a-f0-9-]{36}$/;
const operations = new Map([
 ['/hcie/claim', 'claim'], ['/hcie/renew', 'renew'],
 ['/hcie/defer', 'defer'], ['/hcie/submit', 'submit']
]);
// A maximum-length summary can use six JSON bytes per UTF-16 code unit.
const maxSubmissionBytes = 100 * 1024;

function validBody(operation, body) {
 const fields = Object.keys(body).length;
 if (operation === 'claim') return fields === 0;
 const validLease = typeof body.taskId === 'string' && sha.test(body.taskId)
  && typeof body.token === 'string' && lease.test(body.token);
 if (operation === 'submit') return fields === 3 && validLease && isHcieWorkerObservation(body.observation);
 return fields === 2 && validLease;
}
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
  const operation = operations.get(req.url);
  if (req.method !== 'POST' || !operation || typeof admission[operation] !== 'function') return reply(res,404,{error:'NOT_FOUND'});
  const worker=req.headers['x-worker-id'],auth=req.headers.authorization;
  if(typeof worker!=='string'||!id.test(worker)||typeof auth!=='string'||!/^Bearer [a-f0-9]{64}$/.test(auth))return reply(res,401,{error:'UNAUTHORIZED'});
  if(active>=maxRequests)return reply(res,429,{error:'BUSY'});
  active++;
  try{
   const maxBytes = operation === 'submit' ? maxSubmissionBytes : 1024;
   if (Number(req.headers['content-length']) > maxBytes) {
    res.setHeader('connection', 'close');
    return reply(res,413,{error:'REQUEST_REJECTED'});
   }
   const body = await readJsonBody(req,{maxBytes});
   if (!validBody(operation, body)) return reply(res,400,{error:'INVALID_REQUEST'});
   const result=await admission[operation](worker,auth.slice(7),body);
   return reply(res,200,{result});
  }catch(e){
   if(e?.message==='Worker unauthorized')return reply(res,401,{error:'UNAUTHORIZED'});
   if ([400,413,415].includes(e?.status)) return reply(res,e.status,{error:'REQUEST_REJECTED'});
   return reply(res,503,{error:'WORKER_SERVICE_UNAVAILABLE'});
  }finally{active--;}
 });
 server.maxConnections=maxRequests;server.keepAliveTimeout=1000;
 return {server,listen(port=0){return new Promise((yes,no)=>{server.once('error',no);server.listen(port,'127.0.0.1',()=>{server.off('error',no);yes(server.address());});});}};
}
