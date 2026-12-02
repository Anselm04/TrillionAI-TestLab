import {AccessError} from './api-access.js';
export async function readJsonBody(req,{maxBytes=4096}={}){
 if(req.headers['content-type']?.split(';',1)[0].trim().toLowerCase()!=='application/json')throw new AccessError(415,'JSON_REQUIRED');
 const chunks=[];let bytes=0;
 for await(const chunk of req){bytes+=chunk.length;if(bytes>maxBytes)throw new AccessError(413,'REQUEST_TOO_LARGE');chunks.push(chunk);}
 let body;try{body=JSON.parse(Buffer.concat(chunks).toString('utf8'));}catch{throw new AccessError(400,'INVALID_JSON');}
 if(!body||typeof body!=='object'||Array.isArray(body))throw new AccessError(400,'INVALID_JSON');
 return body;
}
