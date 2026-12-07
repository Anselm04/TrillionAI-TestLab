import {DatabaseSync} from 'node:sqlite';
import {isAbsolute} from 'node:path';
import {nodeEvidenceDigest} from './node-execution-review.js';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
function bindRequest(request){
 const runId=request?.expected?.runId;
 if(typeof runId!=='string'||!id.test(runId))throw Error('Invalid review request');
 const payload=JSON.stringify(request);
 if(Buffer.byteLength(payload)>1024*1024)throw Error('Review request limit');
 return {runId,payload,digest:nodeEvidenceDigest(request)};
}
// A stopped/uncertain reviewer is never automatically rerun. A repeated exact
// completed request returns its durable receipt; replacement requests fail.
export class NodeReviewJournal {
 #db;#active=false;#maxReviews;
 constructor(path,{maxReviews=1000}={}){
  if(typeof path!=='string'||!isAbsolute(path)||!Number.isInteger(maxReviews)||maxReviews<1||maxReviews>10000)throw Error('Persistent bounded review database required');
  this.#maxReviews=maxReviews;
  this.#db=new DatabaseSync(path);this.#db.exec(`PRAGMA busy_timeout=5000;PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;CREATE TABLE IF NOT EXISTS node_reviews(run_id TEXT PRIMARY KEY,request_digest TEXT NOT NULL,state TEXT NOT NULL,result TEXT,result_digest TEXT);`);
 }
 async review(request,execute){
  if(typeof execute!=='function')throw Error('Invalid review request');
  const {runId,payload,digest}=bindRequest(request);
  const existing=this.#read(runId,digest);
  if(existing.status==='RECORDED')return existing.result;
  if(existing.status==='UNCERTAIN')throw Error('Replaced, interrupted or corrupt review');
  if(this.#active)throw Error('Reviewer busy');
  if(this.#db.prepare('SELECT COUNT(*) AS n FROM node_reviews').get().n>=this.#maxReviews)throw Error('Reviewer retention budget exhausted');
  this.#db.prepare("INSERT INTO node_reviews VALUES (?,?,'STARTED',NULL,NULL)").run(runId,digest);this.#active=true;
  try{
   const result=await execute(JSON.parse(payload)),encoded=JSON.stringify(result);
   if(Buffer.byteLength(encoded)>1024*1024)throw Error('Review response limit');
   this.#db.prepare("UPDATE node_reviews SET state='COMPLETE',result=?,result_digest=? WHERE run_id=? AND request_digest=? AND state='STARTED'").run(encoded,nodeEvidenceDigest(encoded),runId,digest);
   return JSON.parse(encoded);
  }finally{this.#active=false;}
 }
 lookup(request){
  const {runId,digest}=bindRequest(request);
  return this.#read(runId,digest);
 }
 #read(runId,digest){
  const record=this.#db.prepare('SELECT * FROM node_reviews WHERE run_id=?').get(runId);
  if(!record)return {status:'NOT_FOUND'};
  if(record.request_digest!==digest)throw Error('Replaced, interrupted or corrupt review');
  if(record.state==='STARTED')return {status:'UNCERTAIN'};
  if(record.state!=='COMPLETE'||!record.result||nodeEvidenceDigest(record.result)!==record.result_digest){
   throw Error('Replaced, interrupted or corrupt review');
  }
  return {status:'RECORDED',result:JSON.parse(record.result)};
 }
 close(){if(this.#active)throw Error('Await reviewer before closing');this.#db.close();}
}
