import {NodeReviewJournal} from './node-review-journal.js';

// Reuse the existing durable request/receipt journal in a separate worker DB.
// Interrupted executions remain blocked, including after a process restart.
export function createDurableNodeWorker({database,execute,maxRuns=1000}={}){
 if(typeof execute!=='function')throw Error('Worker execution required');
 const journal=new NodeReviewJournal(database,{maxReviews:maxRuns});
 return {
  async execute(expected,signal){
   if(signal?.aborted)throw Error('Worker interrupted');
   return journal.review({expected},async request=>{
    if(signal?.aborted)throw Error('Worker interrupted');
    const result=await execute(request.expected,signal);
    if(signal?.aborted)throw Error('Worker interrupted');
    return result;
   });
  },
  lookup(expected){return journal.lookup({expected});},
  close(){journal.close();}
 };
}
