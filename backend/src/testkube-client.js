import { randomUUID } from 'node:crypto';
const namePattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const idPattern = /^[a-zA-Z0-9-]{1,128}$/;
const executionPattern = /^testlab-[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const statuses = Object.freeze({queued:'QUEUED',running:'RUNNING',passed:'ENGINE_REPORTED_PASS',failed:'ENGINE_REPORTED_FAIL',aborted:'ABORTED',timeout:'TIMEOUT',skipped:'NOT_EXECUTED'});
export function createTestkubeClient({origin, approvedTests, timeoutMs=10000}={}) {
  const url = new URL(origin);
  if(url.protocol!=='http:' || url.hostname!=='127.0.0.1' || !url.port || url.username || url.password || url.pathname!=='/' || url.search || url.hash) throw Error('Loopback Testkube origin required');
  if(!Array.isArray(approvedTests)||!approvedTests.length||approvedTests.some(x=>typeof x!=='string'||!namePattern.test(x))) throw Error('Approved test names required');
  if(!Number.isInteger(timeoutMs)||timeoutMs<100||timeoutMs>30000) throw Error('Invalid request deadline');
  const names=new Set(approvedTests);
  async function requestBytes(path, method, body, signal, accept) {
    const deadline = AbortSignal.timeout(timeoutMs);
    const response=await fetch(url.origin+'/v1'+path,{method,redirect:'error',signal:signal ? AbortSignal.any([deadline,signal]) : deadline,headers:{accept,...(body?{'content-type':'application/json'}:{})},...(body?{body:JSON.stringify(body)}:{})});
    if(!response.ok){await response.body?.cancel();throw Error('Testkube HTTP request failed');}
    const reader=response.body.getReader();let length=0;const chunks=[];
    try{for(;;){const {done,value}=await reader.read();if(done)break;length+=value.length;if(length>1048576)throw Error('Response limit');chunks.push(Buffer.from(value));}}finally{await reader.cancel().catch(()=>{});}
    return Buffer.concat(chunks);
  }
  async function request(path,method='GET',body,signal) {
    return JSON.parse((await requestBytes(path,method,body,signal,'application/json')).toString('utf8'));
  }
  function result(value,expectedName,expectedId,executionName) {
    const status=value?.executionResult?.status;
    if(typeof value?.id!=='string'||!idPattern.test(value.id)||value.testName!==expectedName||(!Number.isSafeInteger(value.number)||value.number<1||value.name!==`${executionName}-${value.number}`)||(expectedId&&value.id!==expectedId)||!Object.hasOwn(statuses,status)) throw Error('Unverified execution response');
    return {engine:'testkube-v1.16.0',executionId:value.id,testName:expectedName,executionName,engineExecutionName:value.name,executionNumber:value.number,status:statuses[status],engineStatus:status,observedAt:new Date().toISOString(),productionReady:false,independentlyVerified:false};
  }
  async function inspect({testName,executionId,executionName,executionNumber,engineExecutionName},signal){
    if(!names.has(testName)||typeof executionId!=='string'||!idPattern.test(executionId)||typeof executionName!=='string'||!executionPattern.test(executionName))throw Error('Invalid execution reference');
    const observed=result(await request('/executions/'+executionId,'GET',undefined,signal),testName,executionId,executionName);
    if(observed.executionNumber!==executionNumber||observed.engineExecutionName!==engineExecutionName)throw Error('Execution identity changed');
    return observed;
  }
  return Object.freeze({
    async submit(testName, {executionName = 'testlab-' + randomUUID()} = {}){
      if(!names.has(testName))throw Error('Test not approved');
      if (typeof executionName !== 'string' || !executionPattern.test(executionName)) throw Error('Invalid execution name');
      return result(await request('/tests/'+testName+'/executions','POST',{name:executionName}),testName,null,executionName);
    },
    inspect,
    async readVitestReport(reference, scope, signal) {
      if (reference?.testName !== scope?.testName || reference?.engine !== 'testkube-v1.16.0' ||
          !['ENGINE_REPORTED_PASS','ENGINE_REPORTED_FAIL'].includes(reference.status)) {
        throw Error('Invalid Vitest execution reference');
      }
      const verified = await inspect(reference,signal);
      if (verified.status !== reference.status) throw Error('Vitest execution verdict changed');
      return requestBytes('/executions/'+verified.executionId+'/artifacts/vitest-report.json',
        'GET',undefined,signal,'application/json, application/octet-stream');
    },
    async abort(reference) {
      const current = await inspect(reference);
      if (!['QUEUED','RUNNING'].includes(current.status)) return current;
      await request('/tests/' + current.testName + '/executions/' + current.executionId, 'PATCH');
      return inspect(current);
    }
  });
}
