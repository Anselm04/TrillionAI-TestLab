import {AccessError} from './api-access.js';
import {MAX_REPORT_BYTES} from './core.js';
// Reservations survive crashes and failed acknowledgements. Never refund an
// uncertain execution automatically; an operator must reconcile actual evidence.
export async function executeBudgetedRun({tenantId,resources,checkCapacity,execute}={}){
 if(typeof resources?.reserveRun!=='function'||typeof resources?.completeRun!=='function'||typeof checkCapacity!=='function'||typeof execute!=='function')throw Error('Run admission configuration required');
 if(await checkCapacity()!==true)throw new AccessError(503,'RESOURCE_PAUSED');
 const reservation=resources.reserveRun(tenantId,{reserveBytes:MAX_REPORT_BYTES});
 const report=await execute();
 const bytes=Buffer.byteLength(JSON.stringify(report,null,2));
 if(bytes>MAX_REPORT_BYTES)throw Error('Evidence budget exceeded');
 resources.completeRun(reservation,{runId:report.id,bytes});
 return report;
}
