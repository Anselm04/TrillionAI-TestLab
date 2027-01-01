import {randomBytes} from 'node:crypto';
import {readNodeTapSummary} from '../../src/evidence.js';

export function reviewedTap(status, name='fixture') {
 const passed=status==='PASSED';
 const output=`TAP version 13
# Subtest: ${name}
${passed?'ok':'not ok'} 1 - ${name}
  ---
  duration_ms: 0.7
  type: 'test'
  ...
1..1
# tests 1
# suites 0
# pass ${passed?1:0}
# fail ${passed?0:1}
# cancelled 0
# skipped 0
# todo 0
# duration_ms 1
`;
 return {exitCode:passed?0:1,output,nodeSuite:true,nodeCases:readNodeTapSummary(output)};
}

export function guestEvidence(observation,profile) {
 const output=observation.evidence.stdoutStderr;
 const stdoutBase64=Buffer.from(output).toString('base64');
 const raw={
  version:1,challenge:randomBytes(32).toString('hex'),revisionSha256:profile.revisionSha256,
  nodeVersion:observation.environment.nodeVersion,command:observation.command,childUid:1000,childGid:1000,
  inputVerified:true,timedOut:false,truncated:false,exitCode:observation.exitCode,error:null,
  stdout:stdoutBase64,stderr:'',
 };
 return {
  output,stdoutBase64,stderrBase64:'',error:null,verificationFailure:null,
  serialStdout:'TESTLAB_VM_RESULT:'+Buffer.from(JSON.stringify(raw)).toString('base64')+'\n',serialStderr:'',
 };
}
