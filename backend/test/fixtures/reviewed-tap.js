import {readNodeTapSummary} from '../../src/evidence.js';

export function reviewedTap(status, name='fixture') {
 const passed=status==='PASSED';
 const output=`TAP version 13
${passed?'ok':'not ok'} 1 - ${name}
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
