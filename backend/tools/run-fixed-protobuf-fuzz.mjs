import {runFixedProtobufCoverageFuzz} from '../src/protobuf-coverage-fuzz.js';
// One campaign per disposable process, so V8 precise coverage is
// initialized before the enrolled decoder has already been optimized.
const [seed,count,...extra]=process.argv.slice(2);
if(extra.length||!/^\d{1,10}$/.test(seed??'')||!/^\d{1,3}$/.test(count??'')){process.exitCode=1;console.error('Bounded fixed fuzz configuration required');}
else{const result=await runFixedProtobufCoverageFuzz({seed:Number(seed),maxCases:Number(count)});console.log(JSON.stringify(result));if(result.status!=='FIXED_FUZZ_CAMPAIGN_MATCHED')process.exitCode=1;}
