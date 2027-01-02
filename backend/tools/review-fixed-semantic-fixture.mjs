// Trusted reviewer entry point. The independent reviewer owns this private,
// pre-enrolled configuration. Only run context and manifest digest arrive
// from the controller; neither source nor key can be supplied in the request.
import {createPrivateKey} from 'node:crypto';
import {dirname} from 'node:path';
import {readProtectedConfig,requirePrivateDirectory} from '../src/protected-config.js';
import {signGovernedSemanticFixtureReplay} from '../src/governed-semantic-fixture-profile.js';
const exact=(o,keys)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===keys;
try{
 if(process.argv.length!==3)throw Error('Private reviewer config required');
 const path=process.argv[2];await requirePrivateDirectory(dirname(path));
 const config=await readProtectedConfig(path);
 if(!exact(config,'enrollment,privateKeyPem')||typeof config.privateKeyPem!=='string')throw Error('Invalid reviewer enrollment');
 const chunks=[];let size=0;
 for await(const chunk of process.stdin){size+=chunk.length;if(size>4096)throw Error('Review request budget');chunks.push(chunk);}
 const request=JSON.parse(Buffer.concat(chunks).toString('utf8'));
 if(!exact(request,'context,manifestSha256'))throw Error('Invalid review request');
 const result=await signGovernedSemanticFixtureReplay({...request,enrollment:config.enrollment,reviewerPrivateKey:createPrivateKey(config.privateKeyPem)});
 process.stdout.write(JSON.stringify(result));
}catch{
 process.stderr.write('Fixed semantic review refused\n');process.exitCode=1;
}
