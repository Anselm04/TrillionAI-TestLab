import {createPrivateKey} from 'node:crypto';
import {dirname} from 'node:path';
import {readProtectedConfig,requirePrivateDirectory} from '../src/protected-config.js';
import {signGovernedNativeRuntimeReplay} from '../src/governed-native-runtime-fixture.js';
const exact=(v,k)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join(',')===k;
try{
 if(process.argv.length!==3)throw Error('Private reviewer configuration required');
 const path=process.argv[2];await requirePrivateDirectory(dirname(path));
 const config=await readProtectedConfig(path);
 if(!exact(config,'enrollment,privateKeyPem')||typeof config.privateKeyPem!=='string')throw Error('Invalid independent native reviewer');
 const chunks=[];let size=0;for await(const chunk of process.stdin){size+=chunk.length;if(size>4096)throw Error('Review input limit');chunks.push(chunk);}
 const request=JSON.parse(Buffer.concat(chunks).toString('utf8'));
 if(!exact(request,'activeManifestSha256,context')&&!exact(request,'activeManifestSha256,collectorArtifactDigests,context'))throw Error('Native reviewer request refused');
 const result=await signGovernedNativeRuntimeReplay({...request,enrollment:config.enrollment,reviewerPrivateKey:createPrivateKey(config.privateKeyPem)});
 process.stdout.write(JSON.stringify(result));
}catch{process.stderr.write('Fixed native runtime review refused\n');process.exitCode=1;}
