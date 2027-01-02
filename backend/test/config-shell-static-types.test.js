import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
import {registerShellStaticTypeToolchain,observeShellClosedStaticTypes} from '../src/shell-closed-static-types.js';
import {registerDockerfileStaticTypeToolchain,observeDockerfileStaticTypes} from '../src/dockerfile-static-types.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),revisionSha256='a'.repeat(64);
const shell="#!/bin/bash\ndeclare -a items=(one two)\ndeclare -i count=3\ndeclare scalar=hello\nprintf '%s\\n' \"\${items[0]}\" \"$count\" \"$scalar\"\n";
const badShell="#!/bin/bash\ndeclare -a items=(one two)\nitems=hello\nprintf '%s\\n' \"$items\" \"$missing\"\n";
const docker='FROM scratch\nARG PORT=8080\nENV MODE=production\nEXPOSE 8080/tcp 53/udp\nUSER 1001:1002\nWORKDIR /app\nVOLUME ["/data", "/vol"]\nSTOPSIGNAL SIGTERM\n';
const req=(source,path,pin)=>({source,path,sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('actual Bash syntax and ShellCheck static array/scalar and unresolved-reference type diagnostics bind exact source',{skip:!process.env.TESTLAB_SHELLCHECK_BIN},async()=>{
 const pin=await registerShellStaticTypeToolchain(),a=await observeShellClosedStaticTypes(req(shell,'fixture.sh',pin));assert.equal(a.status,'STATIC_TYPES_OBSERVED',JSON.stringify(a));
 assert.deepEqual(a.observation.declarations.map(x=>x.declaredType),['ARRAY','INTEGER','SCALAR']);assert.equal(a.executedCustomerSource,false);
 assert.deepEqual(await observeShellClosedStaticTypes(req(shell,'fixture.sh',pin)),a);
 const bad=await observeShellClosedStaticTypes(req(badShell,'fixture.sh',pin));assert.equal(bad.status,'STATIC_TYPE_DIAGNOSTICS',JSON.stringify(bad));
 assert.deepEqual(bad.diagnostics.map(x=>x.code),[2178,2128,2154]);
 for(const d of bad.diagnostics)assert.equal(badShell.slice(d.range.startByte,d.range.endByte).replace(/^\$/,''),d.name);
 assert.equal((await observeShellClosedStaticTypes(req(shell.replace('declare scalar=hello','source /tmp/script'),'fixture.sh',pin))).reason,'SOURCE_ADMISSION_REJECTED');
});
test('native Dockerfile AST validates closed typed instruction domains with exact operand ranges, no build',async()=>{
 const pin=await registerDockerfileStaticTypeToolchain(),a=await observeDockerfileStaticTypes(req(docker,'Dockerfile',pin));
 assert.equal(a.status,'STATIC_TYPES_OBSERVED',JSON.stringify(a));assert.equal(a.builtImage,false);assert.equal(a.executedCustomerSource,false);
 const fields=a.observation.fields;
 assert.deepEqual(fields.filter(x=>x.domain==='port-protocol').map(x=>x.typedValue),[{port:8080,protocol:'tcp'},{port:53,protocol:'udp'}]);
 assert.deepEqual(fields.find(x=>x.domain==='numeric-user-group').typedValue,{uid:1001,gid:1002});
 assert.equal(fields.find(x=>x.instruction==='ARG').typedValue.value,'8080');
 for(const x of fields)assert.equal(docker.slice(x.range.startByte,x.range.endByte),x.raw);
 const bad=docker.replace('8080/tcp','65536/tcp').replace('1001:1002','abc:1002').replace('/app','relative').replace('"/data"','"../data"').replace('SIGTERM','99');
 const r=await observeDockerfileStaticTypes(req(bad,'Dockerfile',pin));
 assert.equal(r.status,'STATIC_TYPE_DIAGNOSTICS',JSON.stringify(r));
 assert.deepEqual(r.diagnostics.map(x=>x.code),['INVALID_EXPOSE_PORT','INVALID_USER_GROUP','INVALID_WORKDIR','INVALID_VOLUME_PATH','INVALID_STOP_SIGNAL']);
 assert.equal((await observeDockerfileStaticTypes(req(docker+'RUN echo bad\n','Dockerfile',pin))).reason,'SOURCE_ADMISSION_REJECTED');
 assert.equal((await observeDockerfileStaticTypes(req(docker.replace('FROM scratch','FROM external'),'Dockerfile',pin))).reason,'SOURCE_ADMISSION_REJECTED');
});

test('shell and Dockerfile domain evidence advances only scoped static semantics rows',()=>{for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(p=>['submitted-shell-native-static-types','submitted-dockerfile-static-types'].includes(p.profileId));assert.equal(Boolean(e),['shell','dockerfile'].includes(l.id)&&['LANG-05','LANG-06','LANG-21'].includes(row.id));if(e){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(e.qualification,'PARTIAL');}}});
