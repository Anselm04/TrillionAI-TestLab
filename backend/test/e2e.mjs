import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile, access } from 'node:fs/promises';
import { constants } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawn } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';

const reports = await mkdtemp(join(tmpdir(), 'testlab-reports-'));
const token = process.env.TESTLAB_TOKEN;
assert.ok(token?.length >= 24);
const port = 18787;
async function classifiedRun(extraEnv) {
  const reportRoot = await mkdtemp(join(tmpdir(), 'testlab-reports-'));
  const apiPort = 18788;
  const child = spawn(process.execPath, ['backend/src/server.js'], {
    env: {...process.env, TESTLAB_WORKSPACE_ROOT: resolve('examples'), TESTLAB_REPORT_ROOT: reportRoot, PORT: String(apiPort), ...extraEnv},
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  try {
    let ready = false;
    for (let i = 0; i < 50; i++) {
      try { if ((await fetch('http://127.0.0.1:' + apiPort + '/health')).ok) { ready = true; break; } } catch {}
      await delay(100);
    }
    assert.ok(ready, 'Docker classification API did not start');
    const response = await fetch('http://127.0.0.1:' + apiPort + '/runs', {
      method: 'POST',
      headers: {Authorization: 'Bearer ' + token, 'Content-Type': 'application/json'},
      body: JSON.stringify({project: 'node-sample'}),
    });
    assert.equal(response.status, 200);
    return await response.json();
  } finally { child.kill('SIGTERM'); }
}
const server = spawn(process.execPath, ['backend/src/server.js'], {
  env: { ...process.env, TESTLAB_WORKSPACE_ROOT: resolve('examples'), TESTLAB_REPORT_ROOT: reports, PORT: String(port) },
  stdio: ['ignore','pipe','pipe']
});
try {
  let ready = false;
  for (let i = 0; i < 50; i++) {
    try { if ((await fetch('http://127.0.0.1:'+port+'/health')).ok) { ready=true; break; } } catch {}
    await delay(100);
  }
  assert.ok(ready, 'Backend did not start');
  assert.equal((await fetch('http://127.0.0.1:'+port+'/capabilities')).status,401);
  const capabilityResponse=await fetch('http://127.0.0.1:'+port+'/capabilities',{headers:{Authorization:'Bearer '+token}});
  assert.equal(capabilityResponse.status,200);
  const catalog=await capabilityResponse.json();
  assert.equal(catalog.scope,'DECLARED_LOCAL_RUNNER');
  assert.equal(catalog.productionReady,false);
  assert.equal(catalog.supportsDirectNodeRuns,true);
  assert.equal(catalog.domains.length,14);
  assert.ok(catalog.domains.every(d=>d.runStatus==='NOT_EXECUTED'));
  assert.equal(catalog.domains.find(d=>d.id==='functional').availableChecks[0].id,'node.builtin-test');
  assert.equal((await fetch('http://127.0.0.1:'+port+'/languages')).status,401);
  const languageResponse=await fetch('http://127.0.0.1:'+port+'/languages',{headers:{Authorization:'Bearer '+token}});
  assert.equal(languageResponse.status,200);
  const languageCatalog=await languageResponse.json();
  assert.equal(languageCatalog.scope,'DECLARED_IDENTIFICATION_CATALOG');
  assert.equal(languageCatalog.parsing,'PARTIAL');
  assert.equal(languageCatalog.semanticAnalysis,'NOT_IMPLEMENTED');
  assert.equal(languageCatalog.productionReady,false);
  assert.ok(languageCatalog.languages.length>=47);
  assert.ok(languageCatalog.languages.some(language=>language.id==='rust'));
  assert.ok(languageCatalog.languages.some(language=>language.id==='dart'));
  assert.equal(languageCatalog.coverageSchemaVersion,2);
  assert.deepEqual(languageCatalog.unlistedLanguage,{qualification:'UNSUPPORTED',runStatus:'NOT_EXECUTED'});
  const typescript=languageCatalog.languages.find(language=>language.id==='typescript');
  assert.equal(typescript.coverage.qualification,'PARTIAL');
  assert.equal(typescript.coverage.parsing.qualification,'FIXTURE_QUALIFIED');
  assert.deepEqual(typescript.coverage.executionProfiles,[]);
  assert.equal(typescript.coverage.runStatus,'NOT_EXECUTED');
  assert.deepEqual(typescript.coverage.parsing.profiles.map(profile=>profile.evidence.runId).sort(),['48536226365','48536905488','48541765034']);
  assert.equal(languageCatalog.semanticAnalysis,'NOT_IMPLEMENTED');
  assert.equal(typescript.coverage.intraFileBindings.qualification,'FIXTURE_QUALIFIED');
  assert.equal(typescript.coverage.intraFileBindings.profiles[0].evidence.runId,'48548907331');
  assert.equal(typescript.coverage.intraFileBindings.profiles[0].evidence.revision,'da005f0e28d484b8e8f54080cd61195dc5785f90');
  assert.equal(typescript.coverage.syntacticControlFlow.qualification,'FIXTURE_QUALIFIED');
  assert.equal(typescript.coverage.syntacticControlFlow.runStatus,'NOT_EXECUTED');
  assert.deepEqual(typescript.coverage.syntacticControlFlow.profiles.map(profile=>profile.id),['typescript-6.0.3-structural-control-flow','typescript-6.0.3-syntactic-successors','typescript-6.0.3-syntactic-finally']);
  assert.ok(typescript.coverage.syntacticControlFlow.profiles.slice(0,2).every(profile=>profile.evidence.runId==='48552900780'&&profile.evidence.revision==='30b39c59d1510bd77930596ca1dea1c6d52987d4'));
  assert.equal(typescript.coverage.syntacticControlFlow.profiles[2].evidence.runId,'48653118111');
  assert.equal(typescript.coverage.syntacticControlFlow.profiles[2].evidence.revision,'53012e8c906e459978c3d489184669bde4041afe');
  assert.equal(typescript.coverage.syntacticReachability.qualification,'FIXTURE_QUALIFIED');
  assert.equal(typescript.coverage.syntacticReachability.runStatus,'NOT_EXECUTED');
  assert.equal(typescript.coverage.syntacticReachability.profiles[0].id,'typescript-6.0.3-syntactic-reachability');
  assert.equal(typescript.coverage.syntacticReachability.profiles[0].evidence.runId,'48652330444');
  assert.equal(typescript.coverage.syntacticReachability.profiles[0].evidence.revision,'68aa4a7943ed4fe1a313bb434ec955dd8f624271');
  assert.equal(typescript.coverage.syntacticDataFlow.qualification,'FIXTURE_QUALIFIED');
  assert.equal(typescript.coverage.syntacticDataFlow.runStatus,'NOT_EXECUTED');
  assert.equal(typescript.coverage.syntacticDataFlow.profiles[0].id,'typescript-6.0.3-syntactic-reaching-definitions');
  assert.equal(typescript.coverage.syntacticDataFlow.profiles[0].evidence.runId,'48653118111');
  assert.equal(typescript.coverage.syntacticDataFlow.profiles[0].evidence.revision,'53012e8c906e459978c3d489184669bde4041afe');
  assert.equal(typescript.coverage.submittedDependencies.qualification,'FIXTURE_QUALIFIED');
  assert.equal(typescript.coverage.submittedDependencies.runStatus,'NOT_EXECUTED');
  assert.equal(typescript.coverage.submittedDependencies.profiles[0].evidence.runId,'48658398687');
  assert.equal(typescript.coverage.submittedDependencies.profiles[0].evidence.revision,'9cb50ac5521f26115515baa2facdb1db2e34dde9');
  assert.equal(typescript.coverage.submittedDependencies.profiles[1].id,'typescript-6.0.3-submitted-reexports');
  assert.equal(typescript.coverage.submittedDependencies.profiles[1].evidence.runId,'48663071043');
  assert.equal(typescript.coverage.submittedDependencies.profiles[1].evidence.revision,'75d41f5cbcafac24db7930d799513cbea644dd53');
  assert.equal(typescript.coverage.literalConditions.qualification,'FIXTURE_QUALIFIED');
  assert.equal(typescript.coverage.literalConditions.runStatus,'NOT_EXECUTED');
  assert.equal(typescript.coverage.literalConditions.profiles[0].id,'typescript-6.0.3-literal-boolean-conditions');
  assert.equal(typescript.coverage.literalConditions.profiles[0].evidence.runId,'48664957541');
  assert.equal(typescript.coverage.literalConditions.profiles[0].evidence.revision,'c98fb693048d3c3c1507b5e4267e9b4a27ebdf23');
  assert.equal(typescript.coverage.numericLiteralConditions.qualification,'FIXTURE_QUALIFIED');
  assert.equal(typescript.coverage.numericLiteralConditions.runStatus,'NOT_EXECUTED');
  assert.equal(typescript.coverage.numericLiteralConditions.profiles[0].id,'typescript-6.0.3-numeric-literal-conditions');
  assert.equal(typescript.coverage.numericLiteralConditions.profiles[0].evidence.runId,'48677058038');
  assert.equal(typescript.coverage.numericLiteralConditions.profiles[0].evidence.revision,'61eaa9a5d1e8208b49782ddda6bacf4e13a0fe81');
  assert.equal(typescript.coverage.submittedTypeCheck.qualification,'FIXTURE_QUALIFIED');
  assert.equal(typescript.coverage.submittedTypeCheck.runStatus,'NOT_EXECUTED');
  assert.equal(typescript.coverage.submittedTypeCheck.profiles[0].id,'typescript-6.0.3-submitted-set-no-lib');
  assert.equal(typescript.coverage.submittedTypeCheck.profiles[0].evidence.runId,'48664957541');
  assert.equal(typescript.coverage.submittedTypeCheck.profiles[0].evidence.revision,'c98fb693048d3c3c1507b5e4267e9b4a27ebdf23');
  assert.equal(typescript.coverage.literalIntegration.qualification,'FIXTURE_QUALIFIED');
  assert.equal(typescript.coverage.literalIntegration.runStatus,'NOT_EXECUTED');
  assert.equal(typescript.coverage.literalIntegration.profiles[0].id,'typescript-6.0.3-literal-boolean-integration');
  assert.equal(typescript.coverage.literalIntegration.profiles[0].evidence.runId,'48670810384');
  assert.equal(typescript.coverage.literalIntegration.profiles[0].evidence.revision,'18a2d4c35747a3b36687ed8bcb086dd78d6bcbe1');
  assert.equal(typescript.coverage.submittedSymbols.profiles[0].id,'typescript-6.0.3-submitted-symbols');
  assert.equal(typescript.coverage.submittedCalls.profiles[0].id,'typescript-6.0.3-submitted-direct-calls');
  assert.equal(typescript.coverage.submittedProgram.profiles[0].id,'typescript-6.0.3-submitted-program-composition');
  assert.equal(typescript.coverage.submittedProgram.profiles[0].evidence.runId,'48670810384');
  assert.equal(typescript.coverage.submittedArguments.qualification,'FIXTURE_QUALIFIED');
  assert.equal(typescript.coverage.submittedArguments.runStatus,'NOT_EXECUTED');
  assert.equal(typescript.coverage.submittedArguments.profiles[0].id,'typescript-6.0.3-submitted-argument-binding');
  assert.equal(typescript.coverage.submittedArguments.profiles[0].evidence.runId,'48672555612');
  assert.equal(typescript.coverage.submittedArguments.profiles[0].evidence.revision,'e96030e2732695ce8324de353c42e51aa5eb9102');
  assert.equal(typescript.coverage.submittedReturns.qualification,'FIXTURE_QUALIFIED');
  assert.equal(typescript.coverage.submittedReturns.runStatus,'NOT_EXECUTED');
  assert.equal(typescript.coverage.submittedReturns.profiles[0].id,'typescript-6.0.3-submitted-return-classification');
  assert.equal(typescript.coverage.submittedReturns.profiles[0].evidence.runId,'48674906952');
  assert.equal(typescript.coverage.submittedReturns.profiles[0].evidence.revision,'46378c940f24210bf3042a252524b67ac32c0014');
  for (const group of ['submittedObjectFields','submittedNestedCalls','submittedMethodCalls','submittedLocalReturns','submittedReturnCalls','numericLiteralIntegration','submittedInterprocedural']) {
    assert.equal(typescript.coverage[group].qualification,'FIXTURE_QUALIFIED',group);
    assert.equal(typescript.coverage[group].runStatus,'NOT_EXECUTED',group);
    assert.equal(typescript.coverage[group].profiles[0].evidence.runId,'48682088951',group);
    assert.equal(typescript.coverage[group].profiles[0].evidence.revision,'46eb966df7ca5fdc14ed8db45523db0b0475e481',group);
  }
  assert.equal(languageCatalog.semanticAnalysis,'NOT_IMPLEMENTED');
  assert.equal(languageCatalog.languages.find(language=>language.id==='javascript').coverage.qualification,'PARTIAL');
  assert.equal(languageCatalog.languages.find(language=>language.id==='javascript').coverage.parsing.qualification,'FIXTURE_QUALIFIED');
  assert.equal(languageCatalog.languages.find(language=>language.id==='javascript').coverage.parsing.profiles[0].id,'javascript-bounded-declaration-scan');
  assert.equal(languageCatalog.languages.find(language=>language.id==='javascript').coverage.parsing.profiles[1].id,'typescript-6.0.3-javascript-syntax');
  assert.equal(languageCatalog.languages.find(language=>language.id==='javascript').coverage.parsing.profiles[1].evidence.runId,'48540748491');
  const python=languageCatalog.languages.find(language=>language.id==='python');
  assert.equal(python.coverage.qualification,'PARTIAL');
  assert.deepEqual(python.coverage.executionProfiles,[]);
  assert.equal(python.coverage.parsing.qualification,'FIXTURE_QUALIFIED');
  assert.equal(python.coverage.runStatus,'NOT_EXECUTED');
  assert.equal(python.coverage.boundedFlow.qualification,'FIXTURE_QUALIFIED');
  assert.equal(python.coverage.boundedFlow.runStatus,'NOT_EXECUTED');
  assert.equal(python.coverage.boundedFlow.profiles[0].id,'cpython-3.12.8-bounded-flow');
  assert.equal(python.coverage.boundedFlow.profiles[0].evidence.runId,'48713122832');
  assert.equal(python.coverage.boundedFlow.profiles[0].evidence.revision,'f161acdbda2106837c5be87aab848819711fc6b6');
  assert.equal(python.coverage.boundedFlow.profiles[0].evidence.job,'python-bounded-flow');
  assert.ok(python.coverage.boundedFlow.limitations.some(limit=>/not semantic analysis/i.test(limit)));
  assert.equal(python.coverage.exceptionFlow.qualification,'FIXTURE_QUALIFIED');
  assert.equal(python.coverage.exceptionFlow.runStatus,'NOT_EXECUTED');
  assert.equal(python.coverage.exceptionFlow.profiles[0].id,'cpython-3.12.8-exception-syntax');
  assert.equal(python.coverage.exceptionFlow.profiles[0].evidence.runId,'48714954909');
  assert.equal(python.coverage.exceptionFlow.profiles[0].evidence.revision,'f47819cbe9eca1bc7820cb8b920b4c6764c0ce12');
  assert.ok(languageCatalog.languages.every(language=>language.coverage.runStatus==='NOT_EXECUTED'));
  const templateUrl='http://127.0.0.1:'+port+'/qualification/templates/appforge';
  assert.equal((await fetch(templateUrl)).status,401);
  const templateResponse=await fetch(templateUrl,{headers:{Authorization:'Bearer '+token}});
  assert.equal(templateResponse.status,200);
  const template=await templateResponse.json();
  assert.equal(template.product,'AppForge');
  assert.equal(template.requirements.length,19);
  assert.ok(template.requirements.every(r=>r.status==='NOT_EXECUTED'));
  assert.equal(template.deploymentAuthorized,false);

  const untrusted = await classifiedRun({TESTLAB_DOCKER_BINARY: '/tmp/docker'});
  assert.equal(untrusted.status, 'INFRASTRUCTURE_ERROR');
  assert.match(untrusted.observations[0].reason, /Untrusted Docker executable/);
  assert.equal(untrusted.execution.cleanupVerified, false);
  assert.doesNotMatch(untrusted.observations[0].reason, /cleanup unconfirmed/);
  const absent = [];
  for (const candidate of ['/usr/bin/docker', '/usr/local/bin/docker']) {
    try { await access(candidate, constants.X_OK); } catch { absent.push(candidate); }
  }
  if (absent.length) {
    const missingBinary = await classifiedRun({TESTLAB_DOCKER_BINARY: absent[0]});
    assert.equal(missingBinary.status, 'INFRASTRUCTURE_ERROR');
    assert.match(missingBinary.observations[0].reason, /Docker executable unavailable/);
    assert.equal(missingBinary.execution.cleanupVerified, false);
    assert.doesNotMatch(missingBinary.observations[0].reason, /cleanup unconfirmed/);
  }

  assert.equal((await fetch('http://127.0.0.1:'+port+'/runs',{method:'POST'})).status,401);
  const response = await fetch('http://127.0.0.1:'+port+'/runs',{
    method:'POST',
    headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},
    body:JSON.stringify({project:'node-sample'})
  });
  assert.equal(response.status,200);
  const report = await response.json();
  assert.equal(report.status,'PASSED',JSON.stringify(report));
  const observed = report.observations[0];
  assert.equal(observed.command, 'node --test --test-reporter=tap');
  assert.equal(observed.evidence.nodeSuite, true);
  assert.equal(observed.evidence.nodeCases.state, 'parsed');
  assert.ok(observed.evidence.nodeCases.pass > 0);
  assert.equal(observed.evidence.nodeCases.fail, 0);
  assert.equal(observed.exitCode, 0);
  assert.equal(report.execution.cleanupVerified,true,'Container removal must be verified');
  assert.equal(JSON.parse(await readFile(join(reports,report.id+'.json'),'utf8')).integrity.digest,report.integrity.digest);
  const retrieved = await fetch('http://127.0.0.1:'+port+'/runs/'+report.id,{headers:{Authorization:'Bearer '+token}});
  assert.equal(retrieved.status,200);
  assert.equal((await retrieved.json()).id,report.id);
  const headers={Authorization:'Bearer '+token};
  const secondResponse=await fetch('http://127.0.0.1:'+port+'/runs',{
    method:'POST',headers:{...headers,'Content-Type':'application/json'},body:JSON.stringify({project:'node-sample'})
  });
  assert.equal(secondResponse.status,200);
  const second=await secondResponse.json();
  assert.equal(second.status,'PASSED');
  const compareUrl='http://127.0.0.1:'+port+'/runs/compare/'+report.id+'/'+second.id;
  assert.equal((await fetch(compareUrl)).status,401);
  const comparison=await fetch(compareUrl,{headers});
  assert.equal(comparison.status,200);
  const paired=await comparison.json();
  assert.equal(paired.status,'OBSERVATIONS_MATCH');
  assert.equal(paired.before.id,report.id);
  assert.equal(paired.after.id,second.id);
  assert.equal(paired.revisionComparison,'NOT_ESTABLISHED');
  assert.equal(paired.productionReady,false);
  assert.equal((await fetch('http://127.0.0.1:'+port+'/runs/compare/'+report.id+'/'+report.id,{headers})).status,409);
  const missing=await fetch('http://127.0.0.1:'+port+'/runs/00000000-0000-4000-8000-000000000000',{headers});
  assert.equal(missing.status,404);
  await writeFile(join(reports,report.id+'.json'),JSON.stringify({...report,status:'FAILED'}));
  const inconsistent=await fetch('http://127.0.0.1:'+port+'/runs/'+report.id,{headers});
  assert.equal(inconsistent.status,503);
  assert.deepEqual(await inconsistent.json(),{error:'REPORT_UNAVAILABLE'});
  assert.equal((await fetch(compareUrl,{headers})).status,503);
  console.log('REAL isolated Docker testing and evidence persistence passed');
} finally { server.kill('SIGTERM'); }
