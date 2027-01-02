import 'dart:convert';
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter/material.dart';
import 'package:trillionai_testlab/reviewed_jobs.dart';
import 'package:trillionai_testlab/reviewed_evidence.dart';
import 'package:trillionai_testlab/reviewed_offer.dart';

const runId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
Map<String, dynamic> pythonOffer() => {
  'project': 'python-project', 'profileId': 'python-suite', 'revisionSha256': 'a' * 64,
  'definitionSha256': 'b' * 64, 'approvalSha256': 'c' * 64, 'maximumCreditHold': 180000,
  'memoryMiB': 512, 'childMemoryMiB': 256, 'cpus': 1, 'testTimeoutMs': 15000,
  'environmentId': 'qemu-python-project-v1', 'testKind': 'python-standard-library-unittest', 'runStatus': 'NOT_EXECUTED',
};
Map<String, dynamic> pythonCatalog() => {
  'schemaVersion': 1, 'productionReady': false, 'deploymentAuthorized': false,
  'scope': 'REGISTERED_REVIEWED_PYTHON_PROJECT_PROFILES', 'profiles': [pythonOffer()],
};
Map<String, dynamic> job({bool failed = false}) {
  final status = failed ? 'FAILED' : 'PASSED';
  final context = {'runId':runId,'profileId':'python-suite','revisionSha256':'a'*64,'definitionSha256':'b'*64};
  final summary = {'schemaVersion':1,'testModule':'tests.test_maths','testsRun':2,'failures':failed?1:0,'errors':0,'skipped':0,'expectedFailures':0,'unexpectedSuccesses':0};
  final behavior = {'status':status,'behaviorStatus':failed?'TESTS_FAILED':'TESTS_PASSED','guestExitCode':failed?1:0,'stdoutSha256':'c'*64,'stderrSha256':'d'*64,'testSummary':summary};
  Map<String,dynamic> role(String name,String key,String reportId,int ms) => {
    'body':{'version':2,'purpose':'reviewed-python-runtime',...context,'testId':'project-suite','environmentId':'qemu-python-ast-v1','role':name,'signer':key*64,'oracleSha256':'e'*64,'reportId':reportId,'reportSha256':key*64,'projectScope':{'tenantId':'tenant-a','projectId':'python-project'},'guestMilliseconds':ms,'behavior':behavior},
    'signature':'A'*86+'=='
  };
  final worker = role('worker','f','bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',125);
  final reviewer = role('reviewer','0','cccccccc-cccc-4ccc-8ccc-cccccccccccc',150);
  final meter={'unit':'guest-millisecond','workerGuestMilliseconds':125,'reviewerGuestMilliseconds':150,'maximumGuestMilliseconds':180000,'billingAuthorized':false};
  final report={'independentReplay':'MATCHED','proof':'NOT_A_PROOF','productionReady':false,'deploymentAuthorized':false,'behavior':behavior,'worker':worker,'reviewer':reviewer,'meter':meter};
  final observation={...context,'testId':'project-suite','environmentId':'qemu-python-ast-v1','status':status,'report':report,'evidenceId':'1'*64};
  return {...context,'state':'VERIFIED','integrity':true,'productionReady':false,'deploymentAuthorized':false,'result':{'observation':observation},
    'runtimeEvidence':{'kind':'reviewed-python-project','report':report,'settlement':{'reportId':'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb','unit':'guest-millisecond','guestMilliseconds':125,'reviewerGuestMilliseconds':150,'billingAuthorized':false}}};
}
Map<String,dynamic> copy(Map<String,dynamic> value)=>jsonDecode(jsonEncode(value)) as Map<String,dynamic>;

void main(){
 test('protected Python catalog validates actual environment, resources, test kind and credits',(){
   final offer=ReviewedOffer.catalog(pythonCatalog()).single;
   expect(offer.isPython,true);expect(offer.hold,180000);
   for(final changed in [{'environmentId':'qemu-node-v1'},{'memoryMiB':1024},{'childMemoryMiB':512},{'testTimeoutMs':30000},{'maximumCreditHold':0},{'testKind':'arbitrary-command'}]){
     expect(()=>ReviewedOffer.catalog({...pythonCatalog(),'profiles':[{...pythonOffer(),...changed}]}),throwsFormatException);
   }
 });
 test('Python verified summary presents only bounded tests and signed worker meter, including failure',(){
   final accepted=ReviewedEvidence.parse(job()).summary;
   expect(accepted['status'],'PASSED');expect(accepted['cases'],containsPair('pass',2));expect(accepted['workerGuestMilliseconds'],125);expect(accepted['reviewerGuestMilliseconds'],150);
   expect(jsonEncode(accepted),isNot(contains('signature')));expect(accepted['productionReady'],false);
   final failed=ReviewedEvidence.parse(job(failed:true)).summary;
   expect(failed['status'],'FAILED');expect(failed['cases'],containsPair('fail',1));
 });
 testWidgets('approved Python selection sends exact profile and shows its bounded reviewed result', (tester) async {
   final requests=<Map<String,String>>[];
   Future<Object?> request(String path,{Map<String,String>? body,int expectedStatus=200}) async {
     if(path=='/capabilities/reviewed')return pythonCatalog();
     if(body!=null){
       requests.add(body);
       return {...pythonOffer(),'runId':runId,'state':'QUEUED','integrity':true,'productionReady':false,'deploymentAuthorized':false};
     }
     return job();
   }
   await tester.pumpWidget(MaterialApp(home:Scaffold(body:SingleChildScrollView(child:ReviewedJobs(request:request,useCatalog:true)))));
   await tester.tap(find.text('Load approved VM projects'));
   await tester.pumpAndSettle();
   await tester.tap(find.byType(DropdownButton<ReviewedOffer>));await tester.pumpAndSettle();
   await tester.tap(find.text('python-project').last);await tester.pumpAndSettle();
   expect(find.textContaining('Approved Python unittest project'),findsOneWidget);
   final start=find.text('Approve and start reviewed job');await tester.ensureVisible(start);await tester.tap(start);await tester.pump();
   expect(requests.single['profileId'],'python-suite');expect(requests.single['approvalSha256'],'c'*64);expect(requests.single['requestId'],hasLength(32));
   await tester.pump(const Duration(seconds:3));await tester.pump();
   expect(find.text('Independently observed result: PASSED'),findsOneWidget);
   expect(find.text('python-project · 2 tests · 0 failed'),findsOneWidget);
 });
 test('Python evidence fails closed for substituted report, signer, scope, status and settlement',(){
   final mutations=<void Function(Map<String,dynamic>)>[
     (v)=>v['runtimeEvidence']['settlement']['guestMilliseconds']=126,
     (v)=>v['runtimeEvidence']['report']['reviewer']['body']['signer']='f'*64,
     (v)=>v['runtimeEvidence']['report']['worker']['body']['projectScope']['tenantId']='foreign',
     (v)=>v['result']['observation']['status']='FAILED',
     (v)=>v['runtimeEvidence']['report']['meter']['billingAuthorized']=true,
     (v)=>v['runtimeEvidence']['report']['behavior']['testSummary']['skipped']=1,
     (v)=>v['runtimeEvidence']['kind']='node',
   ];
   for(final mutate in mutations){final changed=copy(job());mutate(changed);expect(()=>ReviewedEvidence.parse(changed),throwsFormatException);}
   final mirror=copy(job());mirror['runtimeEvidence']['report']['reviewer']['body']['signer']='f'*64;mirror['result']['observation']['report']=copy(mirror['runtimeEvidence']['report'] as Map<String,dynamic>);
   expect(()=>ReviewedEvidence.parse(mirror),throwsFormatException);
   final meter=copy(job());meter['runtimeEvidence']['report']['meter']['workerGuestMilliseconds']=181000;meter['runtimeEvidence']['settlement']['guestMilliseconds']=181000;meter['result']['observation']['report']=copy(meter['runtimeEvidence']['report'] as Map<String,dynamic>);
   expect(()=>ReviewedEvidence.parse(meter),throwsFormatException);
 });
}
