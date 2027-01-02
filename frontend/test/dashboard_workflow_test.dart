import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:trillionai_testlab/main.dart';
import 'package:trillionai_testlab/mobile_queue.dart';

const earlier = '00000000-0000-4000-8000-000000000001';
const later = '00000000-0000-4000-8000-000000000002';

Map<String, dynamic> reportFixture() => {
  'schemaVersion': 1, 'id': earlier, 'project': 'fixture', 'status': 'FAILED',
  'observations': [{'status': 'FAILED'}], 'productionReady': false,
  'sourceRevision': {'status': 'UNKNOWN'},
  'integrity': {'algorithm': 'sha256', 'assertion': 'checksum-only-not-signed', 'digest': 'a'.padLeft(64, 'a')},
};

Map<String, dynamic> comparisonFixture() => {
  'schemaVersion': 1, 'project': 'fixture', 'profile': 'node-built-in-tests',
  'status': 'OBSERVATIONS_DIFFER',
  'before': {'id': earlier, 'status': 'FAILED', 'exitCode': 1, 'integrityDigest': 'a'.padLeft(64, 'a')},
  'after': {'id': later, 'status': 'PASSED', 'exitCode': 0, 'integrityDigest': 'b'.padLeft(64, 'b')},
  'revisionComparison': 'NOT_ESTABLISHED', 'environmentEquivalenceVerified': false,
  'productCertified': false, 'productionReady': false,
};

Finder field(String label) => find.byWidgetPredicate((w) => w is TextField && w.decoration?.labelText == label);
Future<void> showControl(WidgetTester tester, Finder target) async {
  await tester.scrollUntilVisible(target, 180, scrollable: find.byType(Scrollable).first);
  await tester.pumpAndSettle();
}
Future<void> fill(WidgetTester tester, String label, String value) async {
  final target = field(label);
  await showControl(tester, target);
  await tester.enterText(target, value);
  tester.testTextInput.hide();
  await tester.pumpAndSettle();
}

void main() {
  test('inconclusive node evidence stays visible and historical reports still parse', () {
    final historical = reportFixture();
    expect(RunReportSnapshot.parse(historical).status, 'FAILED');
    final inconclusive = reportFixture();
    inconclusive['status'] = 'INCONCLUSIVE';
    inconclusive['observations'] = [{'status': 'INCONCLUSIVE'}];
    expect(RunReportSnapshot.parse(inconclusive).status, 'INCONCLUSIVE');
    final compared = comparisonFixture();
    compared['before']['status'] = 'INCONCLUSIVE';
    compared['after']['status'] = 'PASSED';
    final comparison = ReportComparison.parse(compared, beforeId: earlier, afterId: later);
    expect(comparison.beforeStatus, 'INCONCLUSIVE');
    expect(comparison.afterStatus, 'PASSED');
  });

  testWidgets('device inventory filters platforms and clears stale data after an unavailable refresh', (tester) async {
    var attempts = 0;
    final client = MockClient((request) async {
      expect(request.method, 'GET');
      expect(request.url.path, '/device-farm');
      attempts++;
      if (attempts == 2) return http.Response('{}', 503);
      return http.Response(jsonEncode({
        'status': 'RACK_SNAPSHOT', 'productionReady': false,
        'devices': [
          {'id': 'android-fixture', 'platform': 'android', 'available': true, 'state': 'IDLE'},
          {'id': 'ios-fixture', 'platform': 'ios', 'available': false, 'state': 'QUARANTINED'},
        ],
      }), 200);
    });
    addTearDown(client.close);
    await tester.pumpWidget(MaterialApp(home: TestLabHome(httpClient: client)));
    final refresh = find.text('Refresh inventory');
    await tester.tap(refresh);
    await tester.pumpAndSettle();
    expect(find.text('Available: 1'), findsOneWidget);
    expect(find.text('Quarantined: 1'), findsOneWidget);
    final filter = find.byType(DropdownButton<String>);
    await showControl(tester, filter);
    await tester.tap(filter);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Android').last);
    await tester.pumpAndSettle();
    expect(find.text('android-fixture'), findsOneWidget);
    expect(find.text('ios-fixture'), findsNothing);
    await tester.tap(filter);
    await tester.pumpAndSettle();
    await tester.tap(find.text('iOS').last);
    await tester.pumpAndSettle();
    expect(find.text('ios-fixture'), findsOneWidget);
    expect(find.text('android-fixture'), findsNothing);
    await tester.scrollUntilVisible(refresh, -180, scrollable: find.byType(Scrollable).first);
    await tester.pumpAndSettle();
    await tester.tap(refresh);
    await tester.pumpAndSettle();
    expect(find.text('Inventory unavailable or unauthorized.'), findsOneWidget);
    expect(find.text('Available: 1'), findsNothing);
    expect(find.text('ios-fixture'), findsNothing);
    await tester.tap(refresh);
    await tester.pumpAndSettle();
    expect(attempts, 3);
    expect(find.text('Inventory unavailable or unauthorized.'), findsNothing);
    expect(find.text('Available: 1'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  for (final size in [const Size(390, 844), const Size(1280, 800)]) {
    testWidgets('saved report review and comparison at ${size.width}x${size.height}', (tester) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = size;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      final requests = <String>[];
      final client = MockClient((request) async {
        expect(request.method, 'GET');
        requests.add(request.url.path);
        if (request.url.path == '/runs/$earlier') return http.Response(jsonEncode(reportFixture()), 200);
        if (request.url.path == '/runs/compare/$earlier/$later') return http.Response(jsonEncode(comparisonFixture()), 200);
        return http.Response('{}', 404);
      });
      addTearDown(client.close);
      await tester.pumpWidget(MaterialApp(home: TestLabHome(httpClient: client)));
      await fill(tester, 'Report ID', earlier);
      final retrieve = find.text('Retrieve saved report');
      await showControl(tester, retrieve);
      await tester.tap(retrieve);
      await tester.pumpAndSettle();
      await showControl(tester, find.text('Observed result: FAILED'));
      expect(find.text('Observed result: FAILED'), findsOneWidget);
      expect(find.text('Source revision: Unknown (mutable workspace)'), findsOneWidget);
      await fill(tester, 'Earlier report ID', earlier);
      await fill(tester, 'Later report ID', later);
      final compare = find.text('Compare reports');
      await showControl(tester, compare);
      await tester.tap(compare);
      await tester.pumpAndSettle();
      await showControl(tester, find.text('Later result: PASSED'));
      expect(find.text('Earlier result: FAILED'), findsOneWidget);
      expect(find.text('Later result: PASSED'), findsOneWidget);
      expect(requests, ['/runs/$earlier', '/runs/compare/$earlier/$later']);
      expect(tester.takeException(), isNull);
    });
  }

  testWidgets('saved report retrieval can recover from an unavailable response', (tester) async {
    var attempts = 0;
    final client = MockClient((request) async {
      expect(request.method, 'GET');
      expect(request.url.path, '/runs/$earlier');
      attempts++;
      return attempts == 1 ? http.Response('{}', 503) : http.Response(jsonEncode(reportFixture()), 200);
    });
    addTearDown(client.close);
    await tester.pumpWidget(MaterialApp(home: TestLabHome(httpClient: client)));
    await fill(tester, 'Report ID', earlier);
    final retrieve = find.text('Retrieve saved report');
    await showControl(tester, retrieve);
    await tester.tap(retrieve);
    await tester.pumpAndSettle();
    await showControl(tester, find.text('Saved report unavailable or invalid.'));
    expect(find.text('Saved report unavailable or invalid.'), findsOneWidget);
    expect(find.text('Observed result: FAILED'), findsNothing);
    await tester.ensureVisible(retrieve);
    await tester.tap(retrieve);
    await tester.pumpAndSettle();
    await showControl(tester, find.text('Observed result: FAILED'));
    expect(find.text('Observed result: FAILED'), findsOneWidget);
    expect(find.text('Saved report unavailable or invalid.'), findsNothing);
    expect(attempts, 2);
    expect(tester.takeException(), isNull);
  });

  testWidgets('switching a local backend clears credentials and any reviewed history', (tester) async {
    final client = MockClient((request) async {
      expect(request.url.path, '/execution-jobs/recent');
      expect(request.headers['Authorization'], 'Bearer fixture-token');
      return http.Response(jsonEncode({
        'schemaVersion':1, 'scope':'RECENT_EXECUTION_REFERENCES',
        'productionReady':false, 'deploymentAuthorized':false,
        'jobs':[{'project':'old-project','profileId':'old-suite','runId':earlier,
          'revisionSha256':'a' * 64,'definitionSha256':'b' * 64}],
      }),200);
    });
    await tester.pumpWidget(MaterialApp(home:TestLabHome(httpClient:client)));
    await fill(tester,'API token','fixture-token');
    await showControl(tester,find.text('Find recent jobs'));
    await tester.tap(find.text('Find recent jobs'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Open old-project'),findsOneWidget);
    await tester.scrollUntilVisible(field('Backend URL'),-180,scrollable:find.byType(Scrollable).first);
    await tester.pumpAndSettle();
    await tester.enterText(field('Backend URL'),'http://127.0.0.1:9191');
    await tester.pumpAndSettle();
    expect(tester.widget<TextField>(field('API token')).controller!.text,isEmpty);
    await showControl(tester,find.text('Find recent jobs'));
    expect(find.textContaining('Open old-project'),findsNothing);
  });
  const mobileId = '7a616fae-62c7-4572-a053-700cebf80b6e';
  final mobileProfile = {
    'profileId':'checkout','platform':'android','buildSha256':'1' * 64,
    'flowSha256':'2' * 64,'definitionSha256':'3' * 64,
  };
  final mobileCatalog = {'schemaVersion':1,'scope':'OPERATOR_MOBILE_PROFILES',
    'productionReady':false,'deploymentAuthorized':false,'profiles':[mobileProfile]};
  Map<String,dynamic> mobileState(String state) => {
    'jobId':mobileId,'profileId':'checkout','platform':'android',
    'definitionSha256':mobileProfile['definitionSha256'],'state':state,
    'result': ['QUEUED','RUNNING'].contains(state)?null:
      {'status':state,'productionReady':false,'deploymentAuthorized':false,'reason':null},
  };
  Future<void> choose(WidgetTester tester)async{
    await tester.tap(find.text('Load operator mobile profiles'));
    await tester.pumpAndSettle();
    await tester.tap(find.byWidgetPredicate((w) => w is DropdownButton));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Android · checkout').last);
    await tester.pumpAndSettle();
    expect(find.text('Recent jobs'),findsNothing);
  }

  testWidgets('mobile operator approval pins digests and reuses uncertain requests, then cancels a running test',(tester)async{
    tester.view.devicePixelRatio=1;
    tester.view.physicalSize=const Size(320,900);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    final attempts=<Map<String,String>>[];
    int polls=0;
    Future<Object?> request(String path,{Map<String,String>? body,int expectedStatus=200})async{
      if(path=='/mobile-jobs/profiles')return mobileCatalog;
      if(path=='/mobile-jobs'){
        expect(expectedStatus,202);
        attempts.add(body!);
        if(attempts.length==1)throw StateError('response interrupted');
        return mobileState('QUEUED');
      }
      if(path=='/mobile-jobs/$mobileId/cancel'){
        expect(body,isEmpty);
        return mobileState('CANCEL_REQUESTED');
      }
      expect(path,'/mobile-jobs/$mobileId');
      polls++;
      return mobileState('RUNNING');
    }
    await tester.pumpWidget(MaterialApp(home:Scaffold(body:SingleChildScrollView(
      child:OperatorMobileQueue(request:request)))));
    await choose(tester);
    expect(find.textContaining(mobileProfile['flowSha256']!),findsOneWidget);
    expect(attempts,isEmpty);
    final start=find.text('Approve and queue mobile test');
    await tester.tap(start);
    await tester.pumpAndSettle();
    expect(find.textContaining('Submission unconfirmed'),findsOneWidget);
    await tester.tap(start);
    await tester.pumpAndSettle();
    expect(attempts.first,attempts.last);
    expect(attempts.first['definitionSha256'],mobileProfile['definitionSha256']);
    expect(attempts.first['requestId'],matches(RegExp(r'^[0-9a-f]{32}$')));
    await tester.pump(const Duration(seconds:5));
    await tester.pump();
    expect(find.textContaining('Device test in progress'),findsOneWidget);
    await tester.tap(find.text('Cancel mobile job'));
    await tester.pumpAndSettle();
    expect(find.textContaining('termination are unconfirmed'),findsOneWidget);
    await tester.pump(const Duration(seconds:20));
    expect(polls,1);
    expect(find.textContaining('verified the independent'),findsNothing);
    expect(tester.takeException(),isNull);
  });

  testWidgets('mobile reviewed cancellation remains distinct from a passed test and rejects a false success on refresh',(tester)async{
    final confirmed=mobileState('CANCELLED_CONFIRMED');
    confirmed['result']['reason']='Cancellation cleanup confirmed by reviewed offline maintenance';
    final statuses=<Object?>[
      mobileState('CANCEL_REQUESTED'),
      mobileState('CANCELLED_CONFIRMED'),
      confirmed,
      mobileState('REVIEWED'),
      mobileState('BLOCKED'),
    ];
    Future<Object?> request(String path,{Map<String,String>? body,int expectedStatus=200}) async {
      expect(body,isNull);
      if(path=='/mobile-jobs/profiles') return mobileCatalog;
      expect(path,'/mobile-jobs/$mobileId');
      return statuses.removeAt(0);
    }
    await tester.pumpWidget(MaterialApp(home:Scaffold(body:SingleChildScrollView(
      child:OperatorMobileQueue(request:request)))));
    await choose(tester);
    await tester.enterText(field('Mobile job ID'),mobileId);
    await tester.pump();
    final refresh=find.text('Refresh mobile job');
    await tester.tap(refresh);
    await tester.pumpAndSettle();
    expect(find.textContaining('termination are unconfirmed'),findsOneWidget);
    await tester.tap(refresh);
    await tester.pumpAndSettle();
    expect(find.textContaining('Job unavailable or inconsistent'),findsOneWidget);
    await tester.tap(refresh);
    await tester.pumpAndSettle();
    expect(find.textContaining('Cancellation cleanup independently reviewed'),findsOneWidget);
    expect(find.textContaining('No test result was accepted'),findsOneWidget);
    await tester.tap(refresh);
    await tester.pumpAndSettle();
    expect(find.textContaining('Job unavailable or inconsistent'),findsOneWidget);
    expect(find.textContaining('verified the independent mobile receipt'),findsNothing);
    await tester.tap(refresh);
    await tester.pumpAndSettle();
    expect(find.textContaining('No reviewed outcome'),findsOneWidget);
    expect(statuses,isEmpty);
  });

  testWidgets('mobile status is bound to the selected job and refuses stale or contradictory reviewed results',(tester)async{
    final responses=<Object?>[
      {...mobileState('REVIEWED'),'jobId':earlier},
      {...mobileState('REVIEWED'),'definitionSha256':'4'*64},
      {...mobileState('REVIEWED'),'platform':'ios'},
      {...mobileState('REVIEWED'),'result':null},
      {...mobileState('REVIEWED'),'result':mobileState('BLOCKED')['result']},
      {...mobileState('REVIEWED'),'productionReady':true},
      mobileState('REVIEWED'),
    ];
    Future<Object?> request(String path,{Map<String,String>? body,int expectedStatus=200})async{
      expect(body,isNull);
      if(path=='/mobile-jobs/profiles')return mobileCatalog;
      expect(path,'/mobile-jobs/$mobileId');
      return responses.removeAt(0);
    }
    await tester.pumpWidget(MaterialApp(home:Scaffold(body:SingleChildScrollView(
      child:OperatorMobileQueue(request:request)))));
    await choose(tester);
    await tester.enterText(field('Mobile job ID'),mobileId);
    await tester.pump();
    while(responses.isNotEmpty){
      final remaining=responses.length;
      await tester.tap(find.text('Refresh mobile job'));
      await tester.pumpAndSettle();
      expect(responses.length,remaining-1);
      expect(find.textContaining('verified the independent'),responses.isEmpty?findsOneWidget:findsNothing);
    }
    expect(find.textContaining('PASSED'),findsNothing);
  });

  testWidgets('duplicate or changed mobile registrations are not approval choices',(tester)async{
    Object? response = {...mobileCatalog,'profiles':[mobileProfile,mobileProfile]};
    Future<Object?> request(String path,{Map<String,String>? body,int expectedStatus=200})async=>response;
    await tester.pumpWidget(MaterialApp(home:Scaffold(body:OperatorMobileQueue(request:request))));
    for(final entry in [
      response,
      {...mobileCatalog,'deploymentAuthorized':true},
      {...mobileCatalog,'profiles':[{...mobileProfile,'flowSha256':'unknown'}]},
      {...mobileCatalog,'profiles':[{...mobileProfile,'token':'hidden'}]},
    ]){
      response=entry;
      await tester.tap(find.text('Load operator mobile profiles'));
      await tester.pumpAndSettle();
      expect(find.textContaining('Mobile profiles unavailable'),findsOneWidget);
      expect(find.text('Approve and queue mobile test'),findsNothing);
    }
  });
}
