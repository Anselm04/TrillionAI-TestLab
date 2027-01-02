import 'dart:async';
import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:trillionai_testlab/main.dart';

void main() {
  group('Managed mobile', _managedMobileTests);
  group('Mobile admission recovery', _mobileRecoveryTests);
  group('Recent mobile jobs', _recentMobileTests);
  testWidgets('embedded session pins the API origin, refreshes bearer tokens and hides operator credentials', (tester) async {
    var bearer = 'first-session';
    final seen = <String>[];
    var signedOut = false;
    final client = MockClient((request) async {
      expect(request.url.origin, 'https://testlab.example');
      seen.add(request.headers['Authorization']!);
      return http.Response(jsonEncode({'status': 'NOT_CONFIGURED', 'devices': []}), 200);
    });
    await tester.pumpWidget(MaterialApp(home: TestLabHome(
      apiOrigin: 'https://testlab.example', accessToken: () => bearer,
      httpClient: client, onSignOut: () async { signedOut = true; },
    )));
    expect(find.text('API token'), findsNothing);
    expect(find.text('Backend URL'), findsNothing);
    await tester.tap(find.text('Refresh inventory'));
    await tester.pumpAndSettle();
    bearer = 'rotated-session';
    await tester.tap(find.text('Refresh inventory'));
    await tester.pumpAndSettle();
    expect(seen, ['Bearer first-session', 'Bearer rotated-session']);
    await tester.tap(find.text('Sign out'));
    await tester.pumpAndSettle();
    expect(signedOut, isTrue);
    expect(find.text('first-session'), findsNothing);
  });

  testWidgets('delayed ordinary API results are discarded after bearer rotation', (tester) async {
    String bearer='old';
    final pending=Completer<http.Response>();
    final client=MockClient((req)async=>pending.future);
    await tester.pumpWidget(MaterialApp(home:TestLabHome(
      apiOrigin:'https://testlab.example',accessToken:()=>bearer,httpClient:client)));
    await tester.tap(find.text('Refresh inventory'));
    await tester.pump();
    bearer='new';
    pending.complete(http.Response(jsonEncode({'status':'NOT_CONFIGURED','devices':[]}),200));
    await tester.pumpAndSettle();
    expect(find.text('Inventory status: NOT_CONFIGURED'),findsNothing);
    expect(find.text('Inventory unavailable or unauthorized.'),findsOneWidget);
  });

  testWidgets('Identity sessions cannot open operator mobile approvals', (tester) async {
    final client = MockClient((_) async => throw StateError('No automatic request allowed'));
    await tester.pumpWidget(MaterialApp(home: TestLabHome(
      apiOrigin: 'https://testlab.example', accessToken: () => 'test-session',
      httpClient: client,
    )));
    await tester.scrollUntilVisible(find.text('Testing capabilities'), 100,
        scrollable: find.byType(Scrollable).first);
    await tester.pumpAndSettle();
    expect(find.text('Load operator mobile profiles'), findsNothing);
    expect(find.text('Approve and queue mobile test'), findsNothing);
  });

  testWidgets('Identity direct execution stays hidden unless the backend declares supported access', (tester) async {
    bool available = false;
    final requests = <String>[];
    final client = MockClient((request) async {
      requests.add(request.url.path);
      return http.Response(jsonEncode({
        ...capabilities, 'supportsDirectNodeRuns': available,
      }), 200);
    });
    await tester.pumpWidget(MaterialApp(home: TestLabHome(
      apiOrigin: 'https://testlab.example', accessToken: () => 'session',
      httpClient: client,
    )));
    final scroll = find.byType(Scrollable).first;
    await tester.scrollUntilVisible(find.text('Direct Node.js execution is unavailable. Use reviewed execution jobs or refresh capabilities.'), 200, scrollable: scroll);
    expect(find.text('Run Node.js test suite'), findsNothing);
    await tester.scrollUntilVisible(find.text('Refresh capabilities'), -200, scrollable: scroll);
    await tester.tap(find.text('Refresh capabilities'));
    await tester.pumpAndSettle();
    expect(requests, ['/capabilities']);
    available = true;
    await tester.tap(find.text('Refresh capabilities'));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(find.text('Run Node.js test suite'), 200, scrollable: scroll);
    expect(find.text('Approved project ID'), findsOneWidget);
    expect(find.text('Workspace project directory'), findsNothing);
    expect(requests, ['/capabilities','/capabilities']);
  });

  testWidgets('TestLab revokes the current session before requesting Identity sign-out', (tester) async {
    final events = <String>[];
    final client = MockClient((request) async {
      expect(request.headers['Authorization'], 'Bearer current-session');
      if (request.url.path == '/capabilities') {
        return http.Response(jsonEncode({
          'schemaVersion': 1, 'scope': 'DECLARED_LOCAL_RUNNER', 'productionReady': false,
          'domains': [{
            'id': 'node', 'label': 'Node.js', 'runStatus': 'NOT_EXECUTED', 'implementationStatus': 'PARTIAL',
          }],
          'supportsSessionRevocation': true,
        }), 200);
      }
      expect(request.url.path, '/identity/session/revoke');
      expect(request.method, 'POST');
      expect(jsonDecode(request.body), isEmpty);
      events.add('revoke');
      return http.Response(jsonEncode({'status': 'REVOKED'}), 200);
    });
    await tester.pumpWidget(MaterialApp(home: TestLabHome(
      apiOrigin: 'https://testlab.example', accessToken: () => 'current-session',
      httpClient: client, onSignOut: () async { events.add('sign-out'); },
    )));
    final refresh = find.text('Refresh capabilities');
    final dashboard = find.descendant(of: find.byType(ListView), matching: find.byType(Scrollable)).first;
    await tester.scrollUntilVisible(refresh, 160, scrollable: dashboard);
    await tester.tap(refresh);
    await tester.pumpAndSettle();
    final revoke = find.text('Revoke this TestLab session');
    await tester.scrollUntilVisible(revoke, 160, scrollable: dashboard);
    await tester.tap(revoke);
    await tester.pumpAndSettle();
    expect(events, ['revoke', 'sign-out']);
    expect(find.text('This TestLab session is revoked.'), findsOneWidget);
  });
}

const origin = 'https://testlab.example';
const base = '/managed-mobile-jobs';
const mobileId = '7a616fae-62c7-4572-a053-700cebf80b6e';
const approve = 'Approve and queue mobile test';
const load = 'Load approved mobile profiles';
const refresh = 'Refresh capabilities';
const capabilities = {
  'schemaVersion': 1,
  'scope': 'DECLARED_LOCAL_RUNNER',
  'productionReady': false,
  'domains': [
    {
      'id': 'node',
      'label': 'Node',
      'runStatus': 'NOT_EXECUTED',
      'implementationStatus': 'PARTIAL',
    },
  ],
};
final profile = {
  'profileId': 'checkout',
  'platform': 'ios',
  'buildSha256': '1' * 64,
  'flowSha256': '2' * 64,
  'definitionSha256': '3' * 64,
};
final catalog = {
  'schemaVersion': 1,
  'scope': 'MANAGED_MOBILE_PROFILES',
  'productionReady': false,
  'deploymentAuthorized': false,
  'profiles': [profile],
};
Map<String, Object?> job(String state) => {
  'jobId': mobileId,
  'profileId': 'checkout',
  'platform': 'ios',
  'definitionSha256': profile['definitionSha256'],
  'state': state,
  'result': ['QUEUED', 'RUNNING'].contains(state)
      ? null
      : {
          'status': state,
          'productionReady': false,
          'deploymentAuthorized': false,
          'reason': state == 'REVIEWED' ? null : 'Cancelled before dispatch',
        },
};
http.Response reply(Object body, [int status = 200]) =>
    http.Response(jsonEncode(body), status);
http.Response enrolled() =>
    reply({...capabilities, 'supportsManagedMobileJobs': true});

Widget dashboard(
  http.Client client,
  String Function()? bearer, {
  double scale = 1,
}) => MaterialApp(
  builder: (context, child) => MediaQuery(
    data: MediaQuery.of(context).copyWith(textScaler: TextScaler.linear(scale)),
    child: child!,
  ),
  home: TestLabHome(apiOrigin: origin, httpClient: client, accessToken: bearer),
);

Future<void> tap(WidgetTester tester, String label) async {
  final target = label == 'Select a mobile profile'
      ? find.byWidgetPredicate((w) => w is DropdownButton)
      : find.text(label);
  if (target.evaluate().isEmpty) {
    await tester.scrollUntilVisible(
      target,
      label == refresh ? -160 : 160,
      scrollable: find.byType(Scrollable).first,
    );
  }
  await Scrollable.ensureVisible(tester.element(target), alignment: 0.5);
  await tester.pumpAndSettle();
  await tester.tap(target);
  await tester.pumpAndSettle();
}

Future<void> enroll(WidgetTester tester) async {
  await tap(tester, refresh);
  expect(find.text('Load operator mobile profiles'), findsNothing);
  await tap(tester, load);
  await tap(tester, 'Select a mobile profile');
  await tester.tap(find.text('iOS · checkout').last);
  await tester.pumpAndSettle();
  expect(find.textContaining(profile['buildSha256']!), findsOneWidget);
  expect(find.textContaining(profile['flowSha256']!), findsOneWidget);
}

void _managedMobileTests() {
  testWidgets(
    'mobile enrollment requires explicit boolean capability and authenticated Identity',
    (tester) async {
      final requests = <String>[];
      Object? flag;
      final client = MockClient((req) async {
        requests.add(req.url.path);
        return reply({
          ...capabilities,
          if (flag != null) 'supportsManagedMobileJobs': flag,
        });
      });
      await tester.pumpWidget(dashboard(client, () => 'session'));
      expect(find.text(load), findsNothing);
      for (flag in [null, 'true', 1, false]) {
        await tap(tester, refresh);
        expect(find.text(load), findsNothing);
        expect(find.text('Load operator mobile profiles'), findsNothing);
      }
      flag = true;
      await tester.pumpWidget(dashboard(client, () => ''));
      await tap(tester, refresh);
      expect(find.text(load), findsNothing);
      await tester.pumpWidget(dashboard(client, null));
      await tap(tester, refresh);
      expect(find.text(load), findsNothing);
      await tester.scrollUntilVisible(
        find.text('Load operator mobile profiles'),
        -150,
        scrollable: find.byType(Scrollable).first,
      );
      expect(find.text('Load operator mobile profiles'), findsOneWidget);
      expect(requests, everyElement('/capabilities'));
    },
  );

  testWidgets(
    'managed approval polls and cancels only the selected job on a narrow screen',
    (tester) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(320, 880);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      final calls = <http.Request>[];
      var polled = 0;
      final client = MockClient((req) async {
        calls.add(req);
        switch (req.url.path) {
          case '/capabilities':
            return enrolled();
          case '$base/profiles':
            return reply(catalog);
          case base:
            return reply(job('QUEUED'), 202);
          case '$base/$mobileId':
            return reply(job(++polled == 1 ? 'QUEUED' : 'REVIEWED'));
          case '$base/$mobileId/cancel':
            return reply(job('CANCELLED'));
          default:
            return reply({}, 404);
        }
      });
      await tester.pumpWidget(
        dashboard(client, () => 'approved-session', scale: 1.6),
      );
      await enroll(tester);
      await tap(tester, approve);
      expect(
        find.textContaining('Queued for a compatible device'),
        findsOneWidget,
      );
      await tester.pump(const Duration(seconds: 5));
      await tester.pumpAndSettle();
      await tap(tester, 'Cancel mobile job');
      expect(find.text('Cancelled before dispatch.'), findsOneWidget);
      await tester.pump(const Duration(seconds: 10));
      expect(polled, 1);
      await tap(tester, 'Refresh mobile job');
      expect(find.textContaining('verified the independent'), findsNothing);
      expect(find.textContaining('inconsistent'), findsOneWidget);
      expect(calls.map((req) => '${req.method} ${req.url.path}'), [
        'GET /capabilities',
        'GET $base/profiles',
        'POST $base',
        'GET $base/$mobileId',
        'POST $base/$mobileId/cancel',
        'GET $base/$mobileId',
      ]);
      for (final req in calls) {
        expect(req.url.origin, origin);
        expect(req.headers['Authorization'], 'Bearer approved-session');
        expect(req.followRedirects, isFalse);
      }
      final approval = jsonDecode(calls[2].body) as Map;
      expect(
        approval.keys,
        unorderedEquals(['profileId', 'definitionSha256', 'requestId']),
      );
      expect(approval['profileId'], profile['profileId']);
      expect(approval['definitionSha256'], profile['definitionSha256']);
      expect(approval['requestId'], matches(RegExp(r'^[a-f0-9]{32}$')));
      expect(jsonDecode(calls[4].body), isEmpty);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets(
    'an operator catalog cannot grant Identity access and revocation clears the profile',
    (tester) async {
      final paths = <String>[];
      var allowed = true, wrongScope = true;
      final client = MockClient((req) async {
        paths.add(req.url.path);
        if (req.url.path == '/capabilities') {
          return reply({...capabilities, 'supportsManagedMobileJobs': allowed});
        }
        if (req.url.path == '$base/profiles') {
          return reply({
            ...catalog,
            if (wrongScope) 'scope': 'OPERATOR_MOBILE_PROFILES',
          });
        }
        return reply({}, 403);
      });
      await tester.pumpWidget(dashboard(client, () => 'session'));
      await tap(tester, refresh);
      await tap(tester, load);
      expect(find.text(approve), findsNothing);
      expect(find.textContaining('operator'), findsNothing);
      wrongScope = false;
      await enroll(tester);
      await tap(tester, approve);
      expect(find.text(load), findsNothing);
      final denial = find.textContaining('Mobile access is unconfirmed');
      await tester.scrollUntilVisible(denial, -150, scrollable: find.byType(Scrollable).first);
      expect(denial, findsOneWidget);
      expect(find.textContaining(profile['buildSha256']!), findsNothing);
      await enroll(tester);
      allowed = false;
      await tap(tester, refresh);
      expect(find.text(load), findsNothing);
      expect(find.text(approve), findsNothing);
      expect(paths.where((path) => path.startsWith('/mobile-jobs')), isEmpty);
    },
  );

  testWidgets(
    'account changes discard delayed results and stop old polling before another bearer is used',
    (tester) async {
      var bearer = 'first';
      final calls = <http.Request>[];
      final delayed = Completer<http.Response>();
      final client = MockClient((req) async {
        calls.add(req);
        if (req.url.path == '/capabilities') return enrolled();
        if (req.url.path == '$base/profiles') return reply(catalog);
        if (req.url.path == base) return reply(job('QUEUED'), 202);
        return delayed.future;
      });
      await tester.pumpWidget(dashboard(client, () => bearer));
      await enroll(tester);
      await tap(tester, approve);
      await tester.pump(const Duration(seconds: 5));
      expect(calls.last.url.path, '$base/$mobileId');
      bearer = 'second';
      delayed.complete(reply(job('REVIEWED')));
      await tester.pumpAndSettle();
      expect(find.textContaining('verified the independent'), findsNothing);
      expect(find.text(approve), findsNothing);
      expect(find.text(load), findsNothing);
      expect(
        calls.map((r) => r.headers['Authorization']),
        everyElement('Bearer first'),
      );
      await enroll(tester);
      await tap(tester, approve);
      expect(calls.last.headers['Authorization'], 'Bearer second');
      final beforeSwitch = calls.length;
      bearer = 'third';
      await tester.pump(const Duration(seconds: 5));
      await tester.pumpAndSettle();
      expect(calls.length, beforeSwitch);
      expect(find.text(approve), findsNothing);
      expect(find.textContaining(profile['buildSha256']!), findsNothing);
      expect(
        calls.where((r) => r.url.path.startsWith('/mobile-jobs')),
        isEmpty,
      );
    },
  );

  testWidgets('a managed job must retain its definition and reviewed outcome', (
    tester,
  ) async {
    final reviewed = job('REVIEWED');
    final outcome = reviewed['result'] as Map;
    final replies = [
      {...reviewed, 'jobId': '7a616fae-62c7-4572-a053-700cebf80b60'},
      {...reviewed, 'profileId': 'unrelated'},
      {...reviewed, 'definitionSha256': 'a' * 64},
      {
        ...reviewed,
        'result': {...outcome, 'reason': 'unconfirmed'},
      },
      {
        ...reviewed,
        'result': {...outcome, 'deploymentAuthorized': true},
      },
      {
        ...reviewed,
        'result': {...outcome, 'status': 'CANCELLED'},
      },
      {
        ...reviewed,
        'result': {...outcome, 'testVerdict': 'PASSED'},
      },
      reviewed,
    ];
    final client = MockClient((req) async {
      if (req.url.path == '/capabilities') return enrolled();
      if (req.url.path == '$base/profiles') return reply(catalog);
      if (req.url.path == '$base/$mobileId') return reply(replies.removeAt(0));
      return reply({}, 404);
    });
    await tester.pumpWidget(dashboard(client, () => 'first'));
    await enroll(tester);
    final field = find.byWidgetPredicate(
      (w) => w is TextField && w.decoration?.labelText == 'Mobile job ID',
    );
    await tester.enterText(field, mobileId);
    tester.testTextInput.hide();
    await tester.pumpAndSettle();
    while (replies.isNotEmpty) {
      final remaining = replies.length;
      await tap(tester, 'Refresh mobile job');
      expect(replies.length, remaining - 1);
      expect(
        find.textContaining('verified the independent'),
        replies.isEmpty ? findsOneWidget : findsNothing,
      );
      expect(find.textContaining('PASSED'), findsNothing);
    }
    await tester.pumpWidget(dashboard(client, () => 'second'));
    await tester.pumpAndSettle();
    expect(find.textContaining('verified the independent'), findsNothing);
    expect(find.textContaining(profile['buildSha256']!), findsNothing);
  });
}

void _recentMobileTests() {
  final recentPath = '$base/recent/${profile['definitionSha256']}';
  const recent = 'Recent jobs';
  const secondId = '7a616fae-62c7-4572-a053-700cebf80b60';
  Map<String, Object?> history(List<Object?> jobs) => {
    'schemaVersion': 1,
    'scope': 'MANAGED_MOBILE_RECENT',
    'productionReady': false,
    'deploymentAuthorized': false,
    'profileId': profile['profileId'],
    'definitionSha256': profile['definitionSha256'],
    'jobs': jobs,
  };

  testWidgets(
    'a selection requests fresh detail without submitting or cancelling',
    (tester) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(320, 880);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      final calls = <http.Request>[];
      final client = MockClient((req) async {
        calls.add(req);
        if (req.url.path == '/capabilities') return enrolled();
        if (req.url.path == '$base/profiles') return reply(catalog);
        if (req.url.path == recentPath) {
          return reply(
            history([
              {...job('QUEUED'), 'jobId': secondId},
              job('REVIEWED'),
            ]),
          );
        }
        if (req.url.path == '$base/$mobileId') return reply(job('REVIEWED'));
        return reply({}, 404);
      });
      await tester.pumpWidget(dashboard(client, () => 'current', scale: 1.6));
      await enroll(tester);
      expect(calls, hasLength(2));
      await tap(tester, recent);
      expect(calls, hasLength(3));
      expect(find.textContaining('verified the independent'), findsNothing);
      const next = 'Open $secondId\nQUEUED';
      const saved = 'Open $mobileId\nREVIEWED';
      expect(
        tester.getTopLeft(find.text(next)).dy,
        lessThan(tester.getTopLeft(find.text(saved)).dy),
      );
      await tap(tester, saved);
      expect(find.textContaining('verified the independent'), findsOneWidget);
      expect(find.text(next), findsNothing);
      expect(calls.map((c) => c.url.path), [
        '/capabilities',
        '$base/profiles',
        recentPath,
        '$base/$mobileId',
      ]);
      expect(calls.map((c) => c.method), everyElement('GET'));
      expect(
        calls.map((c) => c.headers['Authorization']),
        everyElement('Bearer current'),
      );
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets(
    'a malformed or cross-profile page discards all rows and an empty page clears history',
    (tester) async {
      final calls = <http.Request>[];
      final row = job('QUEUED');
      final valid = history([row]);
      var response = valid;
      final client = MockClient((req) async {
        calls.add(req);
        if (req.url.path == '/capabilities') return enrolled();
        if (req.url.path == '$base/profiles') return reply(catalog);
        if (req.url.path == recentPath) return reply(response);
        return reply({}, 404);
      });
      await tester.pumpWidget(dashboard(client, () => 'current'));
      await enroll(tester);
      await tap(tester, recent);
      expect(find.textContaining('Open $mobileId'), findsOneWidget);
      for (final invalid in [
        {...valid, 'profileId': 'another'},
        {...valid, 'definitionSha256': '9' * 64},
        {...valid, 'scope': 'OPERATOR_MOBILE_PROFILES'},
        {...valid, 'deploymentAuthorized': true},
        {...valid, 'productionReady': true},
        {...valid, 'token': 'private'},
        history([row, row]),
        history(
          List.generate(
            11,
            (i) => {
              ...row,
              'jobId':
                  '00000000-0000-4000-8000-${i.toString().padLeft(12, '0')}',
            },
          ),
        ),
        history([
          {...row, 'jobId': '../invalid'},
        ]),
        history([
          {...row, 'state': 'PASSED'},
        ]),
        history([
          {...row, 'result': job('REVIEWED')['result']},
        ]),
        history([
          {...job('REVIEWED'), 'result': null},
        ]),
        history([
          {...row, 'definitionSha256': '4' * 64},
        ]),
        history([
          {...row, 'platform': 'android'},
        ]),
        history([
          job('CANCELLED'),
          {...row, 'jobId': secondId, 'profileId': 'another'},
        ]),
      ]) {
        response = invalid;
        await tap(tester, recent);
        expect(
          find.textContaining('Recent mobile jobs unavailable'),
          findsOneWidget,
        );
        expect(find.textContaining('Open $mobileId'), findsNothing);
        expect(find.textContaining('Open $secondId'), findsNothing);
        expect(find.textContaining('private'), findsNothing);
      }
      // An invalid page must not record a cancellation from its first row.
      response = valid;
      await tap(tester, recent);
      expect(find.textContaining('Open $mobileId'), findsOneWidget);
      response = history([]);
      await tap(tester, recent);
      expect(
        find.textContaining('No recent jobs for this mobile profile'),
        findsOneWidget,
      );
      expect(find.textContaining('Open $mobileId'), findsNothing);
      expect(calls.skip(2).map((c) => c.url.path), everyElement(recentPath));
      expect(calls.map((c) => c.method), everyElement('GET'));
    },
  );

  testWidgets(
    'an interrupted detail lookup retains the active lock, and a cancelled job cannot be promoted',
    (tester) async {
      var reads = 0;
      final calls = <http.Request>[];
      final client = MockClient((req) async {
        calls.add(req);
        if (req.url.path == '/capabilities') return enrolled();
        if (req.url.path == '$base/profiles') return reply(catalog);
        if (req.url.path == recentPath) return reply(history([job('QUEUED')]));
        if (req.url.path == '$base/$mobileId/cancel')
          return reply(job('CANCELLED'));
        if (req.url.path == '$base/$mobileId') {
          if (++reads == 1)
            return reply({...job('REVIEWED'), 'jobId': secondId});
          return reply(job(reads == 2 ? 'QUEUED' : 'REVIEWED'));
        }
        return reply({}, 404);
      });
      await tester.pumpWidget(dashboard(client, () => 'current'));
      await enroll(tester);
      await tap(tester, recent);
      await tap(tester, 'Open $mobileId\nQUEUED');
      expect(find.textContaining('inconsistent'), findsOneWidget);
      expect(
        tester
            .widget<FilledButton>(find.widgetWithText(FilledButton, approve))
            .onPressed,
        isNull,
      );
      expect(
        tester
            .widget<OutlinedButton>(find.widgetWithText(OutlinedButton, recent))
            .onPressed,
        isNull,
      );
      await tap(tester, 'Refresh mobile job');
      await tap(tester, 'Cancel mobile job');
      expect(find.text('Cancelled before dispatch.'), findsOneWidget);
      await tap(tester, 'Refresh mobile job');
      expect(find.textContaining('verified the independent'), findsNothing);
      expect(find.textContaining('inconsistent'), findsOneWidget);
      expect(calls.where((c) => c.method == 'POST').map((c) => c.url.path), [
        '$base/$mobileId/cancel',
      ]);
    },
  );

  testWidgets('a delayed recent page is discarded after the account changes', (
    tester,
  ) async {
    var bearer = 'first';
    final delayed = Completer<http.Response>();
    final calls = <http.Request>[];
    final client = MockClient((req) async {
      calls.add(req);
      if (req.url.path == '/capabilities') return enrolled();
      if (req.url.path == '$base/profiles') return reply(catalog);
      return delayed.future;
    });
    await tester.pumpWidget(dashboard(client, () => bearer));
    await enroll(tester);
    await Scrollable.ensureVisible(tester.element(find.text(recent)), alignment: 0.5);
    await tester.pumpAndSettle();
    await tester.tap(find.text(recent));
    await tester.pump();
    expect(calls.last.url.path, recentPath);
    bearer = 'second';
    delayed.complete(reply(history([job('REVIEWED')])));
    await tester.pumpAndSettle();
    expect(find.textContaining('Open $mobileId'), findsNothing);
    expect(find.text(recent), findsNothing);
    expect(find.textContaining(profile['buildSha256']!), findsNothing);
    expect(
      calls.map((c) => c.headers['Authorization']),
      everyElement('Bearer first'),
    );
  });
}

void _mobileRecoveryTests() {
  const poll = 'Refresh mobile job';
  const cancel = 'Cancel mobile job';
  bool approvalEnabled(WidgetTester tester) =>
      tester
          .widget<FilledButton>(find.widgetWithText(FilledButton, approve))
          .onPressed !=
      null;
  bool actionEnabled(WidgetTester tester, String name) =>
      tester
          .widget<OutlinedButton>(find.widgetWithText(OutlinedButton, name))
          .onPressed !=
      null;
  http.Response throttled() => http.Response(
    jsonEncode({'error': 'REQUEST_LIMIT'}),
    429,
    headers: {'retry-after': '17'},
  );

  testWidgets('pending approvals survive same-session revalidation only', (
    tester,
  ) async {
    final keys = <String>[];
    var bearer = 'first';
    var allowed = true;
    var offline = false;
    final client = MockClient((req) async {
      if (req.url.path == '/capabilities') {
        if (offline) return reply({}, 503);
        return reply({...capabilities, 'supportsManagedMobileJobs': allowed});
      }
      if (req.url.path == '$base/profiles') return reply(catalog);
      expect(req.url.path, base);
      keys.add(jsonDecode(req.body)['requestId'] as String);
      throw http.ClientException('Lost admission response');
    });
    await tester.pumpWidget(dashboard(client, () => bearer));
    await enroll(tester);
    await tap(tester, approve);
    expect(find.textContaining('Submission unconfirmed'), findsOneWidget);
    offline = true;
    await tap(tester, refresh);
    expect(find.text(approve), findsNothing);
    offline = false;
    await tap(tester, refresh);
    await tap(tester, approve);
    expect(keys, [keys.first, keys.first]);
    allowed = false;
    await tap(tester, refresh);
    expect(find.text(approve), findsNothing);
    allowed = true;
    await enroll(tester);
    await tap(tester, approve);
    expect(keys[2], isNot(keys[0]));
    bearer = 'second';
    await tester.pumpWidget(dashboard(client, () => bearer));
    await enroll(tester);
    await tap(tester, approve);
    expect(keys[3], isNot(keys[2]));
    expect(keys.length, 4);
  });

  testWidgets(
    'an approval in flight stays locked through an unchanged refresh',
    (tester) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(800, 2600);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      final response = Completer<http.Response>();
      var checks = 0, approvals = 0;
      final client = MockClient((req) async {
        if (req.url.path == '/capabilities') {
          checks++;
          return enrolled();
        }
        if (req.url.path == '$base/profiles') return reply(catalog);
        if (req.url.path == base) {
          approvals++;
          return response.future;
        }
        expect(req.url.path, '$base/$mobileId/cancel');
        return reply(job('CANCELLED'));
      });
      await tester.pumpWidget(dashboard(client, () => 'session'));
      await enroll(tester);
      await tester.tap(find.text(approve));
      await tester.pump();
      await tester.tap(find.text(refresh));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 200));
      expect(checks, 2);
      expect(approvalEnabled(tester), isFalse);
      response.complete(reply(job('QUEUED'), 202));
      await tester.pumpAndSettle();
      expect(approvalEnabled(tester), isFalse);
      expect(actionEnabled(tester, cancel), isTrue);
      await tap(tester, cancel);
      expect(find.text('Cancelled before dispatch.'), findsOneWidget);
      expect(approvals, 1);
    },
  );

  testWidgets('pending polls wait for refresh without dropping the job lock', (
    tester,
  ) async {
    final access = Completer<http.Response>();
    var checks = 0, polls = 0, approvals = 0;
    final client = MockClient((req) async {
      if (req.url.path == '/capabilities') {
        if (++checks == 2) return access.future;
        return enrolled();
      }
      if (req.url.path == '$base/profiles') return reply(catalog);
      if (req.url.path == base) {
        approvals++;
        return reply(job('RUNNING'), 202);
      }
      expect(req.url.path, '$base/$mobileId');
      polls++;
      return reply(job(polls == 1 ? 'QUEUED' : 'REVIEWED'));
    });
    await tester.pumpWidget(dashboard(client, () => 'session'));
    await enroll(tester);
    await tap(tester, approve);
    await tester.scrollUntilVisible(
      find.text(refresh),
      -160,
      scrollable: find.byType(Scrollable).first,
    );
    await Scrollable.ensureVisible(tester.element(find.text(refresh)));
    await tester.pumpAndSettle();
    await tester.tap(find.text(refresh));
    await tester.pump();
    expect(find.text(approve), findsNothing);
    await tester.pump(const Duration(seconds: 6));
    expect(polls, 0);
    access.complete(enrolled());
    await tester.pumpAndSettle();
    expect(polls, 1);
    expect(find.textContaining('inconsistent'), findsOneWidget);
    expect(approvalEnabled(tester), isFalse);
    await tap(tester, refresh);
    expect(approvalEnabled(tester), isFalse);
    await tap(tester, poll);
    expect(find.textContaining('verified the independent'), findsOneWidget);
    expect(approvals, 1);
  });

  testWidgets(
    'queue limits are explicit and a retry never invents a new approval',
    (tester) async {
      final keys = <String>[];
      final replies = [
        reply({'error': 'MOBILE_TENANT_LIMIT'}, 429),
        reply({'error': 'MOBILE_QUEUE_FULL'}, 429),
        reply({'error': 'MOBILE_TENANT_LIMIT', 'details': 'private'}, 429),
        throttled(),
        reply(job('CANCELLED'), 202),
      ];
      final client = MockClient((req) async {
        if (req.url.path == '/capabilities') return enrolled();
        if (req.url.path == '$base/profiles') return reply(catalog);
        expect(req.url.path, base);
        keys.add(jsonDecode(req.body)['requestId'] as String);
        return replies.removeAt(0);
      });
      await tester.pumpWidget(dashboard(client, () => 'session'));
      await enroll(tester);
      for (final message in [
        'active mobile job limit',
        'mobile queue is full',
        'Submission unconfirmed',
        'Try again in 17 seconds',
        'Cancelled before dispatch',
      ]) {
        await tap(tester, approve);
        expect(find.textContaining(message), findsOneWidget);
        expect(find.textContaining('private'), findsNothing);
        await tester.pump(const Duration(seconds: 30));
      }
      expect(keys.length, 5);
      expect(keys.toSet(), hasLength(1));
    },
  );

  testWidgets(
    'Retry-After defers polling and still permits explicit cancellation',
    (tester) async {
      var polls = 0, cancellations = 0;
      DateTime? firstPoll;
      final client = MockClient((req) async {
        if (req.url.path == '/capabilities') return enrolled();
        if (req.url.path == '$base/profiles') return reply(catalog);
        if (req.url.path == base) return reply(job('QUEUED'), 202);
        if (req.url.path == '$base/$mobileId/cancel') {
          cancellations++;
          return reply(job('CANCELLED'));
        }
        expect(req.url.path, '$base/$mobileId');
        polls++;
        firstPoll ??= tester.binding.clock.now();
        return throttled();
      });
      await tester.pumpWidget(dashboard(client, () => 'session'));
      await enroll(tester);
      await tap(tester, approve);
      await tester.pump(const Duration(seconds: 5));
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Checking again in 17 seconds'),
        findsOneWidget,
      );
      expect(actionEnabled(tester, poll), isFalse);
      expect(actionEnabled(tester, cancel), isTrue);
      expect(approvalEnabled(tester), isFalse);
      final retryAt = firstPoll!.add(const Duration(seconds: 17));
      const tick = Duration(milliseconds: 1);
      await tester.pump(retryAt.difference(tester.binding.clock.now()) - tick);
      expect(polls, 1);
      await tester.pump(tick);
      await tester.pumpAndSettle();
      expect(polls, 2);
      await tap(tester, cancel);
      expect(find.text('Cancelled before dispatch.'), findsOneWidget);
      await tester.pump(const Duration(seconds: 30));
      expect(polls, 2);
      expect(cancellations, 1);
    },
  );
}
