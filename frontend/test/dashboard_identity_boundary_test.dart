import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:trillionai_testlab/main.dart';

void main() {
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
