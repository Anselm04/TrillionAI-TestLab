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
}
