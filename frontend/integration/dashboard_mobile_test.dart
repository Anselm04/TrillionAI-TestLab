import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';
import 'package:trillionai_testlab/main.dart';

// Flutter's default widget HTTP override remains in place for every other
// client. Open only the real direct transport used by the dashboard here.
class _LoopbackClient extends http.BaseClient {
  _LoopbackClient(this.origin, this.definition);
  final String origin;
  final String definition;
  final _client = IOClient(HttpClient()..findProxy = (_) => 'DIRECT');
  final calls = <String>[];
  bool approvedDigest = false;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final uri = request.url;
    if (uri.origin != origin ||
        uri.userInfo.isNotEmpty ||
        uri.hasQuery ||
        uri.hasFragment ||
        request.followRedirects ||
        !(uri.path == '/mobile-jobs' ||
            uri.path.startsWith('/mobile-jobs/') ||
            (request.method == 'GET' &&
                const {
                  '/languages',
                  '/languages/c/requirements',
                }.contains(uri.path)) ||
            (request.method == 'POST' &&
                uri.path == '/languages/verification-strategy'))) {
      throw StateError('Unexpected dashboard destination');
    }
    if (request is http.Request &&
        request.method == 'POST' &&
        uri.path == '/mobile-jobs') {
      final body = jsonDecode(request.body);
      approvedDigest = body is Map && body['definitionSha256'] == definition;
    }
    final response = await _client.send(request);
    calls.add('${request.method} ${uri.path} ${response.statusCode}');
    return response;
  }

  @override
  void close() => _client.close();
}

void main() {
  final path = Platform.environment['TESTLAB_LOOPBACK_CONFIG'];
  if (path == null)
    throw StateError('Use node scripts/test-dashboard-mobile.mjs');
  final fixture =
      jsonDecode(File(path).readAsStringSync()) as Map<String, dynamic>;
  final origin = fixture['origin'] as String;
  if (!RegExp(r'^http://127\.0\.0\.1:[1-9][0-9]{0,4}$').hasMatch(origin) ||
      Uri.parse(origin).port > 65535) {
    throw StateError('A private loopback origin is required');
  }
  final client = _LoopbackClient(origin, fixture['definitionSha256'] as String);

  testWidgets(
    'operator dashboard cancels a real queued mobile job before dispatch',
    (tester) async {
      addTearDown(client.close);
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(900, 2000);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      await tester.pumpWidget(
        MaterialApp(home: TestLabHome(httpClient: client)),
      );

      Finder field(String name) => find.byWidgetPredicate(
        (widget) => widget is TextField && widget.decoration?.labelText == name,
      );
      Future<void> request(String label) async {
        final before = client.calls.length;
        await tester.runAsync(() => tester.tap(find.text(label)));
        await tester.pump();
        // Yield to actual socket events without advancing a five-second
        // polling timer or racing network completion against pumpAndSettle.
        for (
          var i = 0;
          i < 200 && find.byType(LinearProgressIndicator).evaluate().isNotEmpty;
          i++
        ) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 25)),
          );
          await tester.pump();
        }
        expect(find.byType(LinearProgressIndicator), findsNothing);
        await tester.pumpAndSettle();
        expect(client.calls.length, before + 1);
        expect(
          find.textContaining('verified the independent mobile receipt'),
          findsNothing,
        );
      }

      await tester.enterText(field('Backend URL'), origin);
      await tester.enterText(field('API token'), 'invalid');
      await tester.pumpAndSettle();
      const load = 'Load operator mobile profiles';
      await request(load);
      expect(
        find.textContaining('Mobile profiles unavailable'),
        findsOneWidget,
      );
      expect(find.text('Select a mobile profile'), findsNothing);
      await tester.enterText(field('API token'), fixture['token'] as String);
      await tester.pumpAndSettle();
      await request(load);
      await tester.tap(find.text('Select a mobile profile'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Android · dashboard-cancel').last);
      await tester.pumpAndSettle();
      expect(
        find.text('Build SHA-256\n${fixture['buildSha256']}'),
        findsOneWidget,
      );
      expect(
        find.text('Flow SHA-256\n${fixture['flowSha256']}'),
        findsOneWidget,
      );
      await request('Approve and queue mobile test');
      expect(client.approvedDigest, isTrue);
      const queued = 'Queued for a compatible device.';
      expect(find.text(queued), findsOneWidget);
      final id = tester
          .widget<TextField>(field('Mobile job ID'))
          .controller!
          .text;
      expect(
        id,
        matches(
          RegExp(
            r'^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$',
          ),
        ),
      );
      await request('Refresh mobile job');
      expect(find.text(queued), findsOneWidget);
      await request('Cancel mobile job');
      const cancelled = 'Cancelled before dispatch.';
      expect(find.text(cancelled), findsOneWidget);
      await request('Refresh mobile job');
      await tester.pump(const Duration(seconds: 10));
      expect(find.text(cancelled), findsOneWidget);
      expect(
        tester.widget<TextField>(field('Mobile job ID')).controller!.text,
        id,
      );
      expect(client.calls, [
        'GET /mobile-jobs/profiles 401',
        'GET /mobile-jobs/profiles 200',
        'POST /mobile-jobs 202',
        'GET /mobile-jobs/$id 200',
        'POST /mobile-jobs/$id/cancel 200',
        'GET /mobile-jobs/$id 200',
      ]);
      await tester.scrollUntilVisible(
        find.text('Load supported languages'),
        200,
        scrollable: find.byType(Scrollable).first,
      );
      await request('Load supported languages');
      await request('View language requirement coverage');
      expect(find.text('Language requirement coverage · c'), findsOneWidget);
      await tester.enterText(field('Source revision SHA-256'), 'a' * 64);
      await request('Plan verification');
      expect(find.textContaining('Selected source revision:'), findsOneWidget);
      expect(
        find.text(
          'No tests executed, no tool availability confirmed and no production readiness established.',
        ),
        findsOneWidget,
      );
      expect(client.calls.skip(6), [
        'GET /languages 200',
        'GET /languages/c/requirements 200',
        'POST /languages/verification-strategy 200',
      ]);
    },
  );
}
