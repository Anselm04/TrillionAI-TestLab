import 'dart:convert';
import 'dart:io';
import 'package:trillionai_testlab/execution_usage.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:trillionai_testlab/reviewed_jobs.dart';
import 'package:trillionai_testlab/recent_execution.dart';
import 'package:trillionai_testlab/reviewed_offer.dart';

final offer = <String, dynamic>{
  'project': 'fixture',
  'profileId': 'suite',
  'revisionSha256': 'a' * 64,
  'definitionSha256': 'b' * 64,
  'approvalSha256': 'c' * 64,
  'maximumCreditHold': 180000,
  'memoryMiB': 1024,
  'cpus': 1,
  'testTimeoutMs': 30000,
  'environmentId': 'qemu-node-v1',
  'runStatus': 'NOT_EXECUTED',
};
final catalog = {
  'schemaVersion': 1,
  'productionReady': false,
  'deploymentAuthorized': false,
  'scope': 'REGISTERED_REVIEWED_NODE_PROFILES',
  'profiles': [offer],
};

void main() {
  test(
    'catalog rejects changed limits, claimed execution, malformed binding and duplicates',
    () {
      for (final override in [
        {'memoryMiB': 0},
        {'cpus': 2},
        {'testTimeoutMs': -1},
        {'runStatus': 'PASSED'},
        {'maximumCreditHold': 180001},
        {'approvalSha256': 'stale'},
        {'environmentId': 'other'},
      ]) {
        expect(
          () => ReviewedOffer.catalog({
            ...catalog,
            'profiles': [
              {...offer, ...override},
            ],
          }),
          throwsFormatException,
        );
      }
      expect(
        () => ReviewedOffer.catalog({
          ...catalog,
          'profiles': [offer, offer],
        }),
        throwsFormatException,
      );
      expect(
        () => ReviewedOffer.catalog({...catalog, 'productionReady': true}),
        throwsFormatException,
      );
    },
  );

  test('same project may expose distinct approved profiles but not duplicate identities', () {
    final second = {...offer, 'profileId': 'suite-two', 'definitionSha256': 'd' * 64, 'approvalSha256': 'e' * 64};
    final offers = ReviewedOffer.catalog({...catalog, 'profiles': [offer, second]});
    expect(offers.map((entry) => entry.project), ['fixture', 'fixture']);
    expect(offers.map((entry) => entry.profile), ['suite', 'suite-two']);
    expect(offers.first.requestKey, isNot(offers.last.requestKey));
    expect(() => ReviewedOffer.catalog({...catalog, 'profiles': [offer, {...second, 'profileId': 'suite'}]}), throwsFormatException);
  });

  testWidgets(
    'explicit approval binds price, revision and profile through polling',
    (tester) async {
      final submissions = <Map<String, String>>[];
      const id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
      Future<Object?> request(
        String path, {
        Map<String, String>? body,
        int expectedStatus = 200,
      }) async {
        if (path == '/capabilities/reviewed') return catalog;
        if (body != null) {
          expect(path, '/execution-jobs');
          expect(expectedStatus, 202);
          submissions.add(body);
          if (submissions.length == 1) throw StateError('lost response');
        }
        return {
          ...offer,
          'runId': id,
          'state': 'QUEUED',
          'integrity': true,
          'productionReady': false,
          'deploymentAuthorized': false,
          if (body == null) 'revisionSha256': 'd' * 64,
        };
      }

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: ReviewedJobs(request: request, useCatalog: true),
            ),
          ),
        ),
      );
      final start = find.text('Approve and start reviewed job');
      expect(
        tester
            .widget<FilledButton>(
              find.widgetWithText(
                FilledButton,
                'Approve and start reviewed job',
              ),
            )
            .onPressed,
        isNull,
      );
      await tester.tap(find.text('Load approved VM projects'));
      await tester.pumpAndSettle();
      await tester.tap(find.byType(DropdownButton<ReviewedOffer>));
      await tester.pumpAndSettle();
      await tester.tap(find.text('fixture').last);
      await tester.pumpAndSettle();
      expect(find.textContaining('Maximum hold: 180000'), findsOneWidget);
      expect(submissions, isEmpty);
      for (var attempt = 0; attempt < 2; attempt++) {
        await tester.ensureVisible(start);
        await tester.tap(start);
        await tester.pump();
      }
      expect(submissions, hasLength(2));
      expect(submissions.first, submissions.last);
      expect(submissions.first['approvalSha256'], 'c' * 64);
      expect(submissions.first['profileId'], 'suite');
      expect(submissions.first['requestId'], hasLength(32));
      expect(find.text('Job state: QUEUED'), findsOneWidget);
      await tester.pump(const Duration(seconds: 3));
      await tester.pump();
      expect(find.textContaining('Job unavailable'), findsOneWidget);
    },
  );

  testWidgets('switching profiles after a lost response keeps independent request IDs', (tester) async {
    final second = {...offer, 'profileId': 'suite-two', 'definitionSha256': 'd' * 64, 'approvalSha256': 'e' * 64};
    final submissions = <Map<String, String>>[];
    Future<Object?> request(String path, {Map<String, String>? body, int expectedStatus = 200}) async {
      if (path == '/capabilities/reviewed') return {...catalog, 'profiles': [offer, second]};
      if (body != null) submissions.add(body);
      throw StateError('lost response');
    }
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: SingleChildScrollView(
      child: ReviewedJobs(request: request, useCatalog: true),
    ))));
    await tester.tap(find.text('Load approved VM projects'));
    await tester.pumpAndSettle();
    final start = find.text('Approve and start reviewed job');
    for (final label in ['fixture (suite)', 'fixture (suite-two)', 'fixture (suite)']) {
      await tester.ensureVisible(find.byType(DropdownButton<ReviewedOffer>));
      await tester.tap(find.byType(DropdownButton<ReviewedOffer>));
      await tester.pumpAndSettle();
      await tester.tap(find.text(label).last);
      await tester.pumpAndSettle();
      await tester.ensureVisible(start);
      await tester.tap(start);
      await tester.pumpAndSettle();
    }
    expect(submissions.map((body) => body['profileId']), ['suite', 'suite-two', 'suite']);
    expect(submissions.first['requestId'], submissions.last['requestId']);
    expect(submissions.first['requestId'], isNot(submissions[1]['requestId']));
    expect(submissions[1]['approvalSha256'], 'e' * 64);
  });

  const id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  final reference = {
    'runId': id,
    'project': 'fixture',
    'profileId': 'suite',
    'revisionSha256': 'a' * 64,
    'definitionSha256': 'b' * 64,
  };
  final recent = {
    'schemaVersion': 1,
    'scope': 'RECENT_EXECUTION_REFERENCES',
    'productionReady': false,
    'deploymentAuthorized': false,
    'jobs': [reference],
  };

  test(
    'recent references reject verdicts, duplicates and inconsistent or unbounded fields',
    () {
      final entry = RecentExecution.parse(recent).single;
      expect(entry.matches(reference), isTrue);
      for (final key in [
        'runId',
        'profileId',
        'revisionSha256',
        'definitionSha256',
      ]) {
        expect(entry.matches({...reference, key: 'wrong'}), isFalse);
      }
      for (final rows in [
        [reference, reference],
        List.filled(51, reference),
        [
          {...reference, 'status': 'PASSED'},
        ],
        [
          {...reference, 'runId': '../'},
        ],
        [
          {...reference, 'revisionSha256': 'missing'},
        ],
        [
          {...reference, 'project': 'untrusted/label'},
        ],
      ]) {
        expect(
          () => RecentExecution.parse({...recent, 'jobs': rows}),
          throwsFormatException,
        );
      }
      expect(
        () => RecentExecution.parse({...recent, 'deploymentAuthorized': true}),
        throwsFormatException,
      );
    },
  );

  testWidgets(
    'recent recovery reads the selected job and rechecks its definition on every poll',
    (tester) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(320, 840);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      final paths = <String>[];
      Future<Object?> request(
        String path, {
        Map<String, String>? body,
        int expectedStatus = 200,
      }) async {
        expect(body, isNull);
        expect(expectedStatus, 200);
        paths.add(path);
        if (path == '/execution-jobs/recent') return recent;
        return {
          ...reference,
          'state': 'QUEUED',
          'integrity': true,
          'productionReady': false,
          'deploymentAuthorized': false,
          if (paths.length > 2) 'definitionSha256': 'd' * 64,
        };
      }

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: ReviewedJobs(request: request, useCatalog: true),
            ),
          ),
        ),
      );
      await tester.tap(find.text('Find recent jobs'));
      await tester.pumpAndSettle();
      await tester.tap(find.textContaining('Open fixture'));
      await tester.pumpAndSettle();
      expect(find.text('Job state: QUEUED'), findsOneWidget);
      await tester.pump(const Duration(seconds: 3));
      await tester.pump();
      expect(
        find.text('Job unavailable or unauthorized. Refresh to retry.'),
        findsOneWidget,
      );
      expect(find.text('Job state: QUEUED'), findsNothing);
      expect(paths, [
        '/execution-jobs/recent',
        '/execution-jobs/$id',
        '/execution-jobs/$id',
      ]);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets(
    'revocation clears the previous recent list before a new request',
    (tester) async {
      var granted = true;
      Future<Object?> request(
        String path, {
        Map<String, String>? body,
        int expectedStatus = 200,
      }) async {
        if (!granted) throw StateError('revoked');
        return recent;
      }

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: ReviewedJobs(request: request, useCatalog: true),
            ),
          ),
        ),
      );
      await tester.tap(find.text('Find recent jobs'));
      await tester.pumpAndSettle();
      expect(find.textContaining('Open fixture'), findsOneWidget);
      granted = false;
      await tester.tap(find.text('Find recent jobs'));
      await tester.pumpAndSettle();
      expect(find.textContaining('Open fixture'), findsNothing);
      expect(
        find.text('Recent jobs unavailable. Reload to retry.'),
        findsOneWidget,
      );
    },
  );
  testWidgets(
    'dashboard consumes actual SQLite admission, release and cancelled job references',
    (tester) async {
      final output = Process.runSync('node', [
        'test/support/reviewed-admission.mjs',
      ]);
      expect(output.exitCode, 0, reason: output.stderr as String);
      final responses =
          jsonDecode(output.stdout as String) as Map<String, dynamic>;
      final selected = RecentExecution.parse(responses['recent']).single;
      final profile = ReviewedOffer.catalog(responses['catalog']).single;
      expect(selected.project, profile.project);
      expect(selected.definition, profile.definition);
      expect(selected.revision, profile.revision);
      var released = false;
      Future<Object?> request(
        String path, {
        Map<String, String>? body,
        int expectedStatus = 200,
      }) async {
        expect(body, isNull);
        if (path == '/execution-usage')
          return responses[released ? 'released' : 'held'];
        if (path == '/execution-jobs/recent') return responses['recent'];
        expect(path, '/execution-jobs/${selected.id}');
        return responses['cancelled'];
      }

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: ExecutionUsage(request: request),
            ),
          ),
        ),
      );
      await tester.tap(find.text('Refresh execution usage'));
      await tester.pumpAndSettle();
      expect(find.text('Reserved: 180000 VM milliseconds'), findsOneWidget);
      expect(find.text('Available: 20000 VM milliseconds'), findsOneWidget);
      released = true;
      await tester.tap(find.text('Refresh execution usage'));
      await tester.pumpAndSettle();
      expect(find.text('Reserved: 0 VM milliseconds'), findsOneWidget);
      expect(find.text('Available: 200000 VM milliseconds'), findsOneWidget);
      expect(find.text('Reservation released'), findsOneWidget);
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: ReviewedJobs(request: request, useCatalog: true),
            ),
          ),
        ),
      );
      await tester.tap(find.text('Find recent jobs'));
      await tester.pumpAndSettle();
      await tester.tap(find.textContaining('Open fixture'));
      await tester.pumpAndSettle();
      expect(find.text('Cancelled before execution.'), findsOneWidget);
      expect(find.textContaining('PASSED'), findsNothing);
    },
  );
}
