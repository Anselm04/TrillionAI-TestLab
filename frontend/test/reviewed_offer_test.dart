import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:trillionai_testlab/reviewed_jobs.dart';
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
      expect(submissions.first['requestId'], hasLength(32));
      expect(find.text('Job state: QUEUED'), findsOneWidget);
      await tester.pump(const Duration(seconds: 3));
      await tester.pump();
      expect(find.textContaining('Job unavailable'), findsOneWidget);
    },
  );
}
