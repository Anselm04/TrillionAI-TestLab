@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:trillionai_testlab/reviewed_evidence.dart';
import 'package:trillionai_testlab/reviewed_jobs.dart';
import 'reviewed_jobs_test.dart' show id, verified;

Map<String, dynamic> inventoried() {
  final job = verified();
  for (final key in ['report', 'independent']) {
    final report = job[key];
    report['sourceRevision'] = {...report['sourceRevision'], 'fileCount': 6};
    report['languageInventory'] = <String, dynamic>{
      'schemaVersion': 1,
      'scope': 'SOURCE_IDENTIFICATION_ONLY',
      'revisionSha256': 'b' * 64,
      'inventorySha256': '9' * 64,
      'fileCount': 6,
      'languages': <dynamic>[
        <String, dynamic>{'id': 'javascript', 'files': 2},
        <String, dynamic>{'id': 'objective-c', 'files': 1},
      ],
      'conflicts': 1,
      'unidentified': 1,
      'excluded': 1,
      'semanticAnalysis': 'NOT_PERFORMED',
    };
  }
  return job;
}

void main() {
  test('boot-bound worker and reviewer jobs require identical admissions and separate nonces', () {
    Map<String,dynamic> bound() {
      final job = inventoried();
      for (final role in ['report', 'independent']) {
        job[role] = <String,dynamic>{
          ...job[role],
          'schemaVersion': 1,
          'profile': 'node-built-in-tests',
          'productionReady': false,
          'snapshotCleanupVerified': true,
          'executionContext': {
            for (final key in ['runId','profileId','definitionSha256','revisionSha256']) key:job[key],
          },
          'execution': {
            'contextNonce': (role == 'report' ? '6' : '7') * 64,
            'cleanupVerified': true,
          },
        };
      }
      return job;
    }
    final summary = ReviewedEvidence.parse(bound()).summary;
    expect(jsonEncode(summary),isNot(contains('contextNonce')));
    for (final mutate in <void Function(Map)>[
      (job) => job['report']['executionContext']['runId'] = 'another',
      (job) => job['independent']['executionContext']['definitionSha256'] = '0' * 64,
      (job) => job['report']['execution']['contextNonce'] = '7' * 64,
      (job) => job['independent']['execution']['cleanupVerified'] = false,
      (job) => job['report']['deploymentAuthorized'] = true,
      (job) => job['independent'].remove('executionContext'),
      (job) => job['independent'] = inventoried()['independent'],
      (job) {
        job['report'].remove('languageInventory');
        job['independent'].remove('languageInventory');
      },
    ]) {
      final job = bound();
      mutate(job);
      expect(() => ReviewedEvidence.parse(job), throwsFormatException);
    }
  });


  test(
    'older reports omit the inventory and normalized exports retain no guest fields',
    () {
      expect(
        ReviewedEvidence.parse(
          verified(),
        ).summary.containsKey('languageInventory'),
        isFalse,
      );
      final job = inventoried();
      job['report']['privatePath'] = '/customer/project';
      final independent = job['independent']['languageInventory'] as Map;
      job['independent']['languageInventory'] = Map.fromEntries(
        independent.entries.toList().reversed,
      );
      final summary = ReviewedEvidence.parse(job).summary;
      expect(summary['languageInventory'], independent);
      job['report']['languageInventory']['languages'][0]['id'] =
          '/customer/project';
      expect(jsonEncode(summary), isNot(contains('/customer/project')));
      expect(jsonEncode(summary), isNot(contains('private output')));
      expect(summary['status'], 'FAILED');
    },
  );

  test('partial, mismatched or anonymous inventories fail closed', () {
    for (final key in ['report', 'independent']) {
      for (final mutate in <void Function(Map)>[
        (r) => r.remove('languageInventory'),
        (r) => r['languageInventory'] = null,
        (r) => r['sourceRevision'].remove('fileCount'),
        (r) => r['sourceRevision']['fileCount'] = 7,
        (r) => r['languageInventory']['inventorySha256'] = 'a' * 64,
        (r) => r['languageInventory']['languages'][0]['id'] = 'dart',
        (r) {
          r['languageInventory']['excluded'] = 0;
          r['languageInventory']['unidentified'] = 2;
        },
      ]) {
        final job = inventoried();
        mutate(job[key]);
        expect(() => ReviewedEvidence.parse(job), throwsFormatException);
      }
    }
  });

  test(
    'even matching inventories must account for the exact reviewed revision without paths',
    () {
      for (final mutate in <void Function(Map)>[
        (v) => v['schemaVersion'] = 2,
        (v) => v['scope'] = 'SEMANTIC_ANALYSIS',
        (v) => v['semanticAnalysis'] = 'COMPLETE',
        (v) => v['revisionSha256'] = 'c' * 64,
        (v) => v['inventorySha256'] = 'bad',
        (v) => v['paths'] = ['private/file.js'],
        (v) => v.remove('unidentified'),
        (v) => v['languages'][1]['path'] = 'private/file.js',
        (v) => v['languages'][1]['id'] = 'private/file.js',
        (v) => v['languages'][1]['id'] = 'unknown',
        (v) => v['languages'][1]['id'] = 'javascript',
        (v) => v['languages'][1]['id'] = 'dart',
        (v) => v['languages'][1]['files'] = 1.5,
        (v) => v['languages'] = null,
        (v) => v['languages'][0] = null,
        (v) => v['excluded'] = 2,
        (v) => v['unidentified'] = 0,
        (v) {
          v['languages'][1]['files'] = 0;
          v['conflicts'] = 2;
        },
        (v) {
          v['excluded'] = -1;
          v['conflicts'] = 3;
        },
      ]) {
        final job = inventoried();
        for (final key in ['report', 'independent']) {
          mutate(job[key]['languageInventory']);
        }
        expect(() => ReviewedEvidence.parse(job), throwsFormatException);
      }
    },
  );

  test(
    'an entirely unidentified inventory respects the snapshot file limit',
    () {
      for (final files in [0, 1, 100000, 100001]) {
        final job = inventoried();
        for (final key in ['report', 'independent']) {
          job[key]['sourceRevision']['fileCount'] = files;
          job[key]['languageInventory'].addAll({
            'fileCount': files,
            'languages': [],
            'conflicts': 0,
            'excluded': 0,
            'unidentified': files,
          });
        }
        if (files == 1 || files == 100000) {
          expect(
            (ReviewedEvidence.parse(job).summary['languageInventory']
                as Map)['fileCount'],
            files,
          );
        } else {
          expect(() => ReviewedEvidence.parse(job), throwsFormatException);
        }
      }
    },
  );

  testWidgets(
    'all registered IDs and labels appear with their file counts on a narrow screen',
    (tester) async {
      final catalog = Process.runSync('node', [
        '--input-type=module',
        '-e',
        "import {listLanguageCatalog} from './src/language-intelligence.js'; console.log(JSON.stringify(listLanguageCatalog()));",
      ], workingDirectory: '../backend');
      expect(catalog.exitCode, 0, reason: catalog.stderr.toString());
      final rows = jsonDecode(catalog.stdout as String) as List;
      expect(rows, hasLength(47));
      rows.sort((a, b) => (a['id'] as String).compareTo(b['id']));
      final job = inventoried();
      for (final key in ['report', 'independent']) {
        job[key]['sourceRevision']['fileCount'] = rows.length + 3;
        job[key]['languageInventory'].addAll({
          'fileCount': rows.length + 3,
          'languages': [
            for (final row in rows) {'id': row['id'], 'files': 1},
          ],
        });
      }
      await tester.binding.setSurfaceSize(const Size(320, 640));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: EvidencePanel(evidence: ReviewedEvidence.parse(job)),
            ),
          ),
        ),
      );
      await tester.tap(find.byType(ExpansionTile));
      await tester.pumpAndSettle();
      expect(find.text('Source languages · 50 files'), findsOneWidget);
      expect(
        find.text(
          'File identification only. Semantic analysis was not performed.',
        ),
        findsOneWidget,
      );
      for (final row in rows) {
        expect(find.text("${row['label']} · 1"), findsOneWidget);
      }
      expect(
        find.text('1 conflicting · 1 unidentified · 1 excluded'),
        findsOneWidget,
      );
      final text = tester
          .widget<SelectableText>(find.byType(SelectableText))
          .data!;
      expect(
        jsonDecode(text)['languageInventory'],
        job['report']['languageInventory'],
      );
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets(
    'a changed reviewer inventory removes previously displayed evidence',
    (tester) async {
      final job = inventoried();
      Future<Object?> request(
        String path, {
        Map<String, String>? body,
        int expectedStatus = 200,
      }) async => job;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(child: ReviewedJobs(request: request)),
          ),
        ),
      );
      await tester.enterText(find.byType(TextField).last, id);
      await tester.tap(find.text('Refresh job'));
      await tester.pumpAndSettle();
      expect(find.byType(EvidencePanel), findsOneWidget);
      job['independent']['languageInventory']['inventorySha256'] = 'a' * 64;
      await tester.tap(find.text('Refresh job'));
      await tester.pumpAndSettle();
      expect(find.byType(EvidencePanel), findsNothing);
      expect(
        find.textContaining('Independently observed result'),
        findsNothing,
      );
      expect(
        find.text('Job unavailable or unauthorized. Refresh to retry.'),
        findsOneWidget,
      );
    },
  );
}
