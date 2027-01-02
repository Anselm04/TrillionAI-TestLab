import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:trillionai_testlab/language_strategy.dart';
import 'package:trillionai_testlab/language_strategy_model.dart';

const rev = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const other =
    'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
final catalog = {
  'schemaVersion': 1,
  'scope': 'DECLARED_IDENTIFICATION_CATALOG',
  'semanticAnalysis': 'NOT_IMPLEMENTED',
  'productionReady': false,
  'languages': [
    {'id': 'go', 'label': 'Go'},
    {'id': 'java', 'label': 'Java'},
  ],
};
Map<String, Object> plan({String revision = rev, bool executed = false}) => {
  'schemaVersion': 1,
  'languageId': 'go',
  'goal': 'SEMANTIC',
  'revisionSha256': revision,
  'strategySha256': other,
  'status': 'GAPS_REMAIN',
  'executed': executed,
  'customerExecutionAuthorized': false,
  'cacheReuseAuthorized': false,
  'productionReady': false,
  'deploymentAuthorized': false,
  'stages': [
    for (final id in ['LANG-02', 'LANG-05', 'LANG-06', 'LANG-07', 'LANG-08'])
      {
        'requirementId': id,
        'requirementStatus': 'UNASSESSED',
        'disposition': 'IMPLEMENT_OR_AUDIT',
        'scope': 'Unqualified source scope.',
        'profiles': <Object>[],
        'liveToolStatus': 'NOT_CHECKED',
      },
  ],
};
Map<String, Object> coverageFixture({int partial = 1}) => {
  'schemaVersion': 1,
  'scope': 'REGISTERED_LANGUAGE_REQUIREMENT_TRACE',
  'productionReady': false,
  'requirements': [
    for (var i = 1; i <= 50; i++)
      {
        'id': 'LANG-${i.toString().padLeft(2, '0')}',
        'requirement': 'Requirement $i',
      },
  ],
  'languages': [
    {
      'id': 'go',
      'customerRunStatus': 'NOT_EXECUTED',
      'requirements': [
        for (var i = 1; i <= 50; i++)
          {
            'id': 'LANG-${i.toString().padLeft(2, '0')}',
            'status': i == 1 ? 'PARTIALLY_IMPLEMENTED' : 'UNASSESSED',
            'scope': 'Scoped evidence only',
            'evidence': <Object>[],
          },
      ],
    },
  ],
  'summary': {
    'total': 50,
    'applicable': 50,
    'verified': {'numerator': 0, 'denominator': 50},
    'counts': {
      'FULLY_IMPLEMENTED_VERIFIED': 0,
      'PARTIALLY_IMPLEMENTED': partial,
      'NOT_IMPLEMENTED': 0,
      'IMPLEMENTED_UNVERIFIED': 0,
      'UNASSESSED': 49,
      'NOT_APPLICABLE': 0,
      'EXTERNALLY_BLOCKED': 0,
    },
  },
};
void main() {
  test('strict response parser refuses unsafe execution flags and mismatched scope', () {
    expect(parseLanguageChoices(catalog).map((x) => x.id), ['go', 'java']);
    expect(
      LanguageStrategyPlan.parse(
        plan(),
        language: 'go',
        goal: 'SEMANTIC',
        revision: rev,
      ).stages,
      hasLength(5),
    );
    expect(
      () => LanguageStrategyPlan.parse(
        plan(executed: true),
        language: 'go',
        goal: 'SEMANTIC',
        revision: rev,
      ),
      throwsFormatException,
    );
    expect(
      () => LanguageStrategyPlan.parse(
        plan(revision: other),
        language: 'go',
        goal: 'SEMANTIC',
        revision: rev,
      ),
      throwsFormatException,
    );
    final malformed = plan()
      ..['stages'] = [
        {'requirementId': 'LANG-01'},
      ];
    expect(
      () => LanguageStrategyPlan.parse(
        malformed,
        language: 'go',
        goal: 'SEMANTIC',
        revision: rev,
      ),
      throwsFormatException,
    );
  });
  test(
    'coverage counts are independently reconstructed from every requirement',
    () {
      final c = LanguageCoverageSnapshot.parse(coverageFixture(), 'go');
      expect(c.rows, hasLength(50));
      expect(c.partial, 1);
      expect(c.unassessed, 49);
      expect(c.verified, 0);
      expect(
        () =>
            LanguageCoverageSnapshot.parse(coverageFixture(partial: 50), 'go'),
        throwsFormatException,
      );
      expect(
        () => LanguageCoverageSnapshot.parse(coverageFixture(), 'java'),
        throwsFormatException,
      );
    },
  );

  testWidgets(
    'coverage view retrieves exact selected language and preserves non-certification status',
    (tester) async {
      final requests = <String>[];
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: LanguageStrategy(
                scopeIdentity: () => 'scope-coverage',
                request: (path, {body, expectedStatus = 200}) async {
                  requests.add(path);
                  expect(body, isNull);
                  return path == '/languages' ? catalog : coverageFixture();
                },
              ),
            ),
          ),
        ),
      );
      await tester.tap(find.text('Load supported languages'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('View language requirement coverage'));
      await tester.pumpAndSettle();
      expect(requests, ['/languages', '/languages/go/requirements']);
      expect(
        find.text('1 partial · 49 unassessed · 0 verified'),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'operator loads registered languages and sends only the explicit advisory request',
    (tester) async {
      final requests = <String>[];
      Map<String, String>? submitted;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: LanguageStrategy(
                scopeIdentity: () => 'scope-a',
                request: (path, {body, expectedStatus = 200}) async {
                  requests.add(path);
                  submitted = body;
                  return path == '/languages' ? catalog : plan();
                },
              ),
            ),
          ),
        ),
      );
      await tester.tap(find.text('Load supported languages'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Plan verification'));
      await tester.pumpAndSettle();
      expect(requests, ['/languages']);
      expect(
        find.text(
          'Enter an exact 64-character lowercase source revision digest.',
        ),
        findsOneWidget,
      );
      await tester.enterText(
        find.widgetWithText(TextField, 'Source revision SHA-256'),
        rev,
      );
      await tester.tap(find.text('Plan verification'));
      await tester.pumpAndSettle();
      expect(requests, ['/languages', '/languages/verification-strategy']);
      expect(submitted, {
        'languageId': 'go',
        'goal': 'SEMANTIC',
        'revisionSha256': rev,
      });
      expect(find.text('Gaps remain'), findsOneWidget);
      expect(
        find.text(
          'No tests executed, no tool availability confirmed and no production readiness established.',
        ),
        findsOneWidget,
      );
      expect(find.text('LANG-02 · Implement or audit'), findsOneWidget);
    },
  );
  testWidgets(
    'in-flight strategy from an earlier access scope is not displayed',
    (tester) async {
      String scope = 'old';
      final pending = Completer<Object?>();
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: LanguageStrategy(
                scopeIdentity: () => scope,
                request: (path, {body, expectedStatus = 200}) async =>
                    path == '/languages' ? catalog : pending.future,
              ),
            ),
          ),
        ),
      );
      await tester.tap(find.text('Load supported languages'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.widgetWithText(TextField, 'Source revision SHA-256'),
        rev,
      );
      await tester.tap(find.text('Plan verification'));
      await tester.pump();
      scope = 'new';
      pending.complete(plan());
      await tester.pumpAndSettle();
      expect(find.text('Gaps remain'), findsNothing);
      expect(find.text('Selected source revision: $rev'), findsNothing);
    },
  );
}
