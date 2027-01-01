import 'dart:async';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:trillionai_testlab/execution_usage.dart';

void main() {
  testWidgets(
    'execution usage shows authorized balances and clears a stale report on denial',
    (tester) async {
      var granted = true;
      Future<Object?> request(
        String path, {
        Map<String, String>? body,
        int expectedStatus = 200,
      }) async {
        expect(path, '/execution-usage');
        expect(body, isNull);
        if (!granted) throw StateError('Revoked');
        return {
          'unit': 'VM_MILLISECOND',
          'active': true,
          'available': 300000,
          'balance': 480000,
          'held': 180000,
          'spent': 20000,
          'spendLimit': 500000,
        };
      }

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(body: ExecutionUsage(request: request)),
        ),
      );
      await tester.tap(find.text('Refresh execution usage'));
      await tester.pump();
      expect(find.text('Entitlement active'), findsOneWidget);
      expect(find.text('Reserved: 180000 VM milliseconds'), findsOneWidget);
      granted = false;
      await tester.tap(find.text('Refresh execution usage'));
      await tester.pump();
      expect(
        find.text('Execution usage is unavailable for this account.'),
        findsOneWidget,
      );
      expect(find.text('Reserved: 180000 VM milliseconds'), findsNothing);
    },
  );

  testWidgets(
    'execution history uses an authorized cursor and clears old entries on denial',
    (tester) async {
      const jobId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
      var deny = false;
      final calls = <String>[];
      Future<Object?> request(
        String path, {
        Map<String, String>? body,
        int expectedStatus = 200,
      }) async {
        calls.add(path);
        expect(body, isNull);
        if (deny) throw StateError('Revoked');
        return {
          'unit': 'VM_MILLISECOND',
          'active': true,
          'available': 300000,
          'balance': 480000,
          'held': 180000,
          'spent': 20000,
          'spendLimit': 500000,
          'nextBefore': jobId,
          'latestExecutions': [
            {
              'jobId': jobId,
              'state': 'RECONCILIATION',
              'reserved': 180000,
              'consumed': 0,
              'refunded': 0,
            },
          ],
        };
      }

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(body: ExecutionUsage(request: request)),
        ),
      );
      await tester.tap(find.text('Refresh execution usage'));
      await tester.pump();
      expect(find.text('Awaiting reconciliation'), findsOneWidget);
      deny = true;
      await tester.tap(find.text('Older executions'));
      await tester.pump();
      expect(calls, ['/execution-usage', '/execution-usage/before/$jobId']);
      expect(
        find.text('Execution usage is unavailable for this account.'),
        findsOneWidget,
      );
      expect(find.text('Awaiting reconciliation'), findsNothing);
    },
  );
  const first = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  const second = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
  const third = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
  const unavailable = 'Execution usage is unavailable for this account.';
  Map<String, dynamic> settled(String job) => {
    'jobId': job,
    'state': 'SETTLED',
    'reserved': 180000,
    'consumed': 12000,
    'refunded': 2000,
  };
  Map<String, dynamic> ledger() => {
    'unit': 'VM_MILLISECOND',
    'active': true,
    'balance': 480000,
    'held': 180000,
    'spent': 20000,
    'spendLimit': 500000,
    'available': 300000,
    'concurrentLimit': 2,
    'expiresAt': 2000000000000,
    'latestExecutions': [settled(first)],
  };
  Widget panel(Future<Object?> Function() load, {bool enlarged = false}) =>
      MaterialApp(
        home: Scaffold(
          body: Builder(
            builder: (context) => MediaQuery(
              data: MediaQuery.of(
                context,
              ).copyWith(textScaler: TextScaler.linear(enlarged ? 2 : 1)),
              child: SingleChildScrollView(
                child: ExecutionUsage(
                  request: (path, {body, expectedStatus = 200}) => load(),
                ),
              ),
            ),
          ),
        ),
      );
  Future<void> refresh(WidgetTester tester, {bool older = false}) async {
    await tester.tap(
      find.text(older ? 'Older executions' : 'Refresh execution usage'),
    );
    await tester.pumpAndSettle();
  }

  testWidgets(
    'contradictory summaries and charges cannot display account data',
    (tester) async {
      final invalid = <void Function(Map<String, dynamic>)>[
        (p) => p['available'] = 300001,
        (p) => p['held'] = 179999,
        (p) => p['spent'] = -1,
        (p) => p['balance'] = 1000000000001,
        (p) => p['expiresAt'] = 0,
        (p) => p['concurrentLimit'] = 101,
        (p) => p['latestExecutions'] = null,
        (p) => p['nextBefore'] = second,
        (p) => p['nextBefore'] = null,
        (p) => p['latestExecutions'].add(settled(first)),
        (p) => p['latestExecutions'].add(settled(second)),
        (p) => p['latestExecutions'][0]['reserved'] = 179999,
        (p) => p['latestExecutions'][0]['refunded'] = 12001,
        (p) => p['latestExecutions'][0]['consumed'] = 12000.5,
        (p) => p['latestExecutions'][0].addAll({'consumed': 0, 'refunded': 0}),
        (p) => p['latestExecutions'][0]['state'] = 'HELD',
        (p) => p['latestExecutions'][0]['state'] = 'RECONCILIATION',
        (p) => p['latestExecutions'][0]['state'] = 'RELEASED',
        (p) => p.addAll({'spendLimit': 0, 'available': 0}),
        (p) => p.addAll({'held': 540000, 'available': 0}),
        (p) => p.addAll({
          'balance': 360000,
          'held': 0,
          'available': 360000,
          'latestExecutions': [
            {...settled(first), 'state': 'HELD', 'consumed': 0, 'refunded': 0},
          ],
        }),
        (p) {
          p.addAll({'spent': 200000, 'available': 120000});
          p['latestExecutions'][0]['consumed'] = 180001;
        },
      ];
      for (final mutate in invalid) {
        final data = ledger();
        mutate(data);
        await tester.pumpWidget(panel(() async => data));
        await refresh(tester);
        expect(find.text(unavailable), findsOneWidget, reason: data.toString());
        expect(find.text('Entitlement active'), findsNothing);
        expect(find.text('Execution history'), findsNothing);
        expect(find.text('Older executions'), findsNothing);
      }
    },
  );

  testWidgets(
    'the spending cap uses gross charges after refunds and may fall below existing commitments',
    (tester) async {
      final data = ledger()..addAll({'spendLimit': 210000, 'available': 10000});
      await tester.pumpWidget(panel(() async => data));
      await refresh(tester);
      expect(find.text('Available: 10000 VM milliseconds'), findsOneWidget);
      expect(
        find.textContaining('Charged: 12000 · Refunded: 2000'),
        findsOneWidget,
      );
      data.addAll({
        'spendLimit': 1,
        'available': 0,
        'active': false,
        'expiresAt': 0,
      });
      await refresh(tester);
      expect(find.text('Entitlement inactive'), findsOneWidget);
      expect(find.text('Available: 0 VM milliseconds'), findsOneWidget);
      expect(find.text('Consumed: 20000 / 1 VM milliseconds'), findsOneWidget);
    },
  );

  testWidgets(
    'older pages reject repeated jobs, stale counters and excess gross charges',
    (tester) async {
      for (final problem in ['repeat', 'stale', 'gross']) {
        var calls = 0;
        await tester.pumpWidget(
          panel(() async {
            final data = ledger();
            calls++;
            if (calls == 1) return data..['nextBefore'] = first;
            if (calls == 2)
              return data..addAll({
                'nextBefore': second,
                'latestExecutions': [
                  {
                    ...settled(second),
                    'state': 'RELEASED',
                    'consumed': 0,
                    'refunded': 0,
                  },
                ],
              });
            if (problem == 'stale')
              data.addAll({'spent': 19000, 'latestExecutions': []});
            if (problem == 'gross') data['latestExecutions'] = [settled(third)];
            return data;
          }),
        );
        await refresh(tester);
        await refresh(tester, older: true);
        expect(find.text('Reservation released'), findsOneWidget);
        await refresh(tester, older: true);
        expect(find.text(unavailable), findsOneWidget);
        expect(find.text('Execution history'), findsNothing);
      }
    },
  );

  testWidgets(
    'changing accounts fences the old response and clears visible credit data',
    (tester) async {
      final waiting = Completer<Object?>();
      await tester.pumpWidget(panel(() => waiting.future));
      await tester.tap(find.text('Refresh execution usage'));
      await tester.pump();
      await tester.pumpWidget(
        panel(() async => ledger()..addAll({'active': false, 'expiresAt': 0})),
      );
      await tester.tap(find.text('Refresh execution usage'));
      await tester.pump();
      expect(find.text('Entitlement inactive'), findsOneWidget);
      waiting.complete(ledger());
      await tester.pumpAndSettle();
      expect(find.text('Entitlement inactive'), findsOneWidget);
      expect(find.text('Entitlement active'), findsNothing);
      await tester.pumpWidget(panel(() async => ledger()));
      expect(find.text('Execution history'), findsNothing);
      expect(find.textContaining('VM milliseconds'), findsNothing);
    },
  );

  testWidgets(
    'execution history wraps at 320 logical pixels with doubled text',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(320, 640));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final data = ledger()..['nextBefore'] = first;
      await tester.pumpWidget(panel(() async => data, enlarged: true));
      await refresh(tester);
      expect(find.text('Settled'), findsOneWidget);
      expect(find.textContaining(first), findsOneWidget);
      final older = find.text('Older executions');
      await tester.ensureVisible(older);
      await tester.pumpAndSettle();
      expect(older.hitTestable(), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets(
    'a complete ledger retains older holds when entitlement limits fall',
    (tester) async {
      // Mirrors the ExecutionCredits.usage projection after a refund, one
      // unreconciled job, a second reservation and entitlement replacement.
      final data = ledger()
        ..addAll({
          'active': false,
          'expiresAt': 0,
          'concurrentLimit': 1,
          'spendLimit': 1,
          'balance': 480000,
          'held': 360000,
          'spent': 12000,
          'available': 0,
          'latestExecutions': [
            {...settled(third), 'state': 'HELD', 'consumed': 0, 'refunded': 0},
            {
              ...settled(second),
              'state': 'RECONCILIATION',
              'consumed': 0,
              'refunded': 0,
            },
            settled(first),
          ],
          'nextBefore': null,
        });
      await tester.pumpWidget(panel(() async => data));
      await refresh(tester);
      expect(find.text('Reserved'), findsOneWidget);
      expect(find.text('Awaiting reconciliation'), findsOneWidget);
      expect(find.text('Settled'), findsOneWidget);
      expect(find.text('Consumed: 12000 / 1 VM milliseconds'), findsOneWidget);
      data['spent'] = 12001;
      await refresh(tester);
      expect(find.text(unavailable), findsOneWidget);
      expect(find.text('Settled'), findsNothing);
    },
  );
}
