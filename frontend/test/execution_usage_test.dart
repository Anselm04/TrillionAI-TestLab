import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:trillionai_testlab/execution_usage.dart';

void main() {
  testWidgets('execution usage shows authorized balances and clears a stale report on denial', (tester) async {
    var granted = true;
    Future<Object?> request(String path, {Map<String, String>? body, int expectedStatus = 200}) async {
      expect(path, '/execution-usage');
      expect(body, isNull);
      if (!granted) throw StateError('Revoked');
      return {
        'unit': 'VM_MILLISECOND', 'active': true, 'available': 300000,
        'balance': 480000, 'held': 180000, 'spent': 20000, 'spendLimit': 500000,
      };
    }
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: ExecutionUsage(request: request))));
    await tester.tap(find.text('Refresh execution usage'));
    await tester.pump();
    expect(find.text('Entitlement active'), findsOneWidget);
    expect(find.text('Reserved: 180000 VM milliseconds'), findsOneWidget);
    granted = false;
    await tester.tap(find.text('Refresh execution usage'));
    await tester.pump();
    expect(find.text('Execution usage is unavailable for this account.'), findsOneWidget);
    expect(find.text('Reserved: 180000 VM milliseconds'), findsNothing);
  });

  testWidgets('execution history uses an authorized cursor and clears old entries on denial', (tester) async {
    const jobId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    var deny = false;
    final calls = <String>[];
    Future<Object?> request(String path, {Map<String, String>? body, int expectedStatus = 200}) async {
      calls.add(path);
      expect(body, isNull);
      if (deny) throw StateError('Revoked');
      return {
        'unit': 'VM_MILLISECOND', 'active': true, 'available': 300000,
        'balance': 480000, 'held': 180000, 'spent': 20000, 'spendLimit': 500000,
        'nextBefore': jobId,
        'latestExecutions': [
          {'jobId': jobId, 'state': 'RECONCILIATION', 'reserved': 180000, 'consumed': 0, 'refunded': 0},
        ],
      };
    }
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: ExecutionUsage(request: request))));
    await tester.tap(find.text('Refresh execution usage'));
    await tester.pump();
    expect(find.text('Awaiting reconciliation'), findsOneWidget);
    deny = true;
    await tester.tap(find.text('Older executions'));
    await tester.pump();
    expect(calls, ['/execution-usage', '/execution-usage/before/$jobId']);
    expect(find.text('Execution usage is unavailable for this account.'), findsOneWidget);
    expect(find.text('Awaiting reconciliation'), findsNothing);
  });
}
