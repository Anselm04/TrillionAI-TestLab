import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:trillionai_testlab/reviewed_jobs.dart';

const id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
Map<String, dynamic> queued() => {'runId': id, 'state': 'QUEUED', 'productionReady': false, 'deploymentAuthorized': false};
void main() {
  testWidgets('polling preserves a verified failure and disposal stops polling', (tester) async {
    var calls = 0;
    Future<Object?> request(String path, {Map<String, String>? body, int expectedStatus = 200}) async {
      calls++;
      if (body != null) { expect(expectedStatus, 202); expect(body, {'project': 'approved'}); return queued(); }
      return {...queued(), 'state': 'VERIFIED', 'integrity': true,
        'result': {'observation': {'status': 'FAILED'}},
        'report': {'status': 'FAILED'},
        'review': {'body': {'runId': id, 'decision': 'EVIDENCE_ACCEPTED', 'status': 'FAILED'}}};
    }
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: ReviewedJobs(request: request))));
    await tester.enterText(find.byType(TextField).first, 'approved');
    await tester.tap(find.text('Start reviewed job')); await tester.pump();
    expect(find.text('Job state: QUEUED'), findsOneWidget);
    await tester.pump(const Duration(seconds: 3)); await tester.pump();
    expect(find.text('Independently observed result: FAILED'), findsOneWidget);
    expect(calls, 2);
    await tester.pumpWidget(const SizedBox());await tester.pump(const Duration(seconds: 6));expect(calls, 2);
  });
  testWidgets('cancellation does not claim termination; missing review cannot display verification', (tester) async {
    Future<Object?> request(String path, {Map<String, String>? body, int expectedStatus = 200}) async {
      if (path.endsWith('/cancel')) return {'runId': id, 'status': 'CANCEL_REQUESTED', 'terminationVerified': false};
      return {...queued(), 'state': 'VERIFIED', 'integrity': true};
    }
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: ReviewedJobs(request: request))));
    await tester.enterText(find.byType(TextField).last, id);
    await tester.tap(find.text('Refresh job'));await tester.pump();
    expect(find.text('Job unavailable or unauthorized. Refresh to retry.'), findsOneWidget);
    await tester.tap(find.text('Cancel job'));await tester.pump();
    expect(find.textContaining('Process termination is not confirmed'), findsOneWidget);
    expect(find.textContaining('Independently observed result:'), findsNothing);
  });

  testWidgets('metered retry reuses the request ID after an unconfirmed submit', (tester) async {
    final requestIds = <String>[];
    Future<Object?> request(String path, {Map<String, String>? body, int expectedStatus = 200}) async {
      expect(path, '/execution-jobs');
      expect(body!['project'], 'approved');
      requestIds.add(body['requestId']!);
      if (requestIds.length == 1) throw StateError('Simulated lost response');
      return queued();
    }
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: ReviewedJobs(
      request: request, discoverMetering: () async => true,
    ))));
    await tester.enterText(find.byType(TextField).first, 'approved');
    await tester.tap(find.text('Start reviewed job'));
    await tester.pump();
    expect(find.textContaining('reuses the same request ID'), findsOneWidget);
    await tester.tap(find.text('Start reviewed job'));
    await tester.pump();
    expect(requestIds, hasLength(2));
    expect(requestIds.first, matches(RegExp(r'^[a-f0-9]{32}$')));
    expect(requestIds.last, requestIds.first);
    expect(find.text('Job state: QUEUED'), findsOneWidget);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('interrupted jobs stay blocked until authenticated review appears', (tester) async {
    var reads = 0;
    Future<Object?> request(String path, {Map<String, String>? body, int expectedStatus = 200}) async {
      if (body != null) return queued();
      expect(path, '/execution-jobs/$id');
      if (++reads == 1) {
        return {...queued(), 'state': 'BLOCKED', 'integrity': true,
          'result': {'reason': 'INTERRUPTED_EXECUTION_REQUIRES_REVIEW'}};
      }
      return {...queued(), 'state': 'VERIFIED', 'integrity': true,
        'result': {'observation': {'status': 'FAILED'}},
        'report': {'status': 'FAILED'},
        'review': {'body': {'runId': id, 'decision': 'EVIDENCE_ACCEPTED', 'status': 'FAILED'}}};
    }
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: ReviewedJobs(request: request))));
    await tester.enterText(find.byType(TextField).first, 'approved');
    await tester.tap(find.text('Start reviewed job'));
    await tester.pump();
    await tester.pump(const Duration(seconds: 3));
    await tester.pump();
    expect(find.text('Execution interrupted. Independent recovery review is pending.'), findsOneWidget);
    expect(tester.widget<FilledButton>(find.widgetWithText(FilledButton, 'Start reviewed job')).onPressed, isNull);
    expect(find.textContaining('Independently observed result:'), findsNothing);
    await tester.pump(const Duration(seconds: 3));
    await tester.pump();
    expect(find.text('Independently observed result: FAILED'), findsOneWidget);
    await tester.pump(const Duration(seconds: 6));
    expect(reads, 2);
  });

  testWidgets('blocked-job reconciliation polling is bounded and stops for a changed ID', (tester) async {
    var reads = 0;
    Future<Object?> request(String path, {Map<String, String>? body, int expectedStatus = 200}) async {
      expect(path, '/execution-jobs/$id');
      reads++;
      return {...queued(), 'state': 'BLOCKED', 'integrity': true,
        'result': {'reason': 'CANCEL_REQUESTED'}};
    }
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: ReviewedJobs(request: request))));
    await tester.enterText(find.byType(TextField).last, id);
    await tester.tap(find.text('Refresh job'));
    await tester.pump();
    for (var attempt = 0; attempt < 8; attempt++) {
      await tester.pump(const Duration(seconds: 3));
      await tester.pump();
    }
    expect(reads, 6);
    expect(find.text('Cancellation requested. Independent review is pending.'), findsOneWidget);
    await tester.enterText(find.byType(TextField).last, 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb');
    await tester.pump(const Duration(seconds: 12));
    expect(reads, 6);
    expect(find.text('Refresh to view the selected job.'), findsOneWidget);
  });
}
