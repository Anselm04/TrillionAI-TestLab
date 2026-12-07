import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:trillionai_testlab/formal_results.dart';

void main() {
  testWidgets('a bounded report retains its model and bound label', (tester) async {
    const runId = '00000000-0000-4000-9000-000000000001';
    Future<Object?> request(String path, {Map<String, String>? body, int expectedStatus = 200}) async {
      expect(path, '/formal-results/$runId');
      expect(body, isNull);
      return {
        'schemaVersion': 1, 'runId': runId, 'revisionSha256': List.filled(64, 'a').join(),
        'modelId': 'approval', 'status': 'BOUNDED_VERIFICATION_PASSED', 'review': 'INDEPENDENTLY_REPRODUCED',
        'bound': {'transitions': 3}, 'requirementIds': ['FV-REQ-01'], 'assumptions': ['Only registered transitions apply.'],
      };
    }
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: FormalResults(request: request))));
    await tester.enterText(find.byType(TextField), runId);
    await tester.tap(find.text('Retrieve formal result'));
    await tester.pump();
    expect(find.text('Bounded verification passed'), findsOneWidget);
    expect(find.text('Transition bound: 3'), findsOneWidget);
    expect(find.text('Requirements: FV-REQ-01'), findsOneWidget);
    expect(find.text('Proven within stated model assumptions'), findsNothing);
  });
}
