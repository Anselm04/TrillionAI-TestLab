import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:trillionai_testlab/account_deletion.dart';

void main() {
  testWidgets('account deletion requires confirmation and lets the caller withdraw a pending request', (tester) async {
    const id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    final requests = <String>[];
    Future<Object?> request(String path, {Map<String, String>? body, int expectedStatus = 200}) async {
      requests.add(path);
      if (path.endsWith('/cancel')) {
        expect(body, isEmpty);
        return {'id': id, 'status': 'CANCELLED'};
      }
      expect(expectedStatus, 202);
      expect(body?['confirmation'], 'REQUEST_TESTLAB_DELETION');
      expect(body?['requestId'], matches(RegExp(r'^[a-f0-9]{32}$')));
      return {'id': id, 'status': 'REQUESTED'};
    }
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: AccountDeletion(request: request))));
    await tester.tap(find.text('Request TestLab data deletion'));
    await tester.pumpAndSettle();
    expect(requests, isEmpty);
    await tester.tap(find.text('Keep account'));
    await tester.pumpAndSettle();
    expect(requests, isEmpty);
    await tester.tap(find.text('Request TestLab data deletion'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Submit deletion request'));
    await tester.pumpAndSettle();
    expect(find.text('Deletion requested. Awaiting review.'), findsOneWidget);
    await tester.tap(find.text('Withdraw deletion request'));
    await tester.pumpAndSettle();
    expect(find.text('Deletion request withdrawn.'), findsOneWidget);
    expect(requests, ['/account/deletion-request', '/account/deletion-request/$id/cancel']);
  });
}
