import 'dart:async';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:supabase_flutter/supabase_flutter.dart';
import 'package:trillionai_testlab/identity_gate.dart';

class FixtureIdentity implements IdentitySessionClient {
  final events = StreamController<AuthState>.broadcast();
  final pending = Completer<AuthResponse>();
  Session? active;
  @override
  Session? get session => active;
  @override
  Stream<AuthState> get sessionChanges => events.stream;
  @override
  Future<AuthResponse> signIn(String email, String password) => pending.future;
  @override
  dynamic noSuchMethod(Invocation invocation) => throw UnsupportedError('Unexpected account operation');
  void emit(AuthChangeEvent event, Session? value) {
    active = value;
    events.add(AuthState(event, value));
  }
}

void main() {
  testWidgets('late account completion cannot touch disposed form controllers', (tester) async {
    final auth = FixtureIdentity();
    await tester.pumpWidget(MaterialApp(home: IdentityGate(auth: auth, builder: (_, __) => const Text('Private report'))));
    await tester.enterText(find.widgetWithText(TextField, 'Email'), 'fixture@example.com');
    await tester.enterText(find.widgetWithText(TextField, 'Password'), 'fixture-password');
    await tester.tap(find.widgetWithText(FilledButton, 'Sign in'));
    await tester.pump();
    await tester.pumpWidget(const MaterialApp(home: Text('Closed')));
    auth.pending.completeError(const AuthException('provider-private-error'));
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    expect(find.textContaining('provider-private-error'), findsNothing);
    await auth.events.close();
  }, timeout: const Timeout(Duration(seconds: 30)));

  testWidgets('an expired sign-in request cannot overwrite a newer session event', (tester) async {
    final auth = FixtureIdentity();
    await tester.pumpWidget(MaterialApp(home: IdentityGate(auth: auth, builder: (_, __) => const Text('Private report'))));
    await tester.tap(find.widgetWithText(FilledButton, 'Sign in'));
    await tester.pump();
    auth.emit(AuthChangeEvent.signedOut, null);
    await tester.pump();
    auth.pending.completeError(const AuthException('stale failure'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Unable to complete'), findsNothing);
    expect(find.text('Private report'), findsNothing);
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const MaterialApp(home: Text('Closed')));
    await auth.events.close();
  }, timeout: const Timeout(Duration(seconds: 30)));
}
