import 'dart:async';
import 'package:flutter/material.dart';
import 'package:supabase_flutter/supabase_flutter.dart';
import 'package:trillionai_identity/trillionai_identity.dart';

abstract interface class IdentitySessionClient {
  Session? get session;
  Stream<AuthState> get sessionChanges;
  AuthMFAGetAuthenticatorAssuranceLevelResponse get assurance;
  Future<AuthMFAListFactorsResponse> listFactors();
  Future<AuthResponse> signIn(String email, String password);
  Future<AuthResponse> register(String email, String password, String confirmation);
  Future<void> requestRecovery(String email);
  Future<ResendResponse> resendVerification(String email);
  Future<void> completeRecovery(AuthState recovery, String password, String confirmation);
  Future<AuthMFAVerifyResponse> verifyTotp(String factorId, String code);
  Future<void> signOut();
}

/// A presentation seam around the existing component, with no authentication
/// implementation or account storage of its own.
class EmbeddedIdentityClient implements IdentitySessionClient {
  const EmbeddedIdentityClient(this.identity);
  final IdentityAuth identity;
  @override
  Session? get session => identity.session;
  @override
  Stream<AuthState> get sessionChanges => identity.sessionChanges;
  @override
  AuthMFAGetAuthenticatorAssuranceLevelResponse get assurance => identity.assurance;
  @override
  Future<AuthMFAListFactorsResponse> listFactors() => identity.listFactors();
  @override
  Future<AuthResponse> signIn(String email, String password) => identity.signIn(email, password);
  @override
  Future<AuthResponse> register(String email, String password, String confirmation) => identity.register(email, password, confirmation);
  @override
  Future<void> requestRecovery(String email) => identity.requestRecovery(email);
  @override
  Future<ResendResponse> resendVerification(String email) => identity.resendVerification(email);
  @override
  Future<void> completeRecovery(AuthState recovery, String password, String confirmation) => identity.completeRecovery(recovery, password, confirmation);
  @override
  Future<AuthMFAVerifyResponse> verifyTotp(String factorId, String code) => identity.verifyTotp(factorId, code);
  @override
  Future<void> signOut() => identity.signOut();
}

/// Product presentation only. Identity owns account/session operations; the
/// TestLab server independently authenticates and authorizes every request.
class IdentityGate extends StatefulWidget {
  const IdentityGate({super.key, required this.auth, required this.builder});
  final IdentitySessionClient auth;
  final Widget Function(BuildContext, IdentitySessionClient) builder;
  @override
  State<IdentityGate> createState() => _IdentityGateState();
}

class _IdentityGateState extends State<IdentityGate> {
  final email = TextEditingController();
  final password = TextEditingController();
  final confirmation = TextEditingController();
  final code = TextEditingController();
  StreamSubscription<AuthState>? subscription;
  AuthState? recovery;
  Session? session;
  List<Factor> factors = [];
  String? factorId;
  String message = '';
  String mode = 'signin';
  bool busy = false;
  bool checking = false;
  bool mfaRequired = false;
  int generation = 0;

  @override
  void initState() {
    super.initState();
    session = widget.auth.session;
    checking = session != null;
    mfaRequired = session != null;
    subscription = widget.auth.sessionChanges.listen((event) {
      if (!mounted) return;
      setState(() {
        generation++;
        session = event.session;
        busy = false;
        password.clear(); confirmation.clear(); code.clear();
        factors = []; factorId = null;
        if (event.event == AuthChangeEvent.passwordRecovery) {
          recovery = event; mode = 'recovery';
        } else if (session == null || recovery?.session?.user.id != session?.user.id) {
          recovery = null; mode = 'signin';
        }
        checking = session != null && recovery == null;
        mfaRequired = session != null;
      });
      // Supabase auth event callbacks must return before another auth call.
      unawaited(Future<void>(() => inspectAssurance()));
    }, onError: (Object _) {
      if (mounted) setState(() { generation++; session = null; recovery = null; message = 'Session unavailable. Sign in again.'; });
    });
    unawaited(inspectAssurance());
  }

  Future<void> inspectAssurance() async {
    if (session == null || recovery != null) return;
    final current = generation;
    setState(() { checking = true; });
    try {
      final level = widget.auth.assurance;
      final needsMfa = level.nextLevel == AuthenticatorAssuranceLevels.aal2 &&
          level.currentLevel != AuthenticatorAssuranceLevels.aal2;
      final available = needsMfa ? (await widget.auth.listFactors()).totp
          .where((factor) => factor.status == FactorStatus.verified).toList() : <Factor>[];
      if (mounted && current == generation) setState(() {
        mfaRequired = needsMfa; factors = available;
        factorId = available.isNotEmpty ? available.first.id : null;
      });
    } catch (_) {
      if (mounted && current == generation) setState(() { mfaRequired = true; message = 'Session assurance unavailable. Try signing in again.'; });
    } finally {
      if (mounted && current == generation) setState(() { checking = false; });
    }
  }

  Future<void> perform(String action) async {
    if (busy) return;
    final current = generation;
    setState(() { busy = true; message = ''; });
    try {
      switch (action) {
        case 'signin': await widget.auth.signIn(email.text, password.text); break;
        case 'register':
          await widget.auth.register(email.text, password.text, confirmation.text);
          if (mounted && current == generation) setState(() => message = 'Check your email to verify your account.');
          break;
        case 'request':
          await widget.auth.requestRecovery(email.text);
          if (mounted && current == generation) setState(() => message = 'If the account is eligible, a recovery email has been sent.');
          break;
        case 'resend':
          await widget.auth.resendVerification(email.text);
          if (mounted && current == generation) setState(() => message = 'If eligible, verification instructions have been sent.');
          break;
        case 'recovery':
          final event = recovery;
          if (event == null) throw StateError('Recovery session required');
          await widget.auth.completeRecovery(event, password.text, confirmation.text);
          break;
        case 'mfa':
          final selected = factorId;
          if (selected == null) throw StateError('Verified factor required');
          await widget.auth.verifyTotp(selected, code.text);
          await inspectAssurance();
          break;
        case 'signout': await widget.auth.signOut(); break;
      }
    } catch (_) {
      if (mounted && current == generation) setState(() => message = 'Unable to complete this request. Check your details and try again.');
    } finally {
      if (mounted && current == generation) {
        password.clear(); confirmation.clear(); code.clear();
        setState(() { busy = false; });
      }
    }
  }

  @override
  void dispose() {
    unawaited(subscription?.cancel());
    email.dispose(); password.dispose(); confirmation.dispose(); code.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (session != null && recovery == null && !checking && !mfaRequired) {
      return KeyedSubtree(key: ValueKey(generation), child: widget.builder(context, widget.auth));
    }
    final mfa = session != null && recovery == null;
    return Scaffold(
      appBar: AppBar(title: const Text('TrillionAI TestLab')),
      body: Center(child: ConstrainedBox(constraints: const BoxConstraints(maxWidth: 480),
        child: ListView(shrinkWrap: true, padding: const EdgeInsets.all(24), children: [
          if (busy || checking) const LinearProgressIndicator(),
          Text(recovery != null ? 'Reset your password' : mfa ? 'Verify your sign-in' : mode == 'register' ? 'Create your account' : 'Sign in'),
          if (!mfa && recovery == null) TextField(controller: email, enabled: !busy, keyboardType: TextInputType.emailAddress, autofillHints: const [AutofillHints.email], decoration: const InputDecoration(labelText: 'Email')),
          if (!mfa) TextField(controller: password, enabled: !busy, obscureText: true, enableSuggestions: false, autocorrect: false, decoration: const InputDecoration(labelText: 'Password')),
          if (recovery != null || mode == 'register') TextField(controller: confirmation, enabled: !busy, obscureText: true, enableSuggestions: false, autocorrect: false, decoration: const InputDecoration(labelText: 'Confirm password')),
          if (mfa && factors.isNotEmpty) ...[
            DropdownButton<String>(value: factorId, items: factors.map((f) => DropdownMenuItem(value: f.id, child: Text(f.friendlyName ?? 'Authenticator'))).toList(), onChanged: busy ? null : (value) => setState(() { factorId = value; })),
            TextField(controller: code, enabled: !busy, keyboardType: TextInputType.number, decoration: const InputDecoration(labelText: 'Authenticator code')),
            FilledButton(onPressed: busy || checking ? null : () => perform('mfa'), child: const Text('Verify')),
          ],
          if (!mfa) FilledButton(onPressed: busy ? null : () => perform(recovery != null ? 'recovery' : mode), child: Text(recovery != null ? 'Save password and sign out' : mode == 'register' ? 'Register' : 'Sign in')),
          if (!mfa && recovery == null) ...[
            TextButton(onPressed: busy ? null : () => setState(() { mode = mode == 'signin' ? 'register' : 'signin'; message = ''; }), child: Text(mode == 'signin' ? 'Create an account' : 'Already have an account? Sign in')),
            TextButton(onPressed: busy ? null : () => perform('request'), child: const Text('Forgot password')),
            TextButton(onPressed: busy ? null : () => perform('resend'), child: const Text('Resend verification email')),
          ],
          if (session != null) TextButton(onPressed: busy ? null : () => perform('signout'), child: const Text('Sign out')),
          if (message.isNotEmpty) Text(message),
        ]))),
    );
  }
}
