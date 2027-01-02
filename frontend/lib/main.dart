import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
import 'package:supabase_flutter/supabase_flutter.dart';
import 'package:trillionai_identity/trillionai_identity.dart';
import 'identity_gate.dart';
import 'reviewed_jobs.dart';
import 'mobile_queue.dart';
import 'execution_usage.dart';
import 'account_deletion.dart';
import 'formal_results.dart';
import 'language_strategy.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  if (!const bool.fromEnvironment('TESTLAB_IDENTITY_ENABLED')) {
    runApp(const TestLabApp());
    return;
  }
  try {
    const origin = String.fromEnvironment('TESTLAB_IDENTITY_ORIGIN');
    const key = String.fromEnvironment('TESTLAB_IDENTITY_PUBLISHABLE_KEY');
    const api = String.fromEnvironment('TESTLAB_API_ORIGIN');
    const verification = String.fromEnvironment('TESTLAB_VERIFICATION_URL');
    const recovery = String.fromEnvironment('TESTLAB_RECOVERY_URL');
    final authority = Uri.parse(origin);
    if (authority.scheme != 'https' || authority.userInfo.isNotEmpty ||
        authority.hasQuery || authority.hasFragment ||
        authority.host.isEmpty || (authority.path.isNotEmpty && authority.path != '/') ||
        key.isEmpty || apiUri(api, '/health').scheme != 'https') {
      throw const FormatException('Invalid account configuration');
    }
    final callbacks = AuthCallbacks(verificationUrl: verification, recoveryUrl: recovery);
    await Supabase.initialize(url: origin, publishableKey: key,
      authOptions: await identityFlutterAuthOptions(origin));
    final auth = IdentityAuth(supabase: Supabase.instance.client,
      verificationUrl: callbacks.verificationUrl, recoveryUrl: callbacks.recoveryUrl);
    runApp(MaterialApp(title: 'TrillionAI TestLab',
      theme: ThemeData(useMaterial3: true, colorSchemeSeed: Colors.indigo),
      home: IdentityGate(auth: EmbeddedIdentityClient(auth), builder: (context, identity) => TestLabHome(
        apiOrigin: api,
        accessToken: () => identity.session?.accessToken ?? '',
        onSignOut: identity.signOut))));
  } catch (_) {
    runApp(const MaterialApp(home: Scaffold(body: Center(child:
      Text('Account access is not configured. Contact the operator.')))));
  }
}

// A bounded response is a transport guard, not evidence validation.
// Discard a partial body rather than handing malformed JSON to a widget.
Future<http.Response> boundedApiResponse(Future<http.StreamedResponse> pending,
    {required Duration budget,int maxBytes=4*1024*1024}) async {
  final clock=Stopwatch()..start();
  Duration remaining() {
    final left=budget-clock.elapsed;
    if(left<=Duration.zero)throw TimeoutException('API response deadline');
    return left;
  }
  final response=await pending.timeout(remaining());
  if(response.contentLength!=null&&response.contentLength!>maxBytes){
    final subscription=response.stream.listen((_){});
    try {await subscription.cancel().timeout(const Duration(seconds:1));} catch (_) {}
    throw const FormatException('API response budget');
  }
  final iterator=StreamIterator<List<int>>(response.stream);
  final result=BytesBuilder(copy:false);
  try {
    while(await iterator.moveNext().timeout(remaining())){
      final chunk=iterator.current;
      if(chunk.length>maxBytes-result.length)throw const FormatException('API response budget');
      result.add(chunk);
    }
    return http.Response.bytes(result.takeBytes(),response.statusCode,
        headers:response.headers,request:response.request,reasonPhrase:response.reasonPhrase,
        isRedirect:response.isRedirect,persistentConnection:response.persistentConnection);
  } finally {
    try {await iterator.cancel().timeout(const Duration(seconds:1));} catch (_) {}
  }
}

class TestLabApp extends StatelessWidget {
  const TestLabApp({super.key});
  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'TrillionAI TestLab',
    theme: ThemeData(useMaterial3: true, colorSchemeSeed: Colors.indigo),
    home: const TestLabHome(),
  );
}

Uri apiUri(String endpoint, String path) {
  final uri = Uri.parse(endpoint.trim());
  if (!uri.hasAuthority || uri.userInfo.isNotEmpty || uri.hasQuery ||
      uri.hasFragment || (uri.path.isNotEmpty && uri.path != '/') ||
      !(uri.scheme == 'https' || (uri.scheme == 'http' &&
      ['127.0.0.1', 'localhost', '::1'].contains(uri.host)))) {
    throw const FormatException('Use a secure API origin or local loopback');
  }
  return uri.replace(path: path);
}

class FarmSnapshot {
  const FarmSnapshot(this.status, this.devices);
  final String status;
  final List<Map<String, dynamic>> devices;
  factory FarmSnapshot.parse(Object? data) {
    if (data is! Map<String, dynamic> || data['status'] is! String ||
        data['devices'] is! List) {
      throw const FormatException('Invalid inventory');
    }
    final devices = <Map<String, dynamic>>[];
    for (final item in data['devices'] as List) {
      if (item is! Map<String, dynamic> || item['id'] is! String ||
          item['available'] is! bool) {
        throw const FormatException('Invalid device');
      }
      devices.add(item);
    }
    return FarmSnapshot(data['status'] as String, devices);
  }
  int get available => devices.where((d) => d['available'] == true).length;
  int get quarantined => devices.where((d) =>
      (d['leaseState'] ?? d['state']) == 'QUARANTINED').length;
}

class CapabilitySnapshot {
  const CapabilitySnapshot(this.domains, {this.supportsSessionRevocation = false, this.supportsAccountDeletionRequests = false, this.supportsFormalResults = false, this.supportsManagedMobileJobs = false, this.supportsDirectNodeRuns});
  final List<Map<String, dynamic>> domains;
  final bool supportsSessionRevocation;
  final bool supportsAccountDeletionRequests;
  final bool supportsFormalResults;
  final bool supportsManagedMobileJobs;
  final bool? supportsDirectNodeRuns;
  factory CapabilitySnapshot.parse(Object? data) {
    if (data is! Map<String, dynamic> || data['schemaVersion'] != 1 ||
        data['scope'] != 'DECLARED_LOCAL_RUNNER' ||
        data['productionReady'] != false || data['domains'] is! List) {
      throw const FormatException('Invalid capability catalog');
    }
    final domains = <Map<String, dynamic>>[];
    final ids = <String>{};
    for (final item in data['domains'] as List) {
      if (item is! Map<String, dynamic> || item['id'] is! String ||
          item['label'] is! String || item['runStatus'] != 'NOT_EXECUTED' ||
          !['PARTIAL', 'NOT_IMPLEMENTED'].contains(item['implementationStatus']) ||
          !ids.add(item['id'] as String)) {
        throw const FormatException('Invalid capability domain');
      }
      domains.add(Map<String, dynamic>.unmodifiable(item));
    }
    if (domains.isEmpty) throw const FormatException('Empty capability catalog');
    return CapabilitySnapshot(List<Map<String, dynamic>>.unmodifiable(domains),
      supportsSessionRevocation: data['supportsSessionRevocation'] == true,
      supportsAccountDeletionRequests: data['supportsAccountDeletionRequests'] == true,
      supportsFormalResults: data['supportsFormalResults'] == true,
      supportsDirectNodeRuns: data['supportsDirectNodeRuns'] is bool ? data['supportsDirectNodeRuns'] as bool : null,
      supportsManagedMobileJobs: data['schemaVersion'] is int && data['supportsManagedMobileJobs'] == true &&
          (!data.containsKey('deploymentAuthorized') || data['deploymentAuthorized'] == false));
  }
  int get partial => domains.where((d) => d['implementationStatus'] == 'PARTIAL').length;
}

String reportPath(String value) {
  final id = value.trim();
  if (!RegExp(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$').hasMatch(id)) {
    throw const FormatException('Invalid report ID');
  }
  return '/runs/$id';
}

class RunReportSnapshot {
  const RunReportSnapshot(this.data);
  final Map<String, dynamic> data;
  factory RunReportSnapshot.parse(Object? value, {String? expectedId}) {
    if (value is! Map<String, dynamic> || value['schemaVersion'] != 1 ||
        value['id'] is! String || value['project'] is! String ||
        value['productionReady'] != false ||
        !['PASSED', 'FAILED', 'TIMEOUT', 'INFRASTRUCTURE_ERROR', 'NOT_EXECUTED', 'INCONCLUSIVE'].contains(value['status']) ||
        value['observations'] is! List) {
      throw const FormatException('Invalid run report');
    }
    final id = value['id'] as String;
    if (reportPath(id) != '/runs/$id' || (expectedId != null && id != expectedId)) {
      throw const FormatException('Report ID mismatch');
    }
    final observations = value['observations'] as List;
    if (observations.length != 1 || observations.first is! Map<String, dynamic> ||
        (observations.first as Map<String, dynamic>)['status'] != value['status']) {
      throw const FormatException('Inconsistent local runner result');
    }
    final integrity = value['integrity'];
    if (integrity is! Map<String, dynamic> ||
        integrity['algorithm'] != 'sha256' ||
        integrity['assertion'] != 'checksum-only-not-signed' ||
        integrity['digest'] is! String ||
        !RegExp(r'^[a-f0-9]{64}$').hasMatch(integrity['digest'] as String)) {
      throw const FormatException('Missing report integrity metadata');
    }
    return RunReportSnapshot(Map<String, dynamic>.unmodifiable(value));
  }
  String get id => data['id'] as String;
  String get status => data['status'] as String;
  String get revisionLabel {
    final revision = data['sourceRevision'];
    if (revision is Map<String, dynamic> && revision['status'] == 'UNKNOWN') {
      return 'Unknown (mutable workspace)';
    }
    if (revision is Map<String, dynamic> && revision['status'] == 'SNAPSHOT_VERIFIED' &&
        revision['sha'] is String && RegExp(r'^[a-f0-9]{64}$').hasMatch(revision['sha'] as String)) {
      return revision['sha'] as String;
    }
    return 'Not established by this local runner';
  }
}

String comparisonPath(String before, String after) {
  final a = before.trim(), b = after.trim();
  reportPath(a);
  reportPath(b);
  if (a == b) throw const FormatException('Choose two different report IDs');
  return '/runs/compare/$a/$b';
}

class ReportComparison {
  const ReportComparison(this.project, this.status, this.beforeStatus, this.afterStatus);
  final String project, status, beforeStatus, afterStatus;

  factory ReportComparison.parse(Object? value, {required String beforeId, required String afterId}) {
    comparisonPath(beforeId, afterId);
    if (value is! Map<String, dynamic> || value['schemaVersion'] != 1 ||
        value['profile'] != 'node-built-in-tests' || value['project'] is! String ||
        value['productionReady'] != false || value['productCertified'] != false ||
        value['revisionComparison'] != 'NOT_ESTABLISHED' || value['environmentEquivalenceVerified'] != false ||
        !['OBSERVATIONS_MATCH', 'OBSERVATIONS_DIFFER', 'CONTEXT_DIFFERS'].contains(value['status'])) {
      throw const FormatException('Invalid report comparison');
    }
    Map<String, dynamic> outcome(Object? item, String id) {
      if (item is! Map<String, dynamic> || item['id'] != id ||
          !['PASSED', 'FAILED', 'TIMEOUT', 'INFRASTRUCTURE_ERROR', 'NOT_EXECUTED', 'INCONCLUSIVE'].contains(item['status']) ||
          (item['exitCode'] != null && item['exitCode'] is! int) ||
          item['integrityDigest'] is! String || !RegExp(r'^[a-f0-9]{64}$').hasMatch(item['integrityDigest'] as String)) {
        throw const FormatException('Invalid comparison outcome');
      }
      return item;
    }
    final a = outcome(value['before'], beforeId), b = outcome(value['after'], afterId);
    final matches = a['status'] == b['status'] && a['exitCode'] == b['exitCode'];
    if (value['status'] != 'CONTEXT_DIFFERS' && (value['status'] == 'OBSERVATIONS_MATCH') != matches) {
      throw const FormatException('Inconsistent comparison outcome');
    }
    return ReportComparison(value['project'] as String, value['status'] as String, a['status'] as String, b['status'] as String);
  }
}

class QualificationTemplate {
  const QualificationTemplate(this.requirements);
  final List<Map<String, dynamic>> requirements;
  factory QualificationTemplate.parse(Object? value) {
    if (value is! Map<String, dynamic> || value['schemaVersion'] != 1 ||
        value['product'] != 'AppForge' || value['version'] != 1 ||
        value['scope'] != 'INITIAL_FUNCTIONAL_JOURNEY' ||
        value['productionReady'] != false || value['deploymentAuthorized'] != false ||
        value['requirements'] is! List) {
      throw const FormatException('Invalid qualification template');
    }
    final rows = value['requirements'] as List;
    final expected = {for (var i = 1; i <= 19; i++) 'AF-${i.toString().padLeft(3, '0')}'};
    final requirements = <Map<String, dynamic>>[];
    for (final row in rows) {
      if (row is! Map<String, dynamic> || row['id'] is! String ||
          !expected.remove(row['id']) || row['title'] is! String ||
          (row['title'] as String).trim().isEmpty || row['status'] != 'NOT_EXECUTED') {
        throw const FormatException('Invalid qualification requirement');
      }
      requirements.add(Map<String, dynamic>.unmodifiable(row));
    }
    if (expected.isNotEmpty) throw const FormatException('Incomplete qualification template');
    return QualificationTemplate(List<Map<String, dynamic>>.unmodifiable(requirements));
  }
}

// The key for a queue is an opaque object. Credentials never become widget
// keys, and a pending request cannot migrate to a different sign-in.
class _MobileAccess {
  const _MobileAccess(this.origin, this.bearer);
  final String origin;
  final String bearer;
}

class TestLabHome extends StatefulWidget {
  const TestLabHome({super.key, this.httpClient, this.accessToken, this.apiOrigin, this.onSignOut});
  final http.Client? httpClient;
  final String Function()? accessToken;
  final String? apiOrigin;
  final Future<void> Function()? onSignOut;
  @override
  State<TestLabHome> createState() => _TestLabHomeState();
}

class _TestLabHomeState extends State<TestLabHome> {
  final endpoint = TextEditingController(text: 'http://127.0.0.1:8787');
  final token = TextEditingController();
  final project = TextEditingController(text: 'node-sample');
  final reportId = TextEditingController();
  final beforeId = TextEditingController();
  final afterId = TextEditingController();
  late final client = widget.httpClient ?? http.Client();
  bool running = false;
  String result = 'No test runs yet';
  RunReportSnapshot? runReport;
  String filter = 'all';
  FarmSnapshot? farm;
  DateTime? observedAt;
  String? farmError;
  CapabilitySnapshot? capabilities;
  String? capabilityError;
  ReportComparison? comparison;
  String? comparisonError;
  QualificationTemplate? qualification;
  String? qualificationError;
  String? sessionRevocationStatus;
  int localScope = 0;
  _MobileAccess? _mobileAccess;
  Completer<void>? _checkingMobile;

  bool _sameAccess(_MobileAccess access) =>
      mounted && identical(access, _mobileAccess) &&
      access.origin == endpoint.text && access.origin == widget.apiOrigin &&
      access.bearer == widget.accessToken?.call();

  void _forgetMobile(_MobileAccess? access, {bool denied = false}) {
    if (mounted && access != null && identical(access, _mobileAccess)) {
      setState(() {
        _mobileAccess = null;
        if (denied) capabilityError = 'Mobile access is unconfirmed. Refresh capabilities to check access.';
      });
    }
  }

  @override
  void didUpdateWidget(TestLabHome oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.apiOrigin != oldWidget.apiOrigin) {
      endpoint.text = widget.apiOrigin ?? 'http://127.0.0.1:8787';
    }
    final access = _mobileAccess;
    if (access != null && !_sameAccess(access)) _mobileAccess = null;
  }

  void changeLocalScope({bool originChanged = false}) {
    if (widget.accessToken != null) return;
    setState(() {
      localScope++;
      if (originChanged) token.clear();
      runReport = null;
      comparison = null;
      farm = null;
      observedAt = null;
      capabilities = null;
      qualification = null;
      reportId.clear();
      beforeId.clear();
      afterId.clear();
      result = 'No test runs yet';
      comparisonError = capabilityError = qualificationError = farmError = null;
    });
  }

  @override
  void initState() {
    super.initState();
    if (widget.apiOrigin != null) endpoint.text = widget.apiOrigin!;
  }

  Future<Object?> request(String path, {Map<String, String>? body, int expectedStatus = 200, _MobileAccess? mobile}) async {
    final originAtRequest=endpoint.text, bearerAtRequest=mobile?.bearer??widget.accessToken?.call()??token.text.trim();
    final uri = apiUri(originAtRequest, path);
    final access = _mobileAccess;
    final managed = path == '/managed-mobile-jobs' || path.startsWith('/managed-mobile-jobs/');
    final operator = path == '/mobile-jobs' || path.startsWith('/mobile-jobs/');
    if (mobile != null && _sameAccess(mobile) && capabilities == null) {
      // A poll may come due while access is being revalidated. Never send
      // it with stale authority or destroy an unconfirmed submission.
      await _checkingMobile?.future;
      if (capabilities == null) throw StateError('Awaiting mobile access');
    }
    if ((operator && widget.accessToken != null) || managed != (mobile != null) ||
        (mobile != null && (!_sameAccess(mobile) || capabilities?.supportsManagedMobileJobs != true))) {
      _forgetMobile(mobile);
      throw StateError('Mobile job access unavailable');
    }
    final req = http.Request(body == null ? 'GET' : 'POST', uri)
      ..followRedirects = false
      ..headers['Authorization'] = 'Bearer $bearerAtRequest';
    if (body != null) {
      req.headers['Content-Type'] = 'application/json';
      req.body = jsonEncode(body);
    }
    final http.Response response;
    try {
      response = await boundedApiResponse(client.send(req),budget:Duration(seconds:body==null?30:180));
    } finally {
      if (mobile != null && !_sameAccess(mobile)) _forgetMobile(mobile);
    }
    if(!mounted||endpoint.text!=originAtRequest||(mobile?.bearer??widget.accessToken?.call()??token.text.trim())!=bearerAtRequest)throw StateError('Access scope changed');
    if ((mobile != null && !_sameAccess(mobile)) || response.statusCode == 401 ||
        (path == '/capabilities' && const {403, 404}.contains(response.statusCode)) ||
        (mobile != null && const {403, 404, 409}.contains(response.statusCode))) {
      _forgetMobile(access, denied: mobile != null);
      throw StateError('Access unavailable');
    }
    if (managed && response.statusCode == 429) {
      final result = jsonDecode(response.body);
      if (result is Map && result.length == 1) {
        if (result['error'] == 'REQUEST_LIMIT') {
          throw MobileQueueLimit.requests(response.headers['retry-after']);
        }
        if (path == '/managed-mobile-jobs' && body != null) {
          if (result['error'] == 'MOBILE_TENANT_LIMIT') throw const MobileQueueLimit.tenant();
          if (result['error'] == 'MOBILE_QUEUE_FULL') throw const MobileQueueLimit.full();
        }
      }
    }
    if (response.statusCode != expectedStatus) {
      throw StateError('API request rejected');
    }
    return jsonDecode(response.body);
  }

  bool get canDirectNodeRun => capabilities?.supportsDirectNodeRuns ?? (widget.accessToken == null);

  Future<void> runTests() async {
    if (running || !canDirectNodeRun) return;
    setState(() { running = true; runReport = null; result = 'Executing tests...'; });
    try {
      final data = await request('/runs', body: {'project': project.text.trim()});
      final snapshot = RunReportSnapshot.parse(data);
      if (mounted) setState(() {
        runReport = snapshot;
        reportId.text = snapshot.id;
        result = const JsonEncoder.withIndent('  ').convert(snapshot.data);
      });
    } catch (_) {
      if (mounted) setState(() => result = 'Test request failed.');
    } finally {
      if (mounted) setState(() => running = false);
    }
  }

  Future<void> retrieveReport() async {
    if (running) return;
    final requestedId = reportId.text.trim();
    setState(() { running = true; runReport = null; result = 'Retrieving saved report...'; });
    try {
      final snapshot = RunReportSnapshot.parse(
          await request(reportPath(requestedId)), expectedId: requestedId);
      if (mounted) setState(() {
        runReport = snapshot;
        result = const JsonEncoder.withIndent('  ').convert(snapshot.data);
      });
    } catch (_) {
      if (mounted) setState(() => result = 'Saved report unavailable or invalid.');
    } finally {
      if (mounted) setState(() => running = false);
    }
  }

  Future<void> inspectFarm() async {
    if (running) return;
    setState(() { running = true; farm = null; observedAt = null; farmError = null; });
    try {
      final snapshot = FarmSnapshot.parse(await request('/device-farm'));
      if (mounted) setState(() { farm = snapshot; observedAt = DateTime.now(); });
    } catch (_) {
      if (mounted) setState(() => farmError = 'Inventory unavailable or unauthorized.');
    } finally {
      if (mounted) setState(() => running = false);
    }
  }

  Future<void> compareReports() async {
    if (running) return;
    final before = beforeId.text.trim(), after = afterId.text.trim();
    setState(() { running = true; comparison = null; comparisonError = null; });
    try {
      final result = ReportComparison.parse(await request(comparisonPath(before, after)), beforeId: before, afterId: after);
      if (mounted) setState(() => comparison = result);
    } catch (_) {
      if (mounted) setState(() => comparisonError = 'Comparison unavailable or incompatible.');
    } finally {
      if (mounted) setState(() => running = false);
    }
  }

  Future<void> inspectCapabilities() async {
    if (running) return;
    final bearer = widget.accessToken?.call();
    final origin = widget.apiOrigin;
    final previous = _mobileAccess;
    final access = previous != null && _sameAccess(previous) ? previous :
        origin != null && bearer != null && bearer.trim().isNotEmpty &&
            Uri.tryParse(origin)?.scheme == 'https'
        ? _MobileAccess(origin, bearer) : null;
    setState(() {
      running = true;
      capabilities = null;
      capabilityError = null;
      _mobileAccess = access;
      _checkingMobile = Completer<void>();
    });
    try {
      final snapshot = CapabilitySnapshot.parse(await request('/capabilities'));
      if (mounted && (access == null || _sameAccess(access))) {
        setState(() {
          capabilities = snapshot;
          if (!snapshot.supportsManagedMobileJobs) _mobileAccess = null;
        });
      }
    } catch (error) {
      if (mounted) setState(() {
        // Transport failures hide the queue but leave same-session retry IDs
        // available for the next successful capability check.
        if (error is FormatException || access == null || !_sameAccess(access)) {
          _mobileAccess = null;
        }
        capabilityError = 'Capability catalog unavailable.';
      });
    } finally {
      _checkingMobile?.complete();
      _checkingMobile = null;
      if (mounted) setState(() => running = false);
    }
  }

  Future<void> inspectQualification() async {
    if (running) return;
    setState(() { running = true; qualification = null; qualificationError = null; });
    try {
      final snapshot = QualificationTemplate.parse(await request('/qualification/templates/appforge'));
      if (mounted) setState(() => qualification = snapshot);
    } catch (_) {
      if (mounted) setState(() => qualificationError = 'Qualification template unavailable or invalid.');
    } finally {
      if (mounted) setState(() => running = false);
    }
  }

  Future<void> revokeSession() async {
    if (running || widget.onSignOut == null) return;
    setState(() { running = true; sessionRevocationStatus = null; _mobileAccess = null; });
    try {
      final response = await request('/identity/session/revoke', body: {});
      if (response is! Map || response['status'] != 'REVOKED') {
        throw const FormatException('Invalid session revocation response');
      }
      if (!mounted) return;
      setState(() => sessionRevocationStatus = 'This TestLab session is revoked.');
      try {
        await widget.onSignOut!();
      } catch (_) {
        if (mounted) setState(() => sessionRevocationStatus = 'TestLab session revoked. Identity sign-out could not be confirmed.');
      }
    } catch (_) {
      if (mounted) setState(() => sessionRevocationStatus = 'TestLab session revocation could not be confirmed.');
    } finally {
      if (mounted) setState(() => running = false);
    }
  }

  @override
  void dispose() {
    if (widget.httpClient == null) client.close();
    endpoint.dispose(); token.dispose(); project.dispose(); reportId.dispose(); beforeId.dispose(); afterId.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final snapshot = farm;
    final mobile = _mobileAccess;
    final visible = snapshot?.devices.where((d) =>
        filter == 'all' || d['platform'] == filter) ?? const <Map<String, dynamic>>[];
    return Scaffold(
      appBar: AppBar(title: const Text('TrillionAI TestLab'), actions: [
        if (widget.onSignOut != null) TextButton(onPressed: () async {
          _forgetMobile(_mobileAccess);
          try { await widget.onSignOut!(); }
          catch (_) { if (context.mounted) ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Sign out could not be confirmed. Try again.'))); }
        }, child: const Text('Sign out')),
      ]),
      body: ListView(padding: const EdgeInsets.all(20), children: [
        if (widget.accessToken == null) ...[
          TextField(controller: endpoint, enabled: !running, onChanged: (_) => changeLocalScope(originChanged: true),
            decoration: const InputDecoration(labelText: 'Backend URL')),
          TextField(controller: token, enabled: !running, obscureText: true, onChanged: (_) => changeLocalScope(),
            decoration: const InputDecoration(labelText: 'API token')),
        ],
        const SizedBox(height: 20),
        Text('Phone farm', style: Theme.of(context).textTheme.headlineSmall),
        OutlinedButton.icon(onPressed: running ? null : inspectFarm, icon: const Icon(Icons.refresh), label: const Text('Refresh inventory')),
        if (running) const LinearProgressIndicator(),
        if (farmError != null) Text(farmError!),
        if (snapshot != null) ...[
          Text('Inventory status: ${snapshot.status}'),
          Text('Observed locally: ${observedAt!.toIso8601String()}'),
          Wrap(spacing: 8, children: [
            Chip(label: Text('Devices: ${snapshot.devices.length}')),
            Chip(label: Text('Available: ${snapshot.available}')),
            Chip(label: Text('Quarantined: ${snapshot.quarantined}')),
          ]),
          DropdownButton<String>(value: filter, items: const [
            DropdownMenuItem(value: 'all', child: Text('All platforms')),
            DropdownMenuItem(value: 'android', child: Text('Android')),
            DropdownMenuItem(value: 'ios', child: Text('iOS')),
          ], onChanged: (v) { if (v != null) setState(() => filter = v); }),
          if (visible.isEmpty) const Text('No matching devices observed.'),
          for (final device in visible)
            Card(child: ListTile(
              leading: Icon(device['available'] == true ? Icons.check_circle_outline : Icons.block),
              title: Text(device['id'] as String),
              subtitle: Text("${device['platform'] ?? 'Unknown'} · Host: ${device['host'] ?? 'local'}\nState: ${device['leaseState'] ?? device['state'] ?? 'UNKNOWN'}\nHardware: ${device['hardwareKind'] ?? 'unverified'}"),
            )),
        ],
        const Divider(height: 32),
        if (widget.accessToken == null) ...[
          OperatorMobileQueue(key: ValueKey('mobile-$localScope'), request: request),
          const Divider(height: 32),
        ],
        Text('Testing capabilities', style: Theme.of(context).textTheme.headlineSmall),
        OutlinedButton.icon(onPressed: running ? null : inspectCapabilities, icon: const Icon(Icons.refresh), label: const Text('Refresh capabilities')),
        const Text('Declared local runner capabilities only; no customer tests have been executed by this view.'),
        if (capabilityError != null) Semantics(liveRegion: true, child: Text(capabilityError!)),
        if (capabilities != null) ...[
          Text('Partial coverage domains: ${capabilities!.partial} / ${capabilities!.domains.length}'),
          for (final domain in capabilities!.domains)
            ListTile(title: Text(domain['label'] as String), subtitle: Text('${domain['implementationStatus']} · NOT_EXECUTED')),
        ],
        if (mobile != null && _sameAccess(mobile))
          Visibility(
            key: ObjectKey(mobile),
            visible: capabilities?.supportsManagedMobileJobs == true,
            maintainState: true,
            child: MobileQueue.managed(
              request: (path, {body, expectedStatus = 200}) =>
                  request(path, body: body, expectedStatus: expectedStatus, mobile: mobile),
            ),
          ),
        if (widget.onSignOut != null && capabilities?.supportsSessionRevocation == true)
          OutlinedButton(onPressed: running ? null : revokeSession, child: const Text('Revoke this TestLab session')),
        if (sessionRevocationStatus != null) Text(sessionRevocationStatus!),
        if (capabilities?.supportsAccountDeletionRequests == true) AccountDeletion(request: request),
        const Divider(height: 32),
        LanguageStrategy(key:ValueKey('language-strategy-$localScope'),request:request,scopeIdentity:()=>endpoint.text+'\u0000'+(widget.accessToken?.call()??token.text.trim())),
        const Divider(height: 32),
        Text('AppForge qualification planning', style: Theme.of(context).textTheme.headlineSmall),
        OutlinedButton.icon(onPressed: running ? null : inspectQualification, icon: const Icon(Icons.checklist), label: const Text('View AppForge qualification scope')),
        if (qualificationError != null) Text(qualificationError!),
        if (qualification != null) ...[
          Text('Requirements planned: ${qualification!.requirements.length}'),
          const Text('No AppForge tests executed by this view.'),
          const Text('Initial functional scope only; the submitted revision and complete coverage remain to be established.'),
          for (final requirement in qualification!.requirements)
            ListTile(title: Text('${requirement['id']} — ${requirement['title']}'), subtitle: const Text('NOT_EXECUTED')),
        ],
        const Divider(height: 32),
        ReviewedJobs(key: ValueKey(localScope), request: request, useCatalog: true),
        if (widget.accessToken != null) ...[
          const Divider(height: 32),
          ExecutionUsage(request: request),
        ],
        if (capabilities?.supportsFormalResults == true) ...[
          const Divider(height: 32),
          FormalResults(request: request),
        ],
        const Divider(height: 32),
        if (canDirectNodeRun) ...[
          TextField(controller: project, enabled: !running, decoration: InputDecoration(
            labelText: widget.accessToken == null ? 'Workspace project directory' : 'Approved project ID')),
          FilledButton.icon(onPressed: running ? null : runTests, icon: const Icon(Icons.science), label: const Text('Run Node.js test suite')),
        ] else
          const Text('Direct Node.js execution is unavailable. Use reviewed execution jobs or refresh capabilities.'),
        const Divider(height: 32),
        Text('Saved test report', style: Theme.of(context).textTheme.headlineSmall),
        TextField(controller: reportId, enabled: !running, decoration: const InputDecoration(labelText: 'Report ID')),
        OutlinedButton.icon(onPressed: running ? null : retrieveReport, icon: const Icon(Icons.receipt_long), label: const Text('Retrieve saved report')),
        if (runReport != null) ...[
          Text('Observed result: ${runReport!.status}'),
          Text('Source revision: ${runReport!.revisionLabel}'),
          const Text('Checksum metadata is not a signature or product certification.'),
        ],
        SelectableText(result),
        const Divider(height: 32),
        Text('Compare saved runs', style: Theme.of(context).textTheme.headlineSmall),
        TextField(controller: beforeId, enabled: !running, decoration: const InputDecoration(labelText: 'Earlier report ID')),
        TextField(controller: afterId, enabled: !running, decoration: const InputDecoration(labelText: 'Later report ID')),
        OutlinedButton.icon(onPressed: running ? null : compareReports, icon: const Icon(Icons.compare_arrows), label: const Text('Compare reports')),
        if (comparisonError != null) Text(comparisonError!),
        if (comparison != null) ...[
          Text('Project: ${comparison!.project}'),
          Text('Comparison: ${comparison!.status}'),
          Text('Earlier result: ${comparison!.beforeStatus}'),
          Text('Later result: ${comparison!.afterStatus}'),
          const Text('Source revision and environment equivalence are not established. A changed outcome does not prove a repair.'),
        ],
        const SizedBox(height: 24),
        const Text('Inventory is observational. This dashboard does not certify readiness or deploy applications.'),
      ]),
    );
  }
}

