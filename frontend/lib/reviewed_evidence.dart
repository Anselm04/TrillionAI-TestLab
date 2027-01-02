import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

final _sha = RegExp(r'^[a-f0-9]{64}$');
final _identifier = RegExp(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$');

// Display names mirror the registered IDs in backend/src/language-intelligence.js.
// A path or arbitrary guest label must never appear as a detected language.
const _languageLabels = {
  'ada': 'Ada',
  'assembly': 'Assembly',
  'c': 'C',
  'clojure': 'Clojure',
  'cobol': 'COBOL',
  'cpp': 'C++',
  'csharp': 'C#',
  'css': 'CSS',
  'dart': 'Dart',
  'dockerfile': 'Dockerfile',
  'elixir': 'Elixir',
  'erlang': 'Erlang',
  'fortran': 'Fortran',
  'fsharp': 'F#',
  'go': 'Go',
  'graphql': 'GraphQL',
  'haskell': 'Haskell',
  'html': 'HTML',
  'java': 'Java',
  'javascript': 'JavaScript',
  'julia': 'Julia',
  'kotlin': 'Kotlin',
  'lua': 'Lua',
  'matlab': 'MATLAB',
  'objective-c': 'Objective-C',
  'ocaml': 'OCaml',
  'php': 'PHP',
  'powershell': 'PowerShell',
  'protobuf': 'Protocol Buffers',
  'python': 'Python',
  'r': 'R',
  'ruby': 'Ruby',
  'rust': 'Rust',
  'scala': 'Scala',
  'shell': 'Shell',
  'solidity': 'Solidity',
  'sql': 'SQL',
  'swift': 'Swift',
  'systemverilog': 'SystemVerilog',
  'terraform': 'Terraform',
  'typescript': 'TypeScript',
  'verilog': 'Verilog',
  'vhdl': 'VHDL',
  'vyper': 'Vyper',
  'webassembly': 'WebAssembly',
  'yaml': 'YAML',
  'zig': 'Zig',
};

Map<String, Object>? _inventory(Map run, String revision) {
  if (!run.containsKey('languageInventory')) return null;
  Never invalid() =>
      throw const FormatException('Inconsistent language inventory');
  Map exact(Object? raw, Set<String> keys) {
    if (raw is! Map ||
        raw.length != keys.length ||
        !keys.every(raw.containsKey))
      invalid();
    return raw;
  }

  final data = exact(run['languageInventory'], const {
    'schemaVersion',
    'scope',
    'revisionSha256',
    'inventorySha256',
    'fileCount',
    'languages',
    'conflicts',
    'unidentified',
    'excluded',
    'semanticAnalysis',
  });
  final fileCount = data['fileCount'];
  final sourceFiles = run['sourceRevision']['fileCount'];
  final digest = data['inventorySha256'];
  final rows = data['languages'];
  if (data['schemaVersion'] is! int ||
      data['schemaVersion'] != 1 ||
      data['scope'] != 'SOURCE_IDENTIFICATION_ONLY' ||
      data['semanticAnalysis'] != 'NOT_PERFORMED' ||
      data['revisionSha256'] != revision ||
      digest is! String ||
      !_sha.hasMatch(digest) ||
      fileCount is! int ||
      fileCount < 1 ||
      fileCount > 100000 ||
      sourceFiles is! int ||
      fileCount != sourceFiles ||
      rows is! List ||
      rows.length > _languageLabels.length)
    invalid();
  var remaining = fileCount;
  int account(Object? value, {int minimum = 0}) {
    if (value is! int || value < minimum || value > remaining) invalid();
    remaining -= value;
    return value;
  }

  final languages = <Map<String, Object>>[];
  var previous = '';
  for (final row in rows) {
    final item = exact(row, const {'id', 'files'});
    final id = item['id'];
    if (id is! String ||
        !_languageLabels.containsKey(id) ||
        id.compareTo(previous) <= 0)
      invalid();
    previous = id;
    languages.add({'id': id, 'files': account(item['files'], minimum: 1)});
  }
  final normalized = <String, Object>{
    'schemaVersion': 1,
    'scope': 'SOURCE_IDENTIFICATION_ONLY',
    'revisionSha256': revision,
    'inventorySha256': digest,
    'fileCount': fileCount,
    'languages': languages,
    'conflicts': account(data['conflicts']),
    'unidentified': account(data['unidentified']),
    'excluded': account(data['excluded']),
    'semanticAnalysis': 'NOT_PERFORMED',
  };
  if (remaining != 0) invalid();
  return normalized;
}

/// API authenticates the signatures. Check the returned bindings before
/// displaying anything, and export only the declared fields, never raw logs.
class ReviewedEvidence {
  const ReviewedEvidence._(this.summary);
  final Map<String, Object> summary;

  factory ReviewedEvidence.parse(Map job) {
    if (job.containsKey('runtimeEvidence')) return ReviewedEvidence._parsePython(job);
    Never invalid() =>
        throw const FormatException('Inconsistent review evidence');
    Map record(Object? value) => value is Map ? value : invalid();
    String field(Object? value, RegExp format) =>
        value is String && format.hasMatch(value) ? value : invalid();

    final result = record(job['result']);
    final observation = record(result['observation']);
    final worker = record(record(job['attestation'])['body']);
    final review = record(record(job['review'])['body']);
    final status = observation['status'];
    final context = {
      'runId': field(job['runId'], _identifier),
      'profileId': field(job['profileId'], _identifier),
      'revisionSha256': field(job['revisionSha256'], _sha),
      'definitionSha256': field(job['definitionSha256'], _sha),
    };
    if (job['integrity'] != true ||
        job['state'] != 'VERIFIED' ||
        job['productionReady'] != false ||
        job['deploymentAuthorized'] != false ||
        (status != 'PASSED' && status != 'FAILED') ||
        (status == 'PASSED' && result['recovery'] != null) ||
        review['decision'] != 'EVIDENCE_ACCEPTED' ||
        observation['evidenceId'] != job['runId'] ||
        worker['workerKeyId'] == review['reviewerKeyId'] ||
        observation['reportSha256'] != worker['reportSha256'] ||
        observation['attestationSha256'] != review['attestationSha256'] ||
        worker['reportId'] == review['independentReportId'])
      invalid();
    for (final part in [worker, review, observation]) {
      if (part['status'] != status ||
          context.entries.any((e) => part[e.key] != e.value))
        invalid();
    }
    final report = record(job['report']);
    final independent = record(job['independent']);
    final project = field(report['project'], _identifier);
    if (report['id'] != worker['reportId'] ||
        independent['id'] != review['independentReportId'])
      invalid();
    final counts = <String, int>{};
    final nonces = <String>{};
    for (final run in [report, independent]) {
      final execution = run['execution'];
      if (run.containsKey('executionContext') ||
          (execution is Map && execution.containsKey('contextNonce'))) {
        final binding = record(run['executionContext']);
        if (binding.length != context.length ||
            context.entries.any((e) => binding[e.key] != e.value) ||
            run['schemaVersion'] != 1 ||
            run['profile'] != 'node-built-in-tests' ||
            run['productionReady'] != false ||
            run['deploymentAuthorized'] == true ||
            run['snapshotCleanupVerified'] != true ||
            record(execution)['cleanupVerified'] != true ||
            !nonces.add(field(record(execution)['contextNonce'], _sha))) {
          invalid();
        }
      }
      final observations = run['observations'];
      if (run['project'] != project ||
          run['status'] != status ||
          record(run['sourceRevision'])['sha'] != context['revisionSha256'] ||
          observations is! List ||
          observations.length != 1 ||
          record(observations.single)['status'] != status)
        invalid();
      final evidence = record(record(observations.single)['evidence']);
      final cases = record(evidence['nodeCases']);
      if (evidence['nodeSuite'] != true || cases['state'] != 'parsed')
        invalid();
      for (final key in [
        'tests',
        'suites',
        'pass',
        'fail',
        'cancelled',
        'skipped',
        'todo',
      ]) {
        final n = cases[key];
        if (n is! int ||
            n < 0 ||
            n > 1048576 ||
            (counts.containsKey(key) && counts[key] != n))
          invalid();
        counts[key] = n;
      }
    }
    if (counts['tests'] == 0 ||
        counts['cancelled'] != 0 ||
        counts['pass']! +
                counts['fail']! +
                counts['skipped']! +
                counts['todo']! !=
            counts['tests'] ||
        (status == 'PASSED'
            ? counts['pass'] != counts['tests']
            : counts['fail'] == 0))
      invalid();
    final inventory = _inventory(report, context['revisionSha256']!);
    final replay = _inventory(independent, context['revisionSha256']!);
    // Both records have been rebuilt in canonical field order.
    if (jsonEncode(inventory) != jsonEncode(replay)) invalid();
    if (nonces.isNotEmpty && (nonces.length != 2 || inventory == null)) {
      invalid();
    }
    return ReviewedEvidence._({
      'scope': 'API_REVIEW_SUMMARY',
      'project': project,
      ...context,
      'status': status as String,
      'cases': counts,
      if (inventory != null) 'languageInventory': inventory,
      'reportId': field(worker['reportId'], _identifier),
      'reportSha256': field(worker['reportSha256'], _sha),
      'independentReportId': field(review['independentReportId'], _identifier),
      'independentReportSha256': field(review['independentReportSha256'], _sha),
      'attestationSha256': field(review['attestationSha256'], _sha),
      'workerKeyId': field(worker['workerKeyId'], _sha),
      'reviewerKeyId': field(review['reviewerKeyId'], _sha),
      'productionReady': false,
      'deploymentAuthorized': false,
    });
  }

  // The API verifies both signatures against enrolled role keys before returning
  // this typed result. The client independently checks all visible bindings and
  // exposes only the bounded summary and worker/reviewer meter references.
  static ReviewedEvidence _parsePython(Map job) {
    Never invalid() => throw const FormatException('Inconsistent Python review evidence');
    Map record(Object? value) => value is Map ? value : invalid();
    String field(Object? value, RegExp pattern) => value is String && pattern.hasMatch(value) ? value : invalid();
    bool same(Object? a, Object? b) => jsonEncode(a) == jsonEncode(b);
    final uuid = RegExp(r'^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$');
    final signature = RegExp(r'^[A-Za-z0-9+/]{86}==$');
    final result = record(job['result']);
    final observation = record(result['observation']);
    final runtime = record(job['runtimeEvidence']);
    final report = record(runtime['report']);
    final settlement = record(runtime['settlement']);
    final workerEnvelope = record(report['worker']);
    final reviewerEnvelope = record(report['reviewer']);
    final worker = record(workerEnvelope['body']);
    final reviewer = record(reviewerEnvelope['body']);
    final behavior = record(report['behavior']);
    final meter = record(report['meter']);
    final projectScope = record(worker['projectScope']);
    final project = field(projectScope['projectId'], _identifier);
    field(projectScope['tenantId'], _identifier);
    final status = observation['status'];
    final context = <String, String>{
      'runId':field(job['runId'],uuid), 'profileId':field(job['profileId'],_identifier),
      'revisionSha256':field(job['revisionSha256'],_sha), 'definitionSha256':field(job['definitionSha256'],_sha),
      'testId':field(observation['testId'],_identifier), 'environmentId':'qemu-python-ast-v1',
    };
    if (job['integrity'] != true || job['state'] != 'VERIFIED' || job['productionReady'] != false || job['deploymentAuthorized'] != false ||
        (status != 'PASSED' && status != 'FAILED') || result['recovery'] != null || runtime['kind'] != 'reviewed-python-project' ||
        !same(observation['report'],report) || observation['environmentId'] != 'qemu-python-ast-v1' ||
        report['independentReplay'] != 'MATCHED' || report['proof'] != 'NOT_A_PROOF' || report['productionReady'] != false || report['deploymentAuthorized'] != false ||
        meter['billingAuthorized'] != false || settlement['billingAuthorized'] != false || meter['unit'] != 'guest-millisecond' || settlement['unit'] != 'guest-millisecond' ||
        worker['signer'] == reviewer['signer'] || worker['reportId'] == reviewer['reportId'] || worker['reportSha256'] == reviewer['reportSha256'] ||
        !same(projectScope,reviewer['projectScope']) || worker['oracleSha256'] != reviewer['oracleSha256'] ||
        !same(behavior,worker['behavior']) || !same(behavior,reviewer['behavior']) || behavior['status'] != status) invalid();
    field(observation['evidenceId'],_sha);
    for (final part in [observation,worker,reviewer]) {
      if (context.entries.any((e)=>part[e.key]!=e.value)) invalid();
    }
    for (final envelope in [workerEnvelope,reviewerEnvelope]) {
      field(envelope['signature'],signature);
      final body=record(envelope['body']);
      if (body['version'] != 2 || body['purpose'] != 'reviewed-python-runtime') invalid();
      field(body['signer'],_sha);field(body['reportId'],uuid);field(body['reportSha256'],_sha);field(body['oracleSha256'],_sha);
    }
    if (worker['role'] != 'worker' || reviewer['role'] != 'reviewer' || projectScope.length != 2 ||
        settlement['reportId'] != worker['reportId'] || meter['maximumGuestMilliseconds'] != 180000) invalid();
    final workerMs=meter['workerGuestMilliseconds'],reviewerMs=meter['reviewerGuestMilliseconds'];
    if(workerMs is! int||reviewerMs is! int||workerMs<1||reviewerMs<1||workerMs>180000||reviewerMs>180000||
       workerMs!=worker['guestMilliseconds']||reviewerMs!=reviewer['guestMilliseconds']||workerMs!=settlement['guestMilliseconds']||reviewerMs!=settlement['reviewerGuestMilliseconds']) invalid();
    final test=record(behavior['testSummary']);
    if(test['schemaVersion']!=1||test.length!=8||test['skipped']!=0||test['expectedFailures']!=0)invalid();
    final module=field(test['testModule'],RegExp(r'^(?:[a-z_][a-z0-9_]*\.){0,7}test_[a-z0-9_]+$'));
    int count(String key){final value=test[key];if(value is! int||value<0||value>1000)invalid();return value;}
    final tests=count('testsRun'),failures=count('failures'),errors=count('errors'),unexpected=count('unexpectedSuccesses');
    final failed=failures+errors+unexpected;
    if(tests<1||failed>tests||(status=='PASSED')!=(failed==0)||behavior['guestExitCode']!=(failed==0?0:1)||behavior['behaviorStatus']!=(failed==0?'TESTS_PASSED':'TESTS_FAILED'))invalid();
    field(behavior['stdoutSha256'],_sha);field(behavior['stderrSha256'],_sha);
    return ReviewedEvidence._({
      'scope':'API_REVIEWED_PYTHON_PROJECT_SUMMARY','runtime':'Python unittest','project':project,...context,'status':status as String,
      'testModule':module,'cases':{'tests':tests,'suites':1,'pass':tests-failed,'fail':failed,'cancelled':0,'skipped':0,'todo':0},
      'workerGuestMilliseconds':workerMs,'reviewerGuestMilliseconds':reviewerMs,
      'reportId':field(worker['reportId'],uuid),'reportSha256':field(worker['reportSha256'],_sha),
      'independentReportId':field(reviewer['reportId'],uuid),'independentReportSha256':field(reviewer['reportSha256'],_sha),
      'workerKeyId':field(worker['signer'],_sha),'reviewerKeyId':field(reviewer['signer'],_sha),
      'productionReady':false,'deploymentAuthorized':false,
    });
  }
}

class EvidencePanel extends StatelessWidget {
  const EvidencePanel({super.key, required this.evidence});
  final ReviewedEvidence evidence;

  @override
  Widget build(BuildContext context) {
    final summary = evidence.summary;
    final counts = summary['cases'] as Map;
    final inventory = summary['languageInventory'] as Map<String, Object>?;
    final json = const JsonEncoder.withIndent('  ').convert(summary);
    return ExpansionTile(
      key: ValueKey(summary['runId']),
      title: Text(
        '${summary['project']} · ${counts['tests']} tests · ${counts['fail']} failed',
      ),
      subtitle: Text(
        "${counts['pass']} passed · ${counts['skipped']} skipped · ${counts['todo']} todo",
      ),
      children: [
        if (summary['runtime'] == 'Python unittest')
          Padding(padding: const EdgeInsets.all(12), child: Text('Python module: ${summary['testModule']} · Verified worker time ${summary['workerGuestMilliseconds']} ms · reviewer time ${summary['reviewerGuestMilliseconds']} ms')),
        if (inventory != null)
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Semantics(
                  header: true,
                  child: Text(
                    inventory['fileCount'] == 1
                        ? 'Source languages · 1 file'
                        : 'Source languages · ${inventory['fileCount']} files',
                    style: Theme.of(context).textTheme.titleMedium,
                  ),
                ),
                const Text(
                  'File identification only. Semantic analysis was not performed.',
                ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 16,
                  runSpacing: 4,
                  children: [
                    for (final row
                        in inventory['languages'] as List<Map<String, Object>>)
                      Text('${_languageLabels[row['id']]} · ${row['files']}'),
                  ],
                ),
                const SizedBox(height: 8),
                Text(
                  "${inventory['conflicts']} conflicting · ${inventory['unidentified']} unidentified · ${inventory['excluded']} excluded",
                ),
              ],
            ),
          ),
        const Text(
          'Evidence references only. This summary excludes raw logs and signatures.',
        ),
        SelectableText(json),
        OutlinedButton.icon(
          icon: const Icon(Icons.copy),
          label: const Text('Copy JSON summary'),
          onPressed: () async {
            String message;
            try {
              await Clipboard.setData(ClipboardData(text: json));
              message = 'Summary copied.';
            } catch (_) {
              message =
                  'Clipboard unavailable. Select and copy the summary manually.';
            }
            if (context.mounted)
              ScaffoldMessenger.of(
                context,
              ).showSnackBar(SnackBar(content: Text(message)));
          },
        ),
      ],
    );
  }
}
