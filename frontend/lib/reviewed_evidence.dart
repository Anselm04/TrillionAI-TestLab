import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

final _sha = RegExp(r'^[a-f0-9]{64}$');
final _identifier = RegExp(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$');

/// API authenticates the signatures. Check the returned bindings before
/// displaying anything, and export only the declared fields, never raw logs.
class ReviewedEvidence {
  const ReviewedEvidence._(this.summary);
  final Map<String, Object> summary;

  factory ReviewedEvidence.parse(Map job) {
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
    for (final run in [report, independent]) {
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
    return ReviewedEvidence._({
      'scope': 'API_REVIEW_SUMMARY',
      'project': project,
      ...context,
      'status': status as String,
      'cases': counts,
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
}

class EvidencePanel extends StatelessWidget {
  const EvidencePanel({super.key, required this.evidence});
  final ReviewedEvidence evidence;

  @override
  Widget build(BuildContext context) {
    final summary = evidence.summary;
    final counts = summary['cases'] as Map;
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
