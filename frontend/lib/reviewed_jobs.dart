import 'dart:async';
import 'dart:math';
import 'package:flutter/material.dart';

typedef JobRequest = Future<Object?> Function(String path, {Map<String, String>? body, int expectedStatus});
final _id = RegExp(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$');

class ReviewedJobs extends StatefulWidget {
  const ReviewedJobs({super.key, required this.request, this.discoverMetering});
  final JobRequest request;
  final Future<bool> Function()? discoverMetering;
  @override
  State<ReviewedJobs> createState() => _ReviewedJobsState();
}

class _ReviewedJobsState extends State<ReviewedJobs> {
  final project = TextEditingController();
  final jobId = TextEditingController();
  Timer? timer;
  int generation = 0;
  bool busy = false;
  String status = 'No independently reviewed job selected.';
  Map<String, dynamic>? job;
  final pendingRequestIds = <String, String>{};

  Map<String, dynamic> parse(Object? data, {String? expected}) {
    if (data is! Map<String, dynamic> || data['runId'] is! String ||
        !_id.hasMatch(data['runId'] as String) ||
        (expected != null && data['runId'] != expected) ||
        !['QUEUED', 'RUNNING', 'VERIFIED', 'BLOCKED'].contains(data['state']) ||
        data['productionReady'] != false || data['deploymentAuthorized'] != false) {
      throw const FormatException('Invalid execution job');
    }
    if (data['state'] == 'VERIFIED') {
      final result = data['result'], review = data['review'], report = data['report'];
      if (data['integrity'] != true || result is! Map || result['observation'] is! Map ||
          !['PASSED', 'FAILED'].contains(result['observation']['status']) ||
          review is! Map || review['body'] is! Map ||
          review['body']['decision'] != 'EVIDENCE_ACCEPTED' ||
          review['body']['status'] != result['observation']['status'] ||
          review['body']['runId'] != data['runId'] ||
          report is! Map || report['status'] != result['observation']['status']) {
        throw const FormatException('Missing independent review');
      }
    }
    return data;
  }

  void display(Map<String, dynamic> value) {
    timer?.cancel();
    setState(() {
      job = value; jobId.text = value['runId'] as String;
      status = value['state'] == 'VERIFIED'
          ? 'Independently observed result: ${value['result']['observation']['status']}'
          : 'Job state: ${value['state']}';
    });
    if (['QUEUED', 'RUNNING'].contains(value['state'])) {
      timer = Timer(const Duration(seconds: 3), refresh);
    }
  }

  Future<void> start() async {
    if (busy) return;
    timer?.cancel(); final current = ++generation;
    setState(() { busy = true; job = null; status = 'Submitting approved project...'; });
    try {
      final selected = project.text.trim();
      final metered = await widget.discoverMetering?.call() ?? false;
      if (!mounted || current != generation) return;
      final requestId = metered ? pendingRequestIds.putIfAbsent(selected, () {
        final random = Random.secure();
        return List.generate(16, (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0')).join();
      }) : null;
      final value = parse(await widget.request('/execution-jobs',
          body: {'project': selected, if (requestId != null) 'requestId': requestId}, expectedStatus: 202));
      pendingRequestIds.remove(selected);
      if (mounted && current == generation) display(value);
    } catch (_) {
      if (mounted && current == generation) setState(() => status = pendingRequestIds.containsKey(project.text.trim())
          ? 'Submission unconfirmed. Retrying this project in this session reuses the same request ID.'
          : 'Submission unconfirmed. Check saved jobs before retrying.');
    } finally { if (mounted && current == generation) setState(() => busy = false); }
  }

  Future<void> refresh() async {
    if (busy) return;
    timer?.cancel(); final current = ++generation, selected = jobId.text.trim();
    setState(() => busy = true);
    try {
      if (!_id.hasMatch(selected)) throw const FormatException('Invalid job');
      final value = parse(await widget.request('/execution-jobs/$selected', expectedStatus: 200), expected: selected);
      if (mounted && current == generation) display(value);
    } catch (_) {
      if (mounted && current == generation) setState(() { job = null; status = 'Job unavailable or unauthorized. Refresh to retry.'; });
    } finally { if (mounted && current == generation) setState(() => busy = false); }
  }

  Future<void> cancel() async {
    if (busy) return;
    timer?.cancel(); final current = ++generation, selected = jobId.text.trim();
    setState(() => busy = true);
    try {
      if (!_id.hasMatch(selected)) throw const FormatException('Invalid job');
      final response = await widget.request('/execution-jobs/$selected/cancel', body: {}, expectedStatus: 200);
      if (response is! Map || response['runId'] != selected ||
          !['CANCELLED_BEFORE_EXECUTION', 'CANCEL_REQUESTED', 'ALREADY_TERMINAL'].contains(response['status'])) {
        throw const FormatException('Invalid cancellation');
      }
      if (mounted && current == generation) setState(() {
        job = null;
        status = response['status'] == 'CANCELLED_BEFORE_EXECUTION'
            ? 'Cancelled before execution.' : 'Cancellation response: ${response['status']}. Process termination is not confirmed by this response.';
      });
    } catch (_) {
      if (mounted && current == generation) setState(() => status = 'Cancellation unconfirmed. Refresh the job.');
    } finally { if (mounted && current == generation) setState(() => busy = false); }
  }

  @override
  void dispose() { generation++; timer?.cancel(); project.dispose(); jobId.dispose(); super.dispose(); }
  @override
  Widget build(BuildContext context) => Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
    Text('Independently reviewed VM tests', style: Theme.of(context).textTheme.headlineSmall),
    TextField(controller: project, enabled: !busy, decoration: const InputDecoration(labelText: 'Approved VM project')),
    FilledButton(onPressed: busy || ['QUEUED', 'RUNNING'].contains(job?['state']) ? null : start, child: const Text('Start reviewed job')),
    TextField(controller: jobId, enabled: !busy, onChanged: (_) { generation++; timer?.cancel(); setState(() => job = null); }, decoration: const InputDecoration(labelText: 'Execution job ID')),
    Wrap(spacing: 12, runSpacing: 8, children: [
      OutlinedButton(onPressed: busy ? null : refresh, child: const Text('Refresh job')),
      OutlinedButton(onPressed: busy ? null : cancel, child: const Text('Cancel job')),
    ]),
    if (busy) const LinearProgressIndicator(),
    SelectableText(status),
    if (job?['revisionSha256'] != null) SelectableText('Source revision: ${job!['revisionSha256']}'),
    const Text('The API verifies signatures from separate worker and reviewer keys. Matching named test results are not product certification.'),
  ]);
}
