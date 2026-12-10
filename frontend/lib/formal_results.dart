import 'dart:convert';
import 'package:flutter/material.dart';
import 'reviewed_jobs.dart';

final _runId = RegExp(r'^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$');
final _digest = RegExp(r'^[0-9a-f]{64}$');
const _labels = {
  'PROVEN_WITHIN_STATED_ASSUMPTIONS': 'Proven within stated model assumptions',
  'BOUNDED_VERIFICATION_PASSED': 'Bounded verification passed',
  'DISPROVEN_WITH_COUNTEREXAMPLE': 'Counterexample found',
  'INCONCLUSIVE': 'Inconclusive',
  'TIMED_OUT': 'Timed out',
  'UNSUPPORTED': 'Unsupported',
  'NOT_EVALUATED': 'Not evaluated',
};
const _definitive = {
  'PROVEN_WITHIN_STATED_ASSUMPTIONS', 'BOUNDED_VERIFICATION_PASSED', 'DISPROVEN_WITH_COUNTEREXAMPLE',
};

class FormalResults extends StatefulWidget {
  const FormalResults({super.key, required this.request});
  final JobRequest request;

  @override
  State<FormalResults> createState() => _FormalResultsState();
}

class _FormalResultsState extends State<FormalResults> {
  final runId = TextEditingController();
  bool busy = false;
  String? error;
  Map<String, dynamic>? report;

  Future<void> retrieve() async {
    final selected = runId.text.trim();
    setState(() { busy = true; report = null; error = null; });
    try {
      if (!_runId.hasMatch(selected)) throw const FormatException('Invalid formal run ID');
      final data = await widget.request('/formal-results/$selected', expectedStatus: 200);
      if (data is! Map<String, dynamic> || data['schemaVersion'] != 1 || data['runId'] != selected ||
          data['modelId'] is! String || data['revisionSha256'] is! String ||
          !_digest.hasMatch(data['revisionSha256'] as String) || !_labels.containsKey(data['status']) ||
          data['review'] != (_definitive.contains(data['status']) ? 'INDEPENDENTLY_REPRODUCED' : 'NO_INDEPENDENT_VERDICT') ||
          data['bound'] is! Map || data['bound']['transitions'] is! int ||
          data['requirementIds'] is! List || (data['requirementIds'] as List).any((item) => item is! String) ||
          data['assumptions'] is! List || (data['assumptions'] as List).any((item) => item is! String) ||
          (data['status'] == 'DISPROVEN_WITH_COUNTEREXAMPLE' && data['counterexample'] is! List)) {
        throw const FormatException('Invalid formal result');
      }
      if (mounted) setState(() => report = data);
    } catch (_) {
      if (mounted) setState(() => error = 'Formal result unavailable or unauthorized.');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  void dispose() {
    runId.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final details = report;
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text('Formal verification results', style: Theme.of(context).textTheme.headlineSmall),
      TextField(controller: runId, enabled: !busy, decoration: const InputDecoration(labelText: 'Formal run ID')),
      OutlinedButton(onPressed: busy ? null : retrieve, child: const Text('Retrieve formal result')),
      if (busy) const LinearProgressIndicator(),
      if (error != null) Text(error!),
      if (details != null) ...[
        Text(_labels[details['status']]!),
        SelectableText('Model: ${details['modelId']}'),
        SelectableText('Source revision: ${details['revisionSha256']}'),
        Text('Transition bound: ${details['bound']['transitions']}'),
        Text('Requirements: ${(details['requirementIds'] as List).join(', ')}'),
        for (final assumption in details['assumptions'] as List) Text(assumption as String),
        if (details['status'] == 'DISPROVEN_WITH_COUNTEREXAMPLE')
          ExpansionTile(title: const Text('Counterexample trace'),
            children: [SelectableText(const JsonEncoder.withIndent('  ').convert(details['counterexample']))]),
      ],
    ]);
  }
}
