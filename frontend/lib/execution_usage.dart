import 'package:flutter/material.dart';
import 'reviewed_jobs.dart';

class ExecutionUsage extends StatefulWidget {
  const ExecutionUsage({super.key, required this.request});
  final JobRequest request;

  @override
  State<ExecutionUsage> createState() => _ExecutionUsageState();
}

class _ExecutionUsageState extends State<ExecutionUsage> {
  bool loading = false;
  String? error;
  Map<String, dynamic>? usage;

  Future<void> refresh() async {
    setState(() {
      loading = true;
      usage = null;
      error = null;
    });
    try {
      final data = await widget.request('/execution-usage', expectedStatus: 200);
      const counters = ['balance', 'held', 'spent', 'available', 'spendLimit'];
      if (data is! Map<String, dynamic> || data['unit'] != 'VM_MILLISECOND' ||
          data['active'] is! bool ||
          counters.any((key) => data[key] is! int || (data[key] as int) < 0)) {
        throw const FormatException('Invalid usage summary');
      }
      if (mounted) setState(() => usage = data);
    } catch (_) {
      if (mounted) setState(() => error = 'Execution usage is unavailable for this account.');
    } finally {
      if (mounted) setState(() => loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final values = usage;
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text('Execution credits', style: Theme.of(context).textTheme.headlineSmall),
      OutlinedButton(onPressed: loading ? null : refresh, child: const Text('Refresh execution usage')),
      if (loading) const LinearProgressIndicator(),
      if (error != null) Text(error!),
      if (values != null) ...[
        Text(values['active'] == true ? 'Entitlement active' : 'Entitlement inactive'),
        Text('Available: ${values['available']} VM milliseconds'),
        Text('Balance: ${values['balance']} VM milliseconds'),
        Text('Reserved: ${values['held']} VM milliseconds'),
        Text('Consumed: ${values['spent']} / ${values['spendLimit']} VM milliseconds'),
      ],
    ]);
  }
}
