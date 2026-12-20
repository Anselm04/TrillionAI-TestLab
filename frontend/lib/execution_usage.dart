import 'package:flutter/material.dart';
import 'reviewed_jobs.dart';

final _jobId = RegExp(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$');
const _counters = ['balance', 'held', 'spent', 'available', 'spendLimit'];
const _states = {
  'HELD': 'Reserved',
  'RECONCILIATION': 'Awaiting reconciliation',
  'RELEASED': 'Reservation released',
  'SETTLED': 'Settled',
};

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
  List<Map<String, dynamic>> executions = [];
  String? nextBefore;

  Future<void> refresh({String? before}) async {
    if (loading) return;
    setState(() {
      loading = true;
      usage = null;
      executions = [];
      nextBefore = null;
      error = null;
    });
    try {
      final path = before == null ? '/execution-usage' : '/execution-usage/before/$before';
      final data = await widget.request(path, expectedStatus: 200);
      if (data is! Map<String, dynamic> || data['unit'] != 'VM_MILLISECOND' ||
          data['active'] is! bool ||
          _counters.any((key) => data[key] is! int || (data[key] as int) < 0)) {
        throw const FormatException('Invalid usage summary');
      }
      final rows = data['latestExecutions'] ?? const [];
      if (rows is! List || rows.length > 50) {
        throw const FormatException('Invalid execution history');
      }
      final page = <Map<String, dynamic>>[];
      final seen = <String>{};
      for (final row in rows) {
        if (row is! Map<String, dynamic> || row['jobId'] is! String ||
            !_jobId.hasMatch(row['jobId'] as String) || !seen.add(row['jobId'] as String) ||
            !_states.containsKey(row['state']) ||
            ['reserved', 'consumed', 'refunded'].any((key) => row[key] is! int || (row[key] as int) < 0)) {
          throw const FormatException('Invalid execution entry');
        }
        page.add(row);
      }
      final cursor = data['nextBefore'];
      if (cursor != null && (cursor is! String || page.isEmpty || cursor != page.last['jobId'] || cursor == before)) {
        throw const FormatException('Invalid execution cursor');
      }
      if (mounted) setState(() {
        usage = data;
        executions = page;
        nextBefore = cursor as String?;
      });
    } catch (_) {
      if (mounted) setState(() => error = 'Execution usage is unavailable for this account.');
    } finally {
      if (mounted) setState(() => loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final values = usage;
    final older = nextBefore;
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text('Execution credits', style: Theme.of(context).textTheme.headlineSmall),
      OutlinedButton(onPressed: loading ? null : () => refresh(), child: const Text('Refresh execution usage')),
      if (loading) const LinearProgressIndicator(),
      if (error != null) Text(error!),
      if (values != null) ...[
        Text(values['active'] == true ? 'Entitlement active' : 'Entitlement inactive'),
        Text('Available: ${values['available']} VM milliseconds'),
        Text('Balance: ${values['balance']} VM milliseconds'),
        Text('Reserved: ${values['held']} VM milliseconds'),
        Text('Consumed: ${values['spent']} / ${values['spendLimit']} VM milliseconds'),
        if (executions.isNotEmpty)
          Text('Execution history', style: Theme.of(context).textTheme.titleMedium),
        for (final row in executions)
          ListTile(
            title: Text(_states[row['state']]!),
            subtitle: Text("${row['jobId']}\n"
                "Reserved: ${row['reserved']} · Charged: ${row['consumed']} · Refunded: ${row['refunded']} VM ms"),
            isThreeLine: true,
          ),
        if (older != null)
          OutlinedButton(
            onPressed: loading ? null : () => refresh(before: older),
            child: const Text('Older executions'),
          ),
      ],
    ]);
  }
}
