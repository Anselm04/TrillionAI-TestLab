import 'package:flutter/material.dart';
import 'reviewed_jobs.dart';

final _jobId = RegExp(
  r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
);
const _states = {
  'HELD': 'Reserved',
  'RECONCILIATION': 'Awaiting reconciliation',
  'RELEASED': 'Reservation released',
  'SETTLED': 'Settled',
};

// Match the credit ledger's integer limits and fixed admission hold.
const _maximumCredits = 1000000000000;
const _hold = 180000;
const _maximumConcurrent = 100;

typedef _Entry = ({
  String job,
  String state,
  int reserved,
  int consumed,
  int refunded,
});

class _UsagePage {
  const _UsagePage(
    this.active,
    this.balance,
    this.held,
    this.spent,
    this.spendLimit,
    this.available,
    this.executions,
    this.nextBefore,
  );

  final bool active;
  final int balance, held, spent, spendLimit, available;
  final List<_Entry> executions;
  final String? nextBefore;

  factory _UsagePage.parse(
    Object? data,
    Set<String> previousJobs,
    int previousSpent,
    int earlierCharges,
  ) {
    Never invalid() =>
        throw const FormatException('Inconsistent credit ledger');
    int quantity(Object? value, {int min = 0, int max = _maximumCredits}) {
      if (value is! int || value < min || value > max) invalid();
      return value;
    }

    if (data is! Map<String, dynamic> ||
        data['unit'] != 'VM_MILLISECOND' ||
        data['active'] is! bool)
      invalid();
    final balance = quantity(data['balance']);
    final held = quantity(data['held'], max: _maximumConcurrent * _hold);
    final spent = quantity(data['spent'], min: previousSpent);
    final limit = quantity(data['spendLimit'], min: 1);
    final available = quantity(data['available']);
    if (data.containsKey('concurrentLimit')) {
      quantity(data['concurrentLimit'], min: 1, max: _maximumConcurrent);
    }
    if (data.containsKey('expiresAt')) {
      final expiry = quantity(data['expiresAt'], max: 9007199254740991);
      if (expiry == 0 && data['active'] == true) invalid();
    }
    // Entitlement changes can lower the cap below earlier gross charges.
    // Refunds restore balance only. The server clamps spendable units to zero.
    if (held > balance ||
        held % _hold != 0 ||
        (limit - spent - held).clamp(0, balance - held) != available)
      invalid();

    final rows = data.containsKey('latestExecutions')
        ? data['latestExecutions']
        : const [];
    if (rows is! List || rows.length > 50) invalid();
    final entries = <_Entry>[];
    final seen = <String>{};
    var pageHeld = 0, pageSpent = 0;
    for (final row in rows) {
      if (row is! Map<String, dynamic>) invalid();
      final job = row['jobId'];
      final state = row['state'];
      if (job is! String ||
          !_jobId.hasMatch(job) ||
          previousJobs.contains(job) ||
          !seen.add(job) ||
          state is! String ||
          !_states.containsKey(state))
        invalid();
      final reserved = quantity(row['reserved'], min: _hold, max: _hold);
      final consumed = quantity(row['consumed'], max: reserved);
      final refunded = quantity(row['refunded'], max: consumed);
      if ((state == 'SETTLED') != (consumed > 0)) invalid();
      if (state == 'HELD' || state == 'RECONCILIATION') pageHeld += reserved;
      pageSpent += consumed;
      entries.add((
        job: job,
        state: state,
        reserved: reserved,
        consumed: consumed,
        refunded: refunded,
      ));
    }
    // A page only accounts for a subset of the tenant's history.
    if (pageHeld > held || earlierCharges + pageSpent > spent) invalid();
    final cursor = data['nextBefore'];
    // An explicit final first page covers the full ledger. Legacy summaries
    // omit the history and cursor, so only validate what they actually report.
    if (previousJobs.isEmpty &&
        data.containsKey('latestExecutions') &&
        data.containsKey('nextBefore') &&
        cursor == null &&
        (pageHeld != held || pageSpent != spent))
      invalid();
    if (cursor != null &&
        (cursor is! String || entries.isEmpty || cursor != entries.last.job))
      invalid();
    return _UsagePage(
      data['active'] as bool,
      balance,
      held,
      spent,
      limit,
      available,
      entries,
      cursor as String?,
    );
  }
}

class ExecutionUsage extends StatefulWidget {
  const ExecutionUsage({super.key, required this.request});
  final JobRequest request;

  @override
  State<ExecutionUsage> createState() => _ExecutionUsageState();
}

class _ExecutionUsageState extends State<ExecutionUsage> {
  bool loading = false;
  String? error;
  _UsagePage? page;
  int generation = 0, earlierCharges = 0;
  final previousJobs = <String>{};

  @override
  void didUpdateWidget(ExecutionUsage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.request != widget.request) {
      generation++;
      loading = false;
      page = null;
      error = null;
      previousJobs.clear();
      earlierCharges = 0;
    }
  }

  Future<void> refresh({String? before}) async {
    if (loading || (before != null && before != page?.nextBefore)) return;
    final current = ++generation;
    final previousSpent = before == null ? 0 : page!.spent;
    setState(() {
      loading = true;
      page = null;
      if (before == null) {
        previousJobs.clear();
        earlierCharges = 0;
      }
      error = null;
    });
    try {
      final path = before == null
          ? '/execution-usage'
          : '/execution-usage/before/$before';
      final data = await widget.request(path, expectedStatus: 200);
      if (!mounted || generation != current) return;
      final parsed = _UsagePage.parse(
        data,
        previousJobs,
        previousSpent,
        earlierCharges,
      );
      setState(() {
        page = parsed;
        for (final row in parsed.executions) {
          previousJobs.add(row.job);
          earlierCharges += row.consumed;
        }
      });
    } catch (_) {
      if (mounted && generation == current)
        setState(
          () => error = 'Execution usage is unavailable for this account.',
        );
    } finally {
      if (mounted && generation == current) setState(() => loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final values = page;
    final older = values?.nextBefore;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          'Execution credits',
          style: Theme.of(context).textTheme.headlineSmall,
        ),
        OutlinedButton(
          onPressed: loading ? null : () => refresh(),
          child: const Text('Refresh execution usage'),
        ),
        if (loading) const LinearProgressIndicator(),
        if (error != null) Text(error!),
        if (values != null) ...[
          Text(values.active ? 'Entitlement active' : 'Entitlement inactive'),
          Text('Available: ${values.available} VM milliseconds'),
          Text('Balance: ${values.balance} VM milliseconds'),
          Text('Reserved: ${values.held} VM milliseconds'),
          Text(
            'Consumed: ${values.spent} / ${values.spendLimit} VM milliseconds',
          ),
          if (values.executions.isNotEmpty)
            Semantics(
              header: true,
              child: Text(
                'Execution history',
                style: Theme.of(context).textTheme.titleMedium,
              ),
            ),
          for (final row in values.executions)
            Semantics(
              container: true,
              child: Padding(
                padding: const EdgeInsets.symmetric(vertical: 8),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      _states[row.state]!,
                      style: Theme.of(context).textTheme.titleSmall,
                    ),
                    Text(
                      "${row.job}\nReserved: ${row.reserved} · Charged: ${row.consumed} · Refunded: ${row.refunded} VM ms",
                    ),
                  ],
                ),
              ),
            ),
          if (older != null)
            OutlinedButton(
              onPressed: loading ? null : () => refresh(before: older),
              child: const Text('Older executions'),
            ),
        ],
      ],
    );
  }
}
