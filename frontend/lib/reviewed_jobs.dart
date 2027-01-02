import 'reviewed_evidence.dart';
import 'reviewed_offer.dart';
import 'recent_execution.dart';
import 'dart:async';
import 'dart:math';
import 'package:flutter/material.dart';

typedef JobRequest = Future<Object?> Function(String path, {Map<String, String>? body, int expectedStatus});
final _id = RegExp(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$');
final _revision = RegExp(r'^[0-9a-f]{64}$');
const _pollDelay = Duration(seconds: 3);
const _reviewPollLimit = 5;
const _pendingReviewMessages = {
  'CANCEL_REQUESTED': 'Cancellation requested. Independent review is pending.',
  'INTERRUPTED_EXECUTION_REQUIRES_REVIEW':
      'Execution interrupted. Independent recovery review is pending.',
  'EXECUTION_OR_VERIFICATION_FAILED':
      'Execution blocked. Independently verified evidence is unavailable.',
};

class _ReviewedJob {
  const _ReviewedJob(this.id, this.state, this.revision, this.outcome, this.reason, this.evidence);
  final ReviewedEvidence? evidence;

  final String id;
  final String state;
  final String? revision;
  final String? outcome;
  final String? reason;

  bool get running => state == 'QUEUED' || state == 'RUNNING';
  bool get awaitingReview =>
      state == 'BLOCKED' && _pendingReviewMessages.containsKey(reason);

  String get message {
    if (outcome != null) return 'Independently observed result: $outcome';
    if (state == 'BLOCKED') {
      if (reason == 'CANCELLED_RECEIPT_RECONCILED') {
        return 'Cancelled. Usage reconciled. No passing result was published.';
      }
      if (reason == 'CANCELLED_BEFORE_EXECUTION') {
        return 'Cancelled before execution.';
      }
      return _pendingReviewMessages[reason] ?? 'Job state: BLOCKED';
    }
    return 'Job state: $state';
  }

  static _ReviewedJob parse(Object? data, {String? expected, ReviewedOffer? offer}) {
    if (data is! Map<String, dynamic>) {
      throw const FormatException('Invalid execution job');
    }
    final id = data['runId'];
    final state = data['state'];
    final revision = data['revisionSha256'];
    if (id is! String || !_id.hasMatch(id) ||
        (offer != null && (revision != offer.revision || data['profileId'] != offer.profile ||
            data['definitionSha256'] != offer.definition)) ||
        (expected != null && id != expected) ||
        !['QUEUED', 'RUNNING', 'VERIFIED', 'BLOCKED'].contains(state) ||
        (revision != null && (revision is! String || !_revision.hasMatch(revision))) ||
        data['productionReady'] != false || data['deploymentAuthorized'] != false) {
      throw const FormatException('Invalid execution job');
    }
    final result = data['result'];
    if (state == 'VERIFIED' && offer != null && offer.isPython != data.containsKey('runtimeEvidence')) {
      throw const FormatException('Execution evidence does not match the approved runtime');
    }
    final evidence = state == 'VERIFIED' ? ReviewedEvidence.parse(data) : null;
    if (evidence != null && offer != null && evidence.summary['project'] != offer.project) {
      throw const FormatException('Execution evidence project changed');
    }
    final outcome = evidence?.summary['status'] as String?;
    final reason = data['integrity'] == true && result is Map ? result['reason'] : null;
    return _ReviewedJob(id, state as String, revision as String?, outcome,
      reason is String ? reason : null, evidence);
  }
}


class ReviewedJobs extends StatefulWidget {
  const ReviewedJobs({super.key, required this.request, this.discoverMetering, this.useCatalog = false});
  final bool useCatalog;
  final JobRequest request;
  final Future<bool> Function()? discoverMetering;
  @override
  State<ReviewedJobs> createState() => _ReviewedJobsState();
}

class _ReviewedJobsState extends State<ReviewedJobs> with AutomaticKeepAliveClientMixin {
  @override
  bool get wantKeepAlive => true;
  final project = TextEditingController();
  final jobId = TextEditingController();
  Timer? timer;
  int generation = 0;
  bool busy = false;
  String status = 'No independently reviewed job selected.';
  _ReviewedJob? job;
  bool cancellationPending = false;
  int remainingReviewPolls = 0;
  final pendingRequestIds = <String, String>{};

  List<ReviewedOffer> offers = [];
  ReviewedOffer? selectedOffer;
  ReviewedOffer? activeOffer;
  RecentExecution? activeReference;
  List<RecentExecution> recent = [];

  Future<void> loadRecent() async {
    if (busy || preventsSubmission) return;
    timer?.cancel();
    final current = ++generation;
    setState(() {
      busy = true;
      job = null;
      recent = [];
      status = 'Finding recent jobs...';
    });
    try {
      final items = RecentExecution.parse(
          await widget.request('/execution-jobs/recent', expectedStatus: 200));
      if (!mounted || current != generation) return;
      setState(() {
        recent = items;
        status = items.isEmpty ? 'No authorized jobs in the recent window.'
            : 'Open a job to check its current evidence.';
      });
    } catch (_) {
      if (mounted && current == generation) {
        setState(() => status = 'Recent jobs unavailable. Reload to retry.');
      }
    } finally {
      if (mounted && current == generation) setState(() => busy = false);
    }
  }

  void openReference(RecentExecution entry) {
    if (busy || preventsSubmission) return;
    setState(() {
      job = null;
      recent = [];
      activeOffer = null;
      activeReference = entry;
      jobId.text = entry.id;
      status = 'Checking job evidence...';
    });
    refresh();
  }

  Future<void> loadOffers() async {
    if (busy || preventsSubmission) return;
    final current = ++generation;
    setState(() {
      busy = true;
      offers = [];
      selectedOffer = null;
      status = 'Loading authorized projects...';
    });
    try {
      final entries = ReviewedOffer.catalog(await widget.request('/capabilities/reviewed', expectedStatus: 200));
      if (!mounted || current != generation) return;
      setState(() {
        offers = entries;
        status = entries.isEmpty ? 'No approved VM projects available.' : 'Choose a project and review its limits before starting.';
      });
    } catch (_) {
      if (mounted && current == generation) setState(() => status = 'Approved projects unavailable. Reload to retry.');
    } finally {
      if (mounted && current == generation) setState(() => busy = false);
    }
  }

  bool get preventsSubmission =>
      job?.running == true || job?.awaitingReview == true || cancellationPending;

  void display(_ReviewedJob value) {
    timer?.cancel();
    if (value.awaitingReview && (job?.id != value.id || job?.awaitingReview != true)) {
      remainingReviewPolls = _reviewPollLimit;
    }
    setState(() {
      job = value;
      jobId.text = value.id;
      status = value.message;
      cancellationPending = false;
    });
    if (value.running) {
      timer = Timer(_pollDelay, refresh);
    } else if (value.awaitingReview && remainingReviewPolls > 0) {
      remainingReviewPolls--;
      timer = Timer(_pollDelay, refresh);
    }
  }

  Future<void> start() async {
    if (busy || preventsSubmission) return;
    timer?.cancel(); final current = ++generation;
    setState(() {
      busy = true;
      job = null;
      recent = [];
      activeOffer = null;
      activeReference = null;
      jobId.clear();
      status = 'Submitting approved project...';
    });
    try {
      final offer = selectedOffer;
      if (widget.useCatalog && offer == null) throw StateError('Select a project');
      final selected = offer?.project ?? project.text.trim();
      final metered = offer != null ? offer.hold > 0 : await widget.discoverMetering?.call() ?? false;
      if (!mounted || current != generation) return;
      final requestKey = offer?.requestKey ?? selected;
      final requestId = metered ? pendingRequestIds.putIfAbsent(requestKey, () {
        final random = Random.secure();
        return List.generate(16, (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0')).join();
      }) : null;
      final value = _ReviewedJob.parse(await widget.request('/execution-jobs',
          body: {'project': selected, if (offer != null) 'profileId': offer.profile, if (offer != null) 'approvalSha256': offer.approval, if (requestId != null) 'requestId': requestId}, expectedStatus: 202), offer: offer);
      activeOffer = offer;
      pendingRequestIds.remove(requestKey);
      if (mounted && current == generation) display(value);
    } catch (_) {
      if (mounted && current == generation) setState(() => status = pendingRequestIds.containsKey(selectedOffer?.requestKey ?? project.text.trim())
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
      final data = await widget.request('/execution-jobs/$selected', expectedStatus: 200);
      if (activeReference != null && (data is! Map || !activeReference!.matches(data))) {
        throw const FormatException('Selected job reference changed');
      }
      final value = _ReviewedJob.parse(data, expected: selected, offer: activeOffer);
      if (value.evidence != null && activeReference != null && value.evidence!.summary['project'] != activeReference!.project) {
        throw const FormatException('Selected job project changed');
      }
      if (mounted && current == generation) display(value);
    } catch (_) {
      if (mounted && current == generation) setState(() {
        cancellationPending = preventsSubmission;
        job = null;
        status = 'Job unavailable or unauthorized. Refresh to retry.';
      });
    } finally { if (mounted && current == generation) setState(() => busy = false); }
  }

  Future<void> cancel() async {
    if (busy || cancellationPending || (job != null && !job!.running)) return;
    timer?.cancel(); final current = ++generation, selected = jobId.text.trim();
    setState(() => busy = true);
    try {
      if (!_id.hasMatch(selected)) throw const FormatException('Invalid job');
      final response = await widget.request('/execution-jobs/$selected/cancel', body: {}, expectedStatus: 200);
      if (response is! Map || response['runId'] != selected ||
          !['CANCELLED_BEFORE_EXECUTION', 'CANCEL_REQUESTED', 'ALREADY_TERMINAL'].contains(response['status'])) {
        throw const FormatException('Invalid cancellation');
      }
      if (mounted && current == generation) {
        final outcome = response['status'];
        setState(() {
          job = null;
          cancellationPending = outcome == 'CANCEL_REQUESTED';
          status = switch (outcome) {
            'CANCELLED_BEFORE_EXECUTION' => 'Cancelled before execution.',
            'CANCEL_REQUESTED' =>
              'Cancellation requested. Process termination is not confirmed.',
            _ => 'The job is already terminal. Refresh to view its evidence.',
          };
        });
        if (cancellationPending) timer = Timer(_pollDelay, refresh);
      }
    } catch (_) {
      if (mounted && current == generation) setState(() => status = 'Cancellation unconfirmed. Refresh the job.');
    } finally { if (mounted && current == generation) setState(() => busy = false); }
  }

  @override
  void dispose() { generation++; timer?.cancel(); project.dispose(); jobId.dispose(); super.dispose(); }
  @override
  Widget build(BuildContext context) {
    super.build(context);
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
    Text('Independently reviewed VM tests', style: Theme.of(context).textTheme.headlineSmall),
    if (widget.useCatalog)
      ReviewedSelection(offers: offers, selected: selectedOffer,
        load: busy || preventsSubmission ? null : loadOffers,
        onChanged: busy || preventsSubmission ? null : (value) => setState(() => selectedOffer = value))
    else
    TextField(controller: project, enabled: !busy, decoration: const InputDecoration(labelText: 'Approved VM project')),
    FilledButton(onPressed: busy || preventsSubmission || (widget.useCatalog && selectedOffer == null) ? null : start, child: Text(widget.useCatalog ? 'Approve and start reviewed job' : 'Start reviewed job')),
    if (widget.useCatalog) ...[
      OutlinedButton(onPressed: busy || preventsSubmission ? null : loadRecent, child: const Text('Find recent jobs')),
      if (recent.isNotEmpty) const Text('Authorized jobs among the last 50 tenant entries'),
      for (final item in recent)
        OutlinedButton(
          onPressed: busy || preventsSubmission ? null : () => openReference(item),
          child: Text('Open ${item.project} · revision ${item.revision.substring(0, 12)}\n${item.id}'),
        ),
    ],
    TextField(controller: jobId, enabled: !busy, onChanged: (_) {
      generation++;
      timer?.cancel();
      setState(() {
        job = null;
        cancellationPending = false;
        activeOffer = null;
        recent = [];
        activeReference = null;
        status = 'Refresh to view the selected job.';
      });
    }, decoration: const InputDecoration(labelText: 'Execution job ID')),
    Wrap(spacing: 12, runSpacing: 8, children: [
      OutlinedButton(onPressed: busy ? null : refresh, child: const Text('Refresh job')),
      OutlinedButton(onPressed: busy || cancellationPending || (job != null && !job!.running)
          ? null : cancel, child: const Text('Cancel job')),
    ]),
    if (busy) const LinearProgressIndicator(),
    SelectableText(status),
    if (job?.revision != null) SelectableText('Source revision: ${job!.revision}'),
    if (job?.evidence != null) EvidencePanel(evidence: job!.evidence!),
    const Text('The API verifies signatures from separate worker and reviewer keys. Matching named test results are not product certification.'),
    ]);
  }
}
