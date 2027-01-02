import 'dart:async';
import 'dart:math';
import 'package:flutter/material.dart';
import 'reviewed_jobs.dart' show JobRequest;

final _identifier = RegExp(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$');
final _digest = RegExp(r'^[0-9a-f]{64}$');
final _job = RegExp(
  r'^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$',
);
const _states = {
  'QUEUED': 'Queued for a compatible device.',
  'RUNNING': 'Device test in progress. Independent review is pending.',
  'REVIEWED':
      'The server verified the independent mobile receipt. This covers only the selected build and flow.',
  'CANCELLED': 'Cancelled before dispatch.',
  'CANCELLED_CONFIRMED':
      'Cancellation cleanup independently reviewed. No test result was accepted.',
  'CANCEL_REQUESTED':
      'Cancellation requested. Device cleanup and termination are unconfirmed.',
  'BLOCKED':
      'No reviewed outcome. Check the worker, evidence and device cleanup.',
};

// Only the managed HTTP adapter constructs these from known API errors.
// Unexpected responses cannot establish whether an approval was accepted.
class MobileQueueLimit implements Exception {
  const MobileQueueLimit.tenant()
    : message =
          'Your organization has reached its active mobile job limit. Wait for an earlier job to finish or cancel it.',
      retryAfter = null;
  const MobileQueueLimit.full()
    : message = 'The mobile queue is full. Try again when a slot is available.',
      retryAfter = null;
  MobileQueueLimit.requests(String? seconds)
    : message = 'Mobile request limit reached.',
      retryAfter = Duration(seconds: _delay(seconds));

  static int _delay(String? value) {
    final seconds = int.tryParse(value ?? '', radix: 10);
    return seconds != null && seconds > 0 && seconds <= 86400 ? seconds : 60;
  }

  final String message;
  final Duration? retryAfter;
  String get guidance => retryAfter == null
      ? message
      : '$message Try again in ${retryAfter!.inSeconds} seconds.';
}

class _Profile {
  const _Profile(
    this.id,
    this.platform,
    this.build,
    this.flow,
    this.definition,
  );
  final String id, platform, build, flow, definition;
  String get label => '${platform == 'ios' ? 'iOS' : 'Android'} · $id';

  static List<_Profile> catalog(Object? raw, {required bool managed}) {
    if (raw is! Map ||
        raw.length != 5 ||
        raw['schemaVersion'] is! int ||
        raw['schemaVersion'] != 1 ||
        raw['scope'] !=
            (managed
                ? 'MANAGED_MOBILE_PROFILES'
                : 'OPERATOR_MOBILE_PROFILES') ||
        raw['productionReady'] != false ||
        raw['deploymentAuthorized'] != false ||
        raw['profiles'] is! List ||
        (raw['profiles'] as List).length > 500) {
      throw const FormatException('Invalid mobile catalog');
    }
    final ids = <String>{};
    final definitions = <String>{};
    final profiles = <_Profile>[];
    for (final row in raw['profiles'] as List) {
      if (row is! Map ||
          row.length != 5 ||
          row['profileId'] is! String ||
          !_identifier.hasMatch(row['profileId']) ||
          !ids.add(row['profileId']) ||
          !['android', 'ios'].contains(row['platform']) ||
          [
            'buildSha256',
            'flowSha256',
            'definitionSha256',
          ].any((key) => row[key] is! String || !_digest.hasMatch(row[key])) ||
          !definitions.add(row['definitionSha256'])) {
        throw const FormatException('Invalid mobile profile');
      }
      profiles.add(
        _Profile(
          row['profileId'],
          row['platform'],
          row['buildSha256'],
          row['flowSha256'],
          row['definitionSha256'],
        ),
      );
    }
    return profiles;
  }
}

class OperatorMobileQueue extends MobileQueue {
  const OperatorMobileQueue({super.key, required super.request})
    : super._local();
}

class MobileQueue extends StatefulWidget {
  const MobileQueue._local({super.key, required this.request})
    : managed = false;
  const MobileQueue.managed({super.key, required this.request})
    : managed = true;
  final bool managed;
  final JobRequest request;
  @override
  State<MobileQueue> createState() => _MobileQueueState();
}

class _MobileQueueState extends State<MobileQueue>
    with AutomaticKeepAliveClientMixin {
  @override
  bool get wantKeepAlive => true;
  String get _path => widget.managed ? '/managed-mobile-jobs' : '/mobile-jobs';
  final _pending = <String, String>{};
  final _history = <String, ({String definition, String state})>{};
  final _recent = <String, String>{};
  final _id = TextEditingController();
  Timer? _timer;
  bool _busy = false;
  bool _pollDelayed = false;
  String _message =
      'Only registered mobile builds and test flows can be queued.';
  String? _state;
  List<_Profile> _profiles = [];
  _Profile? _selected;
  bool get _active => _state == 'QUEUED' || _state == 'RUNNING';
  bool get _uncertain => _state == 'UNCONFIRMED';

  Future<void> _load() async {
    if (_busy || _active || _uncertain) return;
    _timer?.cancel();
    setState(() {
      _busy = true;
      _profiles = [];
      _recent.clear();
      _selected = null;
      _id.clear();
      _state = null;
      _message = 'Loading mobile profiles...';
    });
    try {
      final catalog = _Profile.catalog(
        await widget.request('$_path/profiles', expectedStatus: 200),
        managed: widget.managed,
      );
      if (!mounted) return;
      setState(() {
        _profiles = catalog;
        _message = catalog.isEmpty
            ? 'No mobile profiles configured.'
            : 'Choose a profile and verify its build and flow digests.';
      });
    } on MobileQueueLimit catch (limit) {
      if (mounted) setState(() => _message = limit.guidance);
    } catch (_) {
      if (mounted)
        setState(
          () => _message = widget.managed
              ? 'Mobile profiles unavailable. Refresh capabilities to check access.'
              : 'Mobile profiles unavailable. Check local operator access and rack configuration.',
        );
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  // Use the same bindings and transition rules for both summaries and
  // details. Only a detail request can display a reviewed receipt.
  (String, String) _checkedJob(
    Object? data,
    _Profile profile, {
    String? expected,
    bool cancel = false,
  }) {
    if (data is! Map ||
        data['jobId'] is! String ||
        !_job.hasMatch(data['jobId']) ||
        (expected != null && data['jobId'] != expected) ||
        data['profileId'] != profile.id ||
        data['platform'] != profile.platform ||
        data['definitionSha256'] != profile.definition ||
        !_states.containsKey(data['state']) ||
        !data.containsKey('result') ||
        data.keys.any(
          (key) => !const {
            'jobId',
            'profileId',
            'platform',
            'definitionSha256',
            'state',
            'result',
          }.contains(key),
        )) {
      throw const FormatException('Job context mismatch');
    }
    final checkedId = data['jobId'] as String;
    final state = data['state'] as String;
    final result = data['result'];
    final pending = state == 'RUNNING' || state == 'QUEUED';
    final previous = _history[checkedId];
    if ((cancel && (pending || state == 'REVIEWED')) ||
        (previous != null &&
            (previous.definition != profile.definition ||
                !_validTransition(previous.state, state))) ||
        (pending
            ? result != null
            : result is! Map ||
                  result.length != 4 ||
                  !result.containsKey('reason') ||
                  result['status'] != state ||
                  result['productionReady'] != false ||
                  result['deploymentAuthorized'] != false ||
                  (state == 'CANCELLED_CONFIRMED' &&
                      result['reason'] !=
                          'Cancellation cleanup confirmed by reviewed offline maintenance') ||
                  (result['reason'] != null &&
                      (state == 'REVIEWED' || result['reason'] is! String)))) {
      throw const FormatException('Invalid mobile outcome');
    }
    return (checkedId, state);
  }

  Future<void> _loadRecent() async {
    final profile = _selected;
    if (!widget.managed || profile == null || _busy || _active || _uncertain)
      return;
    setState(() {
      _recent.clear();
      _state = null;
      _id.clear();
      _busy = true;
      _message = 'Loading recent mobile jobs...';
    });
    try {
      final data = await widget.request(
        '$_path/recent/${profile.definition}',
        expectedStatus: 200,
      );
      if (!mounted) return;
      if (data is! Map ||
          data.length != 7 ||
          data['schemaVersion'] is! int ||
          data['schemaVersion'] != 1 ||
          data['scope'] != 'MANAGED_MOBILE_RECENT' ||
          data['productionReady'] != false ||
          data['deploymentAuthorized'] != false ||
          data['profileId'] != profile.id ||
          data['definitionSha256'] != profile.definition ||
          data['jobs'] is! List ||
          (data['jobs'] as List).length > 10) {
        throw const FormatException('Invalid mobile history');
      }
      // Validate the entire page before changing the known job states.
      final jobs = <String, String>{};
      for (final row in data['jobs'] as List) {
        final (id, state) = _checkedJob(row, profile);
        if (jobs.containsKey(id))
          throw const FormatException('Duplicate mobile job');
        jobs[id] = state;
      }
      setState(() {
        _recent.addAll(jobs);
        for (final entry in jobs.entries) {
          _history[entry.key] = (
            definition: profile.definition,
            state: entry.value,
          );
        }
        _message = jobs.isEmpty
            ? 'No recent jobs for this mobile profile.'
            : 'Newest jobs first. Open a job to check its current state.';
      });
    } on MobileQueueLimit catch (limit) {
      if (mounted) setState(() => _message = limit.guidance);
    } catch (_) {
      if (mounted)
        setState(
          () => _message = 'Recent mobile jobs unavailable or inconsistent.',
        );
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _openRecent(String id) async {
    final state = _recent[id];
    if (!widget.managed || state == null || _busy || _active || _uncertain)
      return;
    _id.text = id;
    // Preserve the dispatch lock if a poll of a live job is interrupted.
    if (state == 'QUEUED' || state == 'RUNNING') _state = 'UNCONFIRMED';
    await _request();
  }

  Future<void> _request({bool submit = false, bool cancel = false}) async {
    final profile = _selected;
    if (_busy ||
        profile == null ||
        (!cancel && _pollDelayed) ||
        (submit && (_active || _uncertain)) ||
        (cancel && !_active))
      return;
    final expected = submit ? null : _id.text.trim();
    if (!submit && !_job.hasMatch(expected!)) {
      setState(() => _message = 'Enter a valid mobile job ID.');
      return;
    }
    _timer?.cancel();
    setState(() {
      _busy = true;
      _pollDelayed = false;
      _recent.clear();
      if (submit) _id.clear();
      _message = submit
          ? 'Submitting the approved profile...'
          : cancel
          ? 'Requesting cancellation...'
          : 'Checking the mobile job...';
    });
    try {
      final Object? data;
      if (submit) {
        final requestId = _pending.putIfAbsent(profile.definition, () {
          final random = Random.secure();
          return List.generate(
            16,
            (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0'),
          ).join();
        });
        data = await widget.request(
          _path,
          expectedStatus: 202,
          body: {
            'profileId': profile.id,
            'definitionSha256': profile.definition,
            'requestId': requestId,
          },
        );
      } else {
        data = await widget.request(
          '$_path/$expected${cancel ? '/cancel' : ''}',
          expectedStatus: 200,
          body: cancel ? {} : null,
        );
      }
      if (!mounted) return;
      final (checkedId, state) = _checkedJob(
        data,
        profile,
        expected: expected,
        cancel: cancel,
      );
      setState(() {
        _history[checkedId] = (definition: profile.definition, state: state);
        if (submit) _pending.remove(profile.definition);
        _id.text = checkedId;
        _state = state;
        _message = _states[state]!;
      });
      if (_active) _timer = Timer(const Duration(seconds: 5), () => _request());
    } on MobileQueueLimit catch (limit) {
      if (!mounted) return;
      final delay = limit.retryAfter;
      setState(() {
        // Only a status GET can be retried automatically. A throttled POST
        // keeps its original approval key, or leaves cancellation available.
        if (submit) _state = null;
        if (!submit && !cancel && delay != null && (_active || _uncertain)) {
          _pollDelayed = true;
          _message =
              '${limit.message} Checking again in ${delay.inSeconds} seconds.';
          _timer = Timer(delay, () {
            _pollDelayed = false;
            _request();
          });
        } else {
          _message = cancel
              ? 'Cancellation unconfirmed. ${limit.guidance}'
              : limit.guidance;
        }
      });
    } catch (_) {
      if (!mounted) return;
      setState(() {
        _state = submit
            ? null
            : (_active || _uncertain)
            ? 'UNCONFIRMED'
            : null;
        _message = submit
            ? 'Submission unconfirmed. Retrying this profile in this session reuses the request ID.'
            : 'Job unavailable or inconsistent. Refresh to confirm its state.';
      });
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  // The rack may later withdraw a reviewed receipt, but final cancellations
  // and failures cannot become successes by polling or reentering the ID.
  bool _validTransition(String previous, String next) => switch (previous) {
    'QUEUED' => true,
    'RUNNING' => next != 'QUEUED' && next != 'CANCELLED',
    'CANCEL_REQUESTED' =>
      next == 'CANCEL_REQUESTED' ||
          next == 'CANCELLED_CONFIRMED' ||
          next == 'BLOCKED',
    'CANCELLED_CONFIRMED' =>
      next == 'CANCELLED_CONFIRMED' || next == 'BLOCKED',
    'REVIEWED' => next == 'REVIEWED' || next == 'BLOCKED',
    _ => previous == next,
  };

  @override
  void dispose() {
    _timer?.cancel();
    _id.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    super.build(context);
    final current = _selected;
    final locked = _busy || _active || _uncertain;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          'Mobile test queue',
          style: Theme.of(context).textTheme.titleLarge,
        ),
        OutlinedButton(
          onPressed: locked ? null : _load,
          child: Text(
            widget.managed
                ? 'Load approved mobile profiles'
                : 'Load operator mobile profiles',
          ),
        ),
        if (_profiles.isNotEmpty)
          DropdownButton<_Profile>(
            isExpanded: true,
            itemHeight: null,
            value: current,
            hint: const Text(
              'Select a mobile profile',
              overflow: TextOverflow.ellipsis,
            ),
            items: [
              for (final item in _profiles)
                DropdownMenuItem(
                  value: item,
                  child: Text(
                    item.label,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
            ],
            onChanged: locked
                ? null
                : (value) => setState(() {
                    _selected = value;
                    _recent.clear();
                    _state = null;
                    _id.clear();
                    _message =
                        'Review both digests before starting a device test.';
                  }),
          ),
        if (current != null) ...[
          if (widget.managed)
            SelectableText('Approved profile\n${current.label}'),
          SelectableText('Build SHA-256\n${current.build}'),
          SelectableText('Flow SHA-256\n${current.flow}'),
          FilledButton(
            onPressed: locked ? null : () => _request(submit: true),
            child: const Text('Approve and queue mobile test'),
          ),
          TextField(
            controller: _id,
            readOnly: locked,
            decoration: const InputDecoration(labelText: 'Mobile job ID'),
            onChanged: (_) => setState(() {
              _recent.clear();
              _state = null;
              _message = 'Refresh to inspect this mobile job.';
            }),
          ),
          Wrap(
            spacing: 12,
            runSpacing: 8,
            children: [
              if (widget.managed)
                OutlinedButton(
                  onPressed: locked ? null : _loadRecent,
                  child: const Text('Recent jobs'),
                ),
              OutlinedButton(
                onPressed: _busy || _pollDelayed ? null : () => _request(),
                child: const Text('Refresh mobile job'),
              ),
              OutlinedButton(
                onPressed: _busy || !_active
                    ? null
                    : () => _request(cancel: true),
                child: const Text('Cancel mobile job'),
              ),
            ],
          ),
        ],
        if (_busy) const LinearProgressIndicator(),
        Semantics(liveRegion: true, child: Text(_message)),
        for (final entry in _recent.entries)
          OutlinedButton(
            onPressed: locked ? null : () => _openRecent(entry.key),
            child: Text(
              'Open ${entry.key}\n${entry.value}',
              textAlign: TextAlign.center,
            ),
          ),
      ],
    );
  }
}
