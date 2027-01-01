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
  'CANCEL_REQUESTED':
      'Cancellation requested. Device cleanup and termination are unconfirmed.',
  'BLOCKED':
      'No reviewed outcome. Check the worker, evidence and device cleanup.',
};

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

  static List<_Profile> catalog(Object? raw) {
    if (raw is! Map ||
        raw['schemaVersion'] != 1 ||
        raw['scope'] != 'OPERATOR_MOBILE_PROFILES' ||
        raw['productionReady'] != false ||
        raw['deploymentAuthorized'] != false ||
        raw['profiles'] is! List ||
        (raw['profiles'] as List).length > 500) {
      throw const FormatException('Invalid mobile catalog');
    }
    final ids = <String>{};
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
          ].any((key) => row[key] is! String || !_digest.hasMatch(row[key]))) {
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

class OperatorMobileQueue extends StatefulWidget {
  const OperatorMobileQueue({super.key, required this.request});
  final JobRequest request;
  @override
  State<OperatorMobileQueue> createState() => _OperatorMobileQueueState();
}

class _OperatorMobileQueueState extends State<OperatorMobileQueue>
    with AutomaticKeepAliveClientMixin {
  @override
  bool get wantKeepAlive => true;
  final _pending = <String, String>{};
  final _id = TextEditingController();
  Timer? _timer;
  bool _busy = false;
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
      _selected = null;
      _id.clear();
      _state = null;
      _message = 'Loading mobile profiles...';
    });
    try {
      final catalog = _Profile.catalog(
        await widget.request('/mobile-jobs/profiles', expectedStatus: 200),
      );
      if (!mounted) return;
      setState(() {
        _profiles = catalog;
        _message = catalog.isEmpty
            ? 'No mobile profiles configured.'
            : 'Choose a profile and verify its build and flow digests.';
      });
    } catch (_) {
      if (mounted)
        setState(
          () => _message =
              'Mobile profiles unavailable. Check local operator access and rack configuration.',
        );
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _request({bool submit = false, bool cancel = false}) async {
    final profile = _selected;
    if (_busy ||
        profile == null ||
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
          '/mobile-jobs',
          expectedStatus: 202,
          body: {
            'profileId': profile.id,
            'definitionSha256': profile.definition,
            'requestId': requestId,
          },
        );
      } else {
        data = await widget.request(
          '/mobile-jobs/$expected${cancel ? '/cancel' : ''}',
          expectedStatus: 200,
          body: cancel ? {} : null,
        );
      }
      if (!mounted) return;
      if (data is! Map ||
          data['jobId'] is! String ||
          !_job.hasMatch(data['jobId']) ||
          (expected != null && data['jobId'] != expected) ||
          data['profileId'] != profile.id ||
          data['platform'] != profile.platform ||
          data['definitionSha256'] != profile.definition ||
          !_states.containsKey(data['state']) ||
          data['deploymentAuthorized'] == true ||
          data['productionReady'] == true) {
        throw const FormatException('Job context mismatch');
      }
      final checkedId = data['jobId'] as String;
      final state = data['state'] as String;
      final result = data['result'];
      final pending = state == 'RUNNING' || state == 'QUEUED';
      if ((cancel && pending) ||
          (pending
              ? result != null
              : result is! Map ||
                    result['status'] != state ||
                    result['productionReady'] != false ||
                    result['deploymentAuthorized'] != false ||
                    (state == 'REVIEWED' && result['reason'] != null))) {
        throw const FormatException('Invalid mobile outcome');
      }
      setState(() {
        if (submit) _pending.remove(profile.definition);
        _id.text = checkedId;
        _state = state;
        _message = _states[state]!;
      });
      if (_active) _timer = Timer(const Duration(seconds: 5), () => _request());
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
          child: const Text('Load operator mobile profiles'),
        ),
        if (_profiles.isNotEmpty)
          DropdownButton<_Profile>(
            isExpanded: true,
            value: current,
            hint: const Text('Select a mobile profile'),
            items: [
              for (final item in _profiles)
                DropdownMenuItem(
                  value: item,
                  child: Text(item.label, overflow: TextOverflow.ellipsis),
                ),
            ],
            onChanged: locked
                ? null
                : (value) => setState(() {
                    _selected = value;
                    _state = null;
                    _id.clear();
                    _message =
                        'Review both digests before starting a device test.';
                  }),
          ),
        if (current != null) ...[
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
              _state = null;
              _message = 'Refresh to inspect this mobile job.';
            }),
          ),
          Wrap(
            spacing: 12,
            runSpacing: 8,
            children: [
              OutlinedButton(
                onPressed: _busy ? null : () => _request(),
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
      ],
    );
  }
}
