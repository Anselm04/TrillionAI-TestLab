import 'dart:math';
import 'package:flutter/material.dart';
import 'reviewed_jobs.dart';

final _requestIdentifier = RegExp(r'^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$');

class AccountDeletion extends StatefulWidget {
  const AccountDeletion({super.key, required this.request});
  final JobRequest request;

  @override
  State<AccountDeletion> createState() => _AccountDeletionState();
}

class _AccountDeletionState extends State<AccountDeletion> {
  static const _path = '/account/deletion-request';
  bool busy = false;
  String? requestId;
  String? status;
  String? idempotencyKey;
  String? error;

  Future<void> read() => perform(() => widget.request(_path, expectedStatus: 200));

  Future<void> submit() async {
    final confirmed = await showDialog<bool>(context: context, builder: (context) => AlertDialog(
      title: const Text('Request deletion of TestLab data?'),
      content: const Text('This submits a request for review. Access and retained records follow the current TestLab policy.'),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('Keep account')),
        FilledButton(onPressed: () => Navigator.pop(context, true), child: const Text('Submit deletion request')),
      ],
    ));
    if (!mounted || confirmed != true) return;
    final random = Random.secure();
    idempotencyKey ??= List.generate(16, (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0')).join();
    await perform(() => widget.request(_path, expectedStatus: 202, body: {
      'requestId': idempotencyKey!, 'confirmation': 'REQUEST_TESTLAB_DELETION',
    }));
  }

  Future<void> cancel() {
    final selected = requestId;
    if (selected == null) return Future.value();
    return perform(() => widget.request('$_path/$selected/cancel', body: {}, expectedStatus: 200));
  }

  Future<void> perform(Future<Object?> Function() send) async {
    if (busy) return;
    setState(() { busy = true; error = null; });
    try {
      final response = await send();
      if (response is! Map || !['NO_REQUEST', 'REQUESTED', 'CANCELLED'].contains(response['status']) ||
          (response['status'] != 'NO_REQUEST' &&
            (response['id'] is! String || !_requestIdentifier.hasMatch(response['id'] as String)))) {
        throw const FormatException('Invalid request status');
      }
      if (mounted) setState(() {
        status = response['status'] as String;
        requestId = response['id'] as String?;
        if (status == 'CANCELLED') idempotencyKey = null;
      });
    } catch (_) {
      if (mounted) setState(() {
        status = null;
        requestId = null;
        error = 'Unable to confirm the deletion request status.';
      });
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  Widget build(BuildContext context) => Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
    Text('Account data', style: Theme.of(context).textTheme.headlineSmall),
    Wrap(spacing: 12, runSpacing: 8, children: [
      OutlinedButton(onPressed: busy ? null : read, child: const Text('Refresh deletion request')),
      if (status == 'REQUESTED')
        OutlinedButton(onPressed: busy ? null : cancel, child: const Text('Withdraw deletion request'))
      else
        OutlinedButton(onPressed: busy ? null : submit, child: const Text('Request TestLab data deletion')),
    ]),
    if (status == 'REQUESTED') const Text('Deletion requested. Awaiting review.'),
    if (status == 'CANCELLED') const Text('Deletion request withdrawn.'),
    if (status == 'NO_REQUEST') const Text('No deletion request on file.'),
    if (busy) const LinearProgressIndicator(),
    if (error != null) Text(error!),
  ]);
}
