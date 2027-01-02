import 'package:flutter/material.dart';

final _digest = RegExp(r'^[a-f0-9]{64}$');
final _name = RegExp(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$');

class ReviewedOffer {
  const ReviewedOffer._(
    this.project,
    this.profile,
    this.revision,
    this.definition,
    this.approval,
    this.hold,
    this.timeout,
    this.isPython,
  );

  final String project, profile, revision, definition, approval;
  final int hold, timeout;
  final bool isPython;

  String get requestKey => [project, profile, revision, definition, approval].join('|');

  static List<ReviewedOffer> catalog(Object? data) {
    if (data is! Map ||
        data['schemaVersion'] != 1 ||
        !['REGISTERED_REVIEWED_NODE_PROFILES','REGISTERED_REVIEWED_PYTHON_PROJECT_PROFILES'].contains(data['scope']) ||
        data['productionReady'] != false ||
        data['deploymentAuthorized'] != false ||
        data['profiles'] is! List ||
        (data['profiles'] as List).length > 500) {
      throw const FormatException('Invalid VM catalog');
    }
    final profiles = <String>{};
    final isPython = data['scope'] == 'REGISTERED_REVIEWED_PYTHON_PROJECT_PROFILES';
    return [
      for (final raw in data['profiles'] as List)
        _parse(raw, profiles, isPython),
    ];
  }

  static ReviewedOffer _parse(
    Object? value,
    Set<String> profiles,
    bool isPython,
  ) {
    if (value is! Map ||
        value['environmentId'] != (isPython ? 'qemu-python-project-v1' : 'qemu-node-v1') ||
        value['runStatus'] != 'NOT_EXECUTED' ||
        value['memoryMiB'] != (isPython ? 512 : 1024) ||
        (isPython && (value['childMemoryMiB'] != 256 || value['testKind'] != 'python-standard-library-unittest')) ||
        value['cpus'] != 1) {
      throw const FormatException('Invalid VM configuration');
    }
    String field(String key, RegExp pattern) {
      final text = value[key];
      if (text is! String || !pattern.hasMatch(text))
        throw FormatException(key);
      return text;
    }

    final project = field('project', _name);
    final profile = field('profileId', _name);
    final hold = value['maximumCreditHold'];
    final timeout = value['testTimeoutMs'];
    if (!profiles.add(profile) ||
        hold is! int ||
        hold < 0 ||
        hold > 180000 ||
        timeout is! int ||
        timeout < 100 ||
        timeout > 120000 ||
        (isPython && (hold != 180000 || timeout != 15000))) {
      throw const FormatException('Invalid VM limits or duplicate entry');
    }
    return ReviewedOffer._(
      project,
      profile,
      field('revisionSha256', _digest),
      field('definitionSha256', _digest),
      field('approvalSha256', _digest),
      hold,
      timeout,
      isPython,
    );
  }
}

class ReviewedSelection extends StatelessWidget {
  const ReviewedSelection({
    super.key,
    required this.offers,
    required this.selected,
    required this.onChanged,
    required this.load,
  });
  final List<ReviewedOffer> offers;
  final ReviewedOffer? selected;
  final ValueChanged<ReviewedOffer?>? onChanged;
  final VoidCallback? load;

  @override
  Widget build(BuildContext context) {
    final offer = selected;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        OutlinedButton.icon(
          onPressed: load,
          icon: const Icon(Icons.refresh),
          label: const Text('Load approved VM projects'),
        ),
        if (offers.isNotEmpty)
          DropdownButton<ReviewedOffer>(
            isExpanded: true,
            hint: const Text('Choose an approved project'),
            value: offer,
            onChanged: onChanged,
            items: [
              for (final entry in offers)
                DropdownMenuItem(
                  value: entry,
                  child: Text(offers.where((candidate) => candidate.project == entry.project).length > 1
                      ? '${entry.project} (${entry.profile})' : entry.project, overflow: TextOverflow.ellipsis),
                ),
            ],
          ),
        if (offer != null) ...[
          SelectableText(
            'Project: ${offer.project}\nRevision: ${offer.revision}\nProfile: ${offer.profile}\nDefinition: ${offer.definition}',
          ),
          Text(
            offer.isPython
                ? 'Approved Python unittest project · QEMU · 1 CPU · 512 MiB VM / 256 MiB child · network disabled\nTest timeout: ${offer.timeout} ms'
                : 'Node.js tests · QEMU · 1 CPU · 1024 MiB · network disabled\nTest timeout: ${offer.timeout} ms',
          ),
          Text(
            offer.hold == 0
                ? 'Execution credits disabled.'
                : 'Maximum hold: ${offer.hold} credits. Verified guest time costs one credit per millisecond. Unresolved charges stay on hold.',
          ),
        ],
      ],
    );
  }
}
