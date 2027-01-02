import 'package:flutter/material.dart';

import 'reviewed_jobs.dart';
import 'language_strategy_model.dart';

class LanguageStrategy extends StatefulWidget {
  const LanguageStrategy({
    super.key,
    required this.request,
    required this.scopeIdentity,
  });
  final JobRequest request;
  final String Function() scopeIdentity;
  @override
  State<LanguageStrategy> createState() => _LanguageStrategyState();
}

class _LanguageStrategyState extends State<LanguageStrategy> {
  final revision = TextEditingController();
  List<LanguageChoice> languages = const [];
  String? language, error, scope;
  String goal = 'SEMANTIC';
  LanguageStrategyPlan? plan;
  LanguageCoverageSnapshot? coverage;
  bool busy = false;
  bool get current => scope == widget.scopeIdentity();

  void clearPlan() {
    setState(() {
      plan = null;
      error = null;
    });
  }

  Future<void> load() async {
    if (busy) return;
    final snapshot = widget.scopeIdentity();
    setState(() {
      busy = true;
      scope = snapshot;
      languages = const [];
      coverage = null;
      language = null;
      plan = null;
      error = null;
    });
    try {
      final choices = parseLanguageChoices(
        await widget.request('/languages', expectedStatus: 200),
      );
      if (mounted && snapshot == widget.scopeIdentity())
        setState(() {
          languages = choices;
          language = choices.first.id;
        });
    } catch (_) {
      if (mounted && snapshot == widget.scopeIdentity())
        setState(() => error = 'Language catalog unavailable or invalid.');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> select() async {
    if (busy || !current || language == null) return;
    final requested = revision.text.trim(),
        selected = language!,
        selectedGoal = goal,
        snapshot = widget.scopeIdentity();
    if (!strategyRevision.hasMatch(requested)) {
      setState(
        () => error =
            'Enter an exact 64-character lowercase source revision digest.',
      );
      return;
    }
    setState(() {
      busy = true;
      error = null;
      plan = null;
    });
    try {
      final data = await widget.request(
        '/languages/verification-strategy',
        expectedStatus: 200,
        body: {
          'languageId': selected,
          'goal': selectedGoal,
          'revisionSha256': requested,
        },
      );
      final parsed = LanguageStrategyPlan.parse(
        data,
        language: selected,
        goal: selectedGoal,
        revision: requested,
      );
      if (mounted &&
          snapshot == widget.scopeIdentity() &&
          selected == language &&
          selectedGoal == goal &&
          requested == revision.text.trim())
        setState(() => plan = parsed);
    } catch (_) {
      if (mounted && snapshot == widget.scopeIdentity())
        setState(() => error = 'Verification strategy unavailable or invalid.');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> inspectCoverage() async {
    if (busy || !current || language == null) return;
    final selected = language!, snapshot = widget.scopeIdentity();
    setState(() {
      busy = true;
      error = null;
      coverage = null;
    });
    try {
      final value = await widget.request(
        '/languages/$selected/requirements',
        expectedStatus: 200,
      );
      final parsed = LanguageCoverageSnapshot.parse(value, selected);
      if (mounted && snapshot == widget.scopeIdentity() && selected == language)
        setState(() => coverage = parsed);
    } catch (_) {
      if (mounted && snapshot == widget.scopeIdentity())
        setState(
          () => error = 'Language requirement trace unavailable or invalid.',
        );
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  void dispose() {
    revision.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final displayed = current ? plan : null;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          'Language verification planning',
          style: Theme.of(context).textTheme.headlineSmall,
        ),
        const Text(
          'Advisory planning only. Existing evidence requires fresh qualification for the selected revision.',
        ),
        OutlinedButton(
          onPressed: busy ? null : load,
          child: const Text('Load supported languages'),
        ),
        if (current && languages.isNotEmpty) ...[
          DropdownButtonFormField<String>(
            initialValue: language,
            decoration: const InputDecoration(labelText: 'Source language'),
            isExpanded: true,
            items: [
              for (final l in languages)
                DropdownMenuItem(value: l.id, child: Text(l.label)),
            ],
            onChanged: busy
                ? null
                : (v) {
                    setState(() {
                      language = v;
                      coverage = null;
                      plan = null;
                      error = null;
                    });
                  },
          ),
          OutlinedButton(
            onPressed: busy ? null : inspectCoverage,
            child: const Text('View language requirement coverage'),
          ),
          DropdownButtonFormField<String>(
            initialValue: goal,
            decoration: const InputDecoration(labelText: 'Verification goal'),
            isExpanded: true,
            items: [
              for (final g in strategyGoals.entries)
                DropdownMenuItem(value: g.key, child: Text(g.value)),
            ],
            onChanged: busy
                ? null
                : (v) {
                    if (v != null)
                      setState(() {
                        goal = v;
                        plan = null;
                        error = null;
                      });
                  },
          ),
          TextField(
            controller: revision,
            enabled: !busy,
            onChanged: (_) => clearPlan(),
            decoration: const InputDecoration(
              labelText: 'Source revision SHA-256',
            ),
          ),
          OutlinedButton(
            onPressed: busy ? null : select,
            child: const Text('Plan verification'),
          ),
        ],
        if (current && coverage != null)
          ExpansionTile(
            title: Text(
              'Language requirement coverage · ${coverage!.language}',
            ),
            subtitle: Text(
              '${coverage!.partial} partial · ${coverage!.unassessed} unassessed · ${coverage!.verified} verified',
            ),
            children: [
              const Text(
                '50 scoped requirements. This is not a product completion percentage. No customer run occurred.',
              ),
              for (final row in coverage!.rows)
                ExpansionTile(
                  title: Text('${row.id} · ${row.title}'),
                  subtitle: Text(row.status),
                  children: [
                    Padding(
                      padding: const EdgeInsets.all(12),
                      child: Text(row.scope),
                    ),
                  ],
                ),
            ],
          ),
        if (busy) const LinearProgressIndicator(),
        if (current && error != null)
          Semantics(liveRegion: true, child: Text(error!)),
        if (displayed != null) ...[
          Text(
            displayed.status == 'GAPS_REMAIN'
                ? 'Gaps remain'
                : 'Review required',
          ),
          SelectableText('Selected source revision: ${displayed.revision}'),
          const Text(
            'No tests executed, no tool availability confirmed and no production readiness established.',
          ),
          for (final stage in displayed.stages)
            ExpansionTile(
              title: Text(
                '${stage.requirement} · ${strategyDispositions[stage.disposition]}',
              ),
              subtitle: Text(
                '${stage.profiles.length} registered candidate profiles',
              ),
              children: [
                Padding(
                  padding: const EdgeInsets.all(12),
                  child: Text(stage.scope),
                ),
              ],
            ),
        ],
      ],
    );
  }
}
