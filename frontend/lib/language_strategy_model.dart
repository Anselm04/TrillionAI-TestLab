// Strict, read-only catalog and strategy contract. No execution controls.
const strategyGoals = <String, String>{
  'SYNTAX': 'Syntax',
  'SEMANTIC': 'Language understanding',
  'EXECUTION': 'Execution planning',
  'FORMAL': 'Mathematical verification',
  'SECURITY': 'Security review',
  'WHOLE_SYSTEM': 'Whole-system review',
  'DIFFERENTIAL': 'Differential testing',
  'NUMERICAL': 'Numerical testing',
};
const _goals = <String, List<String>>{
  'SYNTAX': ['LANG-01', 'LANG-02', 'LANG-03'],
  'SEMANTIC': ['LANG-02', 'LANG-05', 'LANG-06', 'LANG-07', 'LANG-08'],
  'EXECUTION': ['LANG-02', 'LANG-04', 'LANG-16', 'LANG-39', 'LANG-47'],
  'FORMAL': ['LANG-05', 'LANG-07', 'LANG-17', 'LANG-29', 'LANG-34', 'LANG-35'],
  'SECURITY': [
    'LANG-05',
    'LANG-10',
    'LANG-11',
    'LANG-13',
    'LANG-43',
    'LANG-46',
  ],
  'WHOLE_SYSTEM': ['LANG-08', 'LANG-09', 'LANG-25', 'LANG-49', 'LANG-50'],
  'DIFFERENTIAL': ['LANG-04', 'LANG-16', 'LANG-30', 'LANG-31', 'LANG-32'],
  'NUMERICAL': ['LANG-05', 'LANG-16', 'LANG-30', 'LANG-36'],
};
const _statuses = {
  'FULLY_IMPLEMENTED_VERIFIED',
  'PARTIALLY_IMPLEMENTED',
  'NOT_IMPLEMENTED',
  'IMPLEMENTED_UNVERIFIED',
  'UNASSESSED',
  'NOT_APPLICABLE',
  'EXTERNALLY_BLOCKED',
};
const strategyDispositions = <String, String>{
  'EXTERNAL_BLOCKER': 'External blocker',
  'IMPLEMENT_OR_AUDIT': 'Implement or audit',
  'QUALIFY_CANDIDATE': 'Qualify candidate',
  'REVALIDATE_REGISTERED_PROFILE': 'Revalidate existing profile',
};
final strategyRevision = RegExp(r'^[a-f0-9]{64}$');
final _id = RegExp(r'^[a-z0-9][a-z0-9-]{0,63}$');
final _profileId = RegExp(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$');
bool _text(Object? x, int max) =>
    x is String &&
    x.isNotEmpty &&
    x.length <= max &&
    !x.contains(RegExp(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]'));
Never _invalid() =>
    throw const FormatException('Invalid language planning response');

class LanguageChoice {
  const LanguageChoice(this.id, this.label);
  final String id, label;
}

List<LanguageChoice> parseLanguageChoices(Object? value) {
  if (value is! Map ||
      value['schemaVersion'] != 1 ||
      value['scope'] != 'DECLARED_IDENTIFICATION_CATALOG' ||
      value['productionReady'] != false ||
      value['semanticAnalysis'] != 'NOT_IMPLEMENTED' ||
      value['languages'] is! List)
    _invalid();
  final rows = value['languages'] as List;
  if (rows.isEmpty || rows.length > 64) _invalid();
  final seen = <String>{}, choices = <LanguageChoice>[];
  for (final row in rows) {
    if (row is! Map ||
        row['id'] is! String ||
        !_id.hasMatch(row['id'] as String) ||
        !_text(row['label'], 80) ||
        !seen.add(row['id'] as String))
      _invalid();
    choices.add(LanguageChoice(row['id'] as String, row['label'] as String));
  }
  return List.unmodifiable(choices);
}

class StrategyStage {
  const StrategyStage(
    this.requirement,
    this.status,
    this.disposition,
    this.scope,
    this.profiles,
  );
  final String requirement, status, disposition, scope;
  final List<String> profiles;
}

class LanguageStrategyPlan {
  const LanguageStrategyPlan(
    this.revision,
    this.status,
    this.digest,
    this.stages,
  );
  final String revision, status, digest;
  final List<StrategyStage> stages;
  static LanguageStrategyPlan parse(
    Object? value, {
    required String language,
    required String goal,
    required String revision,
  }) {
    final expected = _goals[goal];
    if (expected == null ||
        !_id.hasMatch(language) ||
        !strategyRevision.hasMatch(revision) ||
        value is! Map ||
        value['schemaVersion'] != 1 ||
        value['languageId'] != language ||
        value['goal'] != goal ||
        value['revisionSha256'] != revision ||
        !{'GAPS_REMAIN', 'REVIEW_REQUIRED'}.contains(value['status']) ||
        value['strategySha256'] is! String ||
        !strategyRevision.hasMatch(value['strategySha256'] as String) ||
        [
          'executed',
          'customerExecutionAuthorized',
          'cacheReuseAuthorized',
          'productionReady',
          'deploymentAuthorized',
        ].any((k) => value[k] != false) ||
        value['stages'] is! List)
      _invalid();
    final rows = value['stages'] as List;
    if (rows.length != expected.length) _invalid();
    final stages = <StrategyStage>[];
    for (var i = 0; i < rows.length; i++) {
      final row = rows[i];
      if (row is! Map ||
          row['requirementId'] != expected[i] ||
          !_statuses.contains(row['requirementStatus']) ||
          !strategyDispositions.containsKey(row['disposition']) ||
          !_text(row['scope'], 8192) ||
          row['liveToolStatus'] != 'NOT_CHECKED' ||
          row['profiles'] is! List)
        _invalid();
      final profiles = row['profiles'] as List;
      if (profiles.length > 128) _invalid();
      final ids = <String>[];
      for (final p in profiles) {
        if (p is! Map ||
            p['profileId'] is! String ||
            !_profileId.hasMatch(p['profileId'] as String) ||
            p['requiresFreshVerification'] != true ||
            !{
              'PARTIAL',
              'FIXTURE_QUALIFIED',
              'NOT_QUALIFIED',
              'IMPLEMENTED_UNVERIFIED',
              'NOT_IMPLEMENTED',
              'EXTERNALLY_BLOCKED',
              'UNSUPPORTED',
            }.contains(p['qualification']) ||
            !_text(p['implementation'], 256))
          _invalid();
        ids.add(p['profileId'] as String);
      }
      final status = row['requirementStatus'] as String,
          disposition = row['disposition'] as String;
      final calculated = status == 'EXTERNALLY_BLOCKED'
          ? 'EXTERNAL_BLOCKER'
          : profiles.isEmpty
          ? 'IMPLEMENT_OR_AUDIT'
          : profiles.any(
              (p) => (p as Map)['qualification'] != 'FIXTURE_QUALIFIED',
            )
          ? 'QUALIFY_CANDIDATE'
          : 'REVALIDATE_REGISTERED_PROFILE';
      if (disposition != calculated) _invalid();
      stages.add(
        StrategyStage(
          expected[i],
          status,
          disposition,
          row['scope'] as String,
          List.unmodifiable(ids),
        ),
      );
    }
    final gap = stages.any(
      (s) =>
          s.disposition == 'IMPLEMENT_OR_AUDIT' ||
          s.disposition == 'EXTERNAL_BLOCKER',
    );
    if (value['status'] != (gap ? 'GAPS_REMAIN' : 'REVIEW_REQUIRED'))
      _invalid();
    return LanguageStrategyPlan(
      revision,
      value['status'] as String,
      value['strategySha256'] as String,
      List.unmodifiable(stages),
    );
  }
}

class LanguageCoverageRow {
  const LanguageCoverageRow(this.id, this.title, this.status, this.scope);
  final String id, title, status, scope;
}

class LanguageCoverageSnapshot {
  const LanguageCoverageSnapshot(
    this.language,
    this.rows,
    this.partial,
    this.unassessed,
    this.verified,
  );
  final String language;
  final List<LanguageCoverageRow> rows;
  final int partial, unassessed, verified;
  static LanguageCoverageSnapshot parse(Object? value, String language) {
    if (!_id.hasMatch(language) ||
        value is! Map ||
        value['schemaVersion'] != 1 ||
        value['scope'] != 'REGISTERED_LANGUAGE_REQUIREMENT_TRACE' ||
        value['productionReady'] != false ||
        value['languages'] is! List ||
        value['languages'].length != 1 ||
        value['requirements'] is! List ||
        value['requirements'].length != 50 ||
        value['summary'] is! Map)
      _invalid();
    final selected = value['languages'][0],
        definitions = value['requirements'] as List,
        summary = value['summary'] as Map;
    if (selected is! Map ||
        selected['id'] != language ||
        selected['customerRunStatus'] != 'NOT_EXECUTED' ||
        selected['requirements'] is! List ||
        selected['requirements'].length != 50 ||
        summary['total'] != 50 ||
        summary['counts'] is! Map ||
        summary['verified'] is! Map)
      _invalid();
    final rows = selected['requirements'] as List,
        counts = Map<String, int>.fromEntries(
          _statuses.map((s) => MapEntry(s, 0)),
        ),
        parsed = <LanguageCoverageRow>[];
    for (var i = 0; i < 50; i++) {
      final id = 'LANG-${(i + 1).toString().padLeft(2, '0')}',
          definition = definitions[i],
          row = rows[i];
      if (definition is! Map ||
          definition['id'] != id ||
          !_text(definition['requirement'], 256) ||
          row is! Map ||
          row['id'] != id ||
          !_statuses.contains(row['status']) ||
          !_text(row['scope'], 8192) ||
          row['evidence'] is! List)
        _invalid();
      final status = row['status'] as String;
      counts[status] = counts[status]! + 1;
      parsed.add(
        LanguageCoverageRow(
          id,
          definition['requirement'] as String,
          status,
          row['scope'] as String,
        ),
      );
    }
    final supplied = summary['counts'] as Map,
        verified = summary['verified'] as Map;
    final expectedVerified = counts['FULLY_IMPLEMENTED_VERIFIED']!,
        applicable = 50 - counts['NOT_APPLICABLE']!;
    if (supplied.length != counts.length ||
        counts.entries.any((e) => supplied[e.key] != e.value) ||
        summary['applicable'] != applicable ||
        verified['numerator'] != expectedVerified ||
        verified['denominator'] != applicable)
      _invalid();
    return LanguageCoverageSnapshot(
      language,
      List.unmodifiable(parsed),
      counts['PARTIALLY_IMPLEMENTED']!,
      counts['UNASSESSED']!,
      expectedVerified,
    );
  }
}
