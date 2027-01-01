// A reference contains no verdict. Opening it always requires fresh evidence.
class RecentExecution {
  const RecentExecution._(
    this.id,
    this.project,
    this.profile,
    this.revision,
    this.definition,
  );

  final String id, project, profile, revision, definition;

  static final _id = RegExp(
    r'^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$',
  );
  static final _name = RegExp(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$');
  static final _sha = RegExp(r'^[a-f0-9]{64}$');

  bool matches(Map data) =>
      data['runId'] == id &&
      data['profileId'] == profile &&
      data['revisionSha256'] == revision &&
      data['definitionSha256'] == definition;

  static List<RecentExecution> parse(Object? data) {
    if (data is! Map ||
        data.length != 5 ||
        data['schemaVersion'] != 1 ||
        data['scope'] != 'RECENT_EXECUTION_REFERENCES' ||
        data['productionReady'] != false ||
        data['deploymentAuthorized'] != false ||
        data['jobs'] is! List ||
        (data['jobs'] as List).length > 50) {
      throw const FormatException('Invalid recent execution list');
    }
    final seen = <String>{};
    final entries = <RecentExecution>[];
    for (final row in data['jobs'] as List) {
      if (row is! Map || row.length != 5) {
        throw const FormatException('Invalid job reference');
      }
      String field(String key, RegExp pattern) {
        final value = row[key];
        if (value is! String || !pattern.hasMatch(value)) {
          throw const FormatException('Invalid reference field');
        }
        return value;
      }

      final id = field('runId', _id);
      if (!seen.add(id)) throw const FormatException('Duplicate job');
      entries.add(
        RecentExecution._(
          id,
          field('project', _name),
          field('profileId', _name),
          field('revisionSha256', _sha),
          field('definitionSha256', _sha),
        ),
      );
    }
    return List.unmodifiable(entries);
  }
}
