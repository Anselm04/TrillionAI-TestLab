import assert from 'node:assert/strict';
import test from 'node:test';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
import {analyzeQuerySource} from '../src/query-language-frontends.js';
import {analyzeScriptSource} from '../src/scripting-language-frontends.js';
import {analyzeSystemsSource} from '../src/systems-language-frontends.js';

const samples = [
  ['c', 'int pick(int n) {\n  return n;\n}\n', 'pick.c', 'pick'],
  ['cpp', 'int pick(int n) {\n  return n;\n}\n', 'pick.cpp', 'pick'],
  ['rust', 'fn pick(n: i32) -> i32 {\n  n\n}\n', 'pick.rs', 'pick'],
  ['java', 'public class Sample {\n  public static int pick(int n) {\n    return n;\n  }\n}\n', 'Sample.java', 'pick'],
  ['php', '<?php\nfunction pick($n) {\n  return $n;\n}\n', 'pick.php', 'pick'],
  ['ruby', 'def pick(n)\n  if n > 0\n    return 1\n  else\n    return 0\n  end\nend\n', 'pick.rb', 'pick'],
  ['lua', 'function pick(n)\n  return n\nend\n', 'pick.lua', 'pick'],
];

test('registered declaration ranges contain the declared name', () => {
  for (const [language, source, path, name] of samples) {
    const report = ['php', 'ruby', 'lua'].includes(language)
      ? analyzeScriptSource(language, source, path)
      : analyzeSystemsSource(language, source, path);
    assert.equal(report.status, 'PARSED', language);
    const symbol = report.symbols.find(item => item.name === name);
    assert.ok(symbol.startByte >= 0 && symbol.endByte <= source.length, language);
    assert.ok(source.slice(symbol.startByte, symbol.endByte).includes(name), language);
    assert.ok(report.completedCapabilities.includes('DECLARATION_RANGES'), language);
  }
  const shell = 'count=0\n';
  const script = analyzeSystemsSource('shell', shell, 'count.sh');
  const symbol = script.symbols.find(item => item.name === 'script');
  assert.equal(symbol.startByte, 0);
  assert.equal(symbol.endByte, shell.length);
  const sql = 'SELECT name FROM people WHERE age > 17\n';
  const query = analyzeQuerySource('sql', sql, 'people.sql');
  assert.equal(query.status, 'PARSED');
  const table = query.symbols.find(item => item.kind === 'TABLE');
  assert.equal(sql.slice(table.startByte, table.endByte), 'people');
});

test('a parameter read keeps one syntactic definition candidate', () => {
  const source = 'int pick(int n) {\n  return n;\n}\n';
  const report = analyzeSystemsSource('c', source, 'pick.c');
  const read = report.dataFlow.reads.find(item => item.name === 'n');
  assert.equal(read.unique, true);
  assert.equal(read.definitions[0].id, 'p:n');
  assert.equal(source.slice(read.startByte, read.endByte), 'n');
  const lua = analyzeScriptSource('lua', 'function pick(n)\n  return n\nend\n', 'pick.lua');
  const name = lua.dataFlow.reads.find(item => item.name === 'n');
  assert.equal(name.unique, true);
  assert.equal(name.definitions[0].kind, 'PARAMETER');
});

test('exact range profiles are no longer externally blocked', () => {
  const trace = languageRequirementTrace();
  for (const id of ['c', 'cpp', 'rust', 'javascript', 'typescript', 'webassembly', 'go', 'java', 'php', 'ruby', 'shell', 'sql', 'lua']) {
    assert.equal(trace.languages.find(language => language.id === id).requirements.find(row => row.id === 'LANG-03').status, 'PARTIALLY_IMPLEMENTED', id);
  }
  for (const id of ['c', 'cpp', 'rust', 'java', 'shell', 'php', 'ruby', 'lua']) {
    const row = trace.languages.find(language => language.id === id).requirements.find(item => item.id === 'LANG-06');
    assert.equal(row.status, 'PARTIALLY_IMPLEMENTED', id);
    assert.ok(row.evidence.some(item => item.profileId.endsWith('-intra-file-bindings')), id);
  }
  assert.equal(trace.summary.counts.FULLY_IMPLEMENTED_VERIFIED, 0);
  assert.equal(trace.productionReady, false);
});
