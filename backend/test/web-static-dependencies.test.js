import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import test from 'node:test';
import {analyzeWebSource, resolveSubmittedWebDependencies} from '../src/web-static-dependencies.js';
import {analyzeSubmittedDependencies, compareSubmittedDependencyImpact} from '../src/submitted-dependency-impact.js';

const digest = value => createHash('sha256').update(value).digest('hex');
const asset = (path, source) => ({path, source});
const inventory = files => new Map(files.map(({path, source}) => [path, digest(source)]));
const excerpt = (source, range) => Buffer.from(source).subarray(range.startByte, range.endByte).toString();

test('HTML records parsed tree, duplicate IDs and exact resource range after multibyte text', () => {
  const source = '<!doctype html><title>🧪</title><link rel="stylesheet" href="styles/site.css">' +
    '<script src="app.js"></script><p id="value">one<p id="value">two';
  const result = analyzeWebSource('index.html', source);
  assert.equal(result.executed, false);
  assert.equal(result.status, 'DIAGNOSTICS');
  assert.ok(result.nodes.some(node => node.kind === 'head' && node.range === null));
  assert.equal(excerpt(source, result.diagnostics[0]), 'id="value"');
  assert.deepEqual(result.references.map(reference => [reference.kind, excerpt(source, reference)]), [
    ['STYLESHEET', 'href="styles/site.css"'], ['SCRIPT', 'src="app.js"'],
  ]);
});

test('CSS recognizes import strings and URLs and does not mistake function strings for downloads', () => {
  const source = '/* 🧪 */ @import "base.css" screen; @import url(nested.css);' +
    'p { background: url(./tile.png); content: "url(fake.png)" }';
  const result = analyzeWebSource('site.css', source);
  assert.equal(result.status, 'ANALYZED');
  assert.deepEqual(result.references.map(reference => [reference.kind, reference.target, excerpt(source, reference)]), [
    ['CSS_IMPORT', 'base.css', '"base.css"'],
    ['CSS_IMPORT', 'nested.css', 'url(nested.css)'],
    ['CSS_URL', './tile.png', 'url(./tile.png)'],
  ]);
  const invalid = analyzeWebSource('bad.css', 'p { broken: ; : value; }');
  assert.equal(invalid.status, 'DIAGNOSTICS');
  assert.equal(invalid.diagnostics[0].code, 'css-syntax-error');
});

test('submitted web links traverse HTML and CSS only inside the inventory', () => {
  const html = asset('pages/index.html', '<!doctype html><title>Sample</title>' +
    '<link rel="stylesheet" href="../styles/site.css?v=2"><script src="https://example.invalid/sdk.js"></script>' +
    '<template><img src="../assets/deferred.png"></template>');
  const css = asset('styles/site.css', '@import "../theme/base.css"; p {background: url(../assets/missing.png)}');
  const theme = asset('theme/base.css', 'body {color: black}');
  const paths = inventory([html, css, theme]);
  const rows = resolveSubmittedWebDependencies([html, css, theme], paths);
  assert.deepEqual(rows.map(row => [row.path, row.dependencies, row.complete]), [
    [html.path, [css.path], false], [css.path, [theme.path], false], [theme.path, [], false],
  ]);
  assert.deepEqual(rows[0].references.map(ref => ref.status), ['SUBMITTED_TARGET', 'EXTERNAL_NOT_FOLLOWED']);
  assert.equal(rows[1].references[1].status, 'SUBMITTED_TARGET_MISSING');

  const externalBase = asset(html.path, html.source.replace('</title>', '</title><base href="https://example.invalid/">'));
  const [base] = resolveSubmittedWebDependencies([externalBase], inventory([externalBase, css]));
  assert.deepEqual(base.dependencies, []);
  assert.ok(base.references.every(edge => edge.status === 'BASE_URL_NOT_APPLIED'));
  assert.throws(() => resolveSubmittedWebDependencies([externalBase], paths), /does not match inventory/);
});

test('dependency impact rechecks stylesheet importers and HTML owners after a change', () => {
  const html = asset('pages/index.html', '<!doctype html><title>Sample</title><link rel=stylesheet href="../styles/main.css">');
  const css = asset('styles/main.css', '@import "theme.css";');
  const theme = asset('styles/theme.css', 'body {color: black}');
  const webRevision = (label, files) => ({
    revisionSha256: digest(label),
    inventory: [...inventory(files)].map(([path, sourceSha256]) => ({path, sourceSha256})),
    web: {files},
  });
  const before = webRevision('before', [html, css, theme]);
  assert.deepEqual(analyzeSubmittedDependencies(before).graph.edges, [
    {from: html.path, to: css.path}, {from: css.path, to: theme.path},
  ]);
  const after = webRevision('after', [html, css, {...theme, source: 'body {color: white}'}]);
  const impact = compareSubmittedDependencyImpact(before, after);
  assert.deepEqual(impact.changed, [theme.path]);
  assert.deepEqual(impact.recheck, [html.path, css.path, theme.path]);
  assert.equal(impact.cacheReuseAuthorized, false);
  assert.equal(impact.status, 'PARTIAL');
});

test('web reference resolution refuses ambiguous URL paths, escapes and excess ASTs', () => {
  const html = asset('web/index.html', '<!doctype html><title>Sample</title><script src="/root.js"></script>' +
    '<script src="../../outside.js"></script><script src="./space%20name.js"></script>');
  const [row] = resolveSubmittedWebDependencies([html], inventory([html]));
  assert.deepEqual(row.references.map(ref => ref.status),
    ['URL_CONTEXT_REQUIRED', 'OUTSIDE_SUBMITTED_SCOPE', 'URL_CONTEXT_REQUIRED']);
  const result = analyzeWebSource('page.html', '<!doctype html><title>Sample</title>' + '<p>x</p>'.repeat(1200));
  assert.equal(result.status, 'LIMIT');
  assert.deepEqual(result.nodes, []);
  assert.deepEqual(result.references, []);
});

test('CSS reports invalid scalar property values and leaves dynamic expressions unresolved', () => {
  const source = 'p { color: #eee; display: pink; margin: 2blorp; width: var(--width); padding: calc(2px + 4px); }';
  const result = analyzeWebSource('site.css', source);
  assert.equal(result.status, 'DIAGNOSTICS');
  assert.deepEqual(result.incomplete, ['UNMODELED_PROPERTY_VALUE']);
  assert.deepEqual(result.diagnostics.map(finding => [finding.code, finding.property, excerpt(source, finding)]), [
    ['invalid-css-property-value', 'display', 'pink'],
    ['invalid-css-property-value', 'margin', '2blorp'],
  ]);
});
