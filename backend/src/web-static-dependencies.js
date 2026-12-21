import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {posix} from 'node:path';

const require = createRequire(import.meta.url);
const MAX_BYTES = 64 * 1024;
const MAX_NODES = 2048;
const MAX_DIAGNOSTICS = 32;
const supported = new Map([['.html', 'html'], ['.htm', 'html'], ['.css', 'css']]);
const scalarProperties = new Set(['color', 'background-color', 'display', 'opacity', 'margin', 'padding', 'width', 'height']);
const scalarTokens = new Set(['Identifier', 'Number', 'Dimension', 'Percentage', 'Hash', 'WhiteSpace']);

function byteRanges(source) {
  const offsets = new Uint32Array(source.length + 1);
  let character = 0;
  let byte = 0;
  for (const point of source) {
    offsets[character] = byte;
    if (point.length === 2) offsets[character + 1] = byte;
    character += point.length;
    byte += Buffer.byteLength(point);
  }
  offsets[character] = byte;
  return (start, end) => ({
    startByte: offsets[Math.min(start, source.length)],
    endByte: offsets[Math.min(end, source.length)],
  });
}

function htmlObservation(source, span) {
  const {parse} = require('parse5');
  const diagnostics = [];
  const document = parse(source, {
    sourceCodeLocationInfo: true,
    onParseError(error) {
      if (diagnostics.length <= MAX_DIAGNOSTICS) {
        diagnostics.push({code: error.code, ...span(error.startOffset, error.endOffset)});
      }
    },
  });
  const nodes = [];
  const references = [];
  const incomplete = new Set();
  const ids = new Set();
  const pending = [{node: document, parent: null, inert: false}];
  let limited = false;
  while (pending.length) {
    if (nodes.length >= MAX_NODES) {
      limited = true;
      break;
    }
    const {node, parent, inert} = pending.pop();
    const loc = node.sourceCodeLocation;
    const id = nodes.length;
    const kind = node.tagName ?? node.nodeName;
    const range = loc ? span(loc.startOffset, loc.endOffset) : null;
    nodes.push({id, parent, kind, range});
    const attrs = new Map(node.attrs?.map(attribute => [attribute.name, attribute.value]));
    const htmlElement = node.namespaceURI === 'http://www.w3.org/1999/xhtml';
    const addReference = (kind, attribute) => {
      const target = attrs.get(attribute);
      const where = loc?.attrs?.[attribute];
      if (where) references.push({kind, target, ...span(where.startOffset, where.endOffset)});
    };
    if (attrs.has('style') || (kind === 'style' && htmlElement)) incomplete.add('INLINE_CSS');
    if (!inert && htmlElement) {
      if (kind === 'base' && attrs.has('href')) incomplete.add('BASE_URL');
      if (kind === 'script') {
        if (attrs.has('src')) addReference('SCRIPT', 'src');
        else incomplete.add('INLINE_SCRIPT');
      }
      if (kind === 'link' && attrs.get('rel')?.toLowerCase().split(/\s+/).includes('stylesheet')) {
        addReference('STYLESHEET', 'href');
      }
      if (kind === 'img' && attrs.has('src')) addReference('IMAGE', 'src');
      if (attrs.has('srcset') || attrs.has('srcdoc')) incomplete.add('UNMODELED_EMBEDDED_INPUT');
    }
    if (!inert && attrs.has('id') && loc?.attrs?.id) {
      const idValue = attrs.get('id');
      const idRange = loc.attrs.id;
      if (ids.has(idValue)) diagnostics.push({code: 'duplicate-declared-id', ...span(idRange.startOffset, idRange.endOffset)});
      ids.add(idValue);
    }
    if (node.content) {
      incomplete.add('TEMPLATE_CONTENT');
      pending.push({node: node.content, parent: id, inert: true});
    }
    for (let index = (node.childNodes?.length ?? 0) - 1; index >= 0; index -= 1) {
      pending.push({node: node.childNodes[index], parent: id, inert});
    }
  }
  return {nodes, references, diagnostics, incomplete, limited};
}

function cssObservation(source, span) {
  const css = require('css-tree');
  const diagnostics = [];
  const nodes = [];
  const references = [];
  const incomplete = new Set();
  const stop = Symbol('node limit');
  let limited = false;
  try {
    const stylesheet = css.parse(source, {
      positions: true,
      onParseError(error) {
        if (diagnostics.length <= MAX_DIAGNOSTICS) {
          diagnostics.push({code: 'css-syntax-error', ...span(error.offset, error.offset)});
        }
      },
    });
    const parents = [];
    css.walk(stylesheet, {
      enter(node) {
        if (nodes.length >= MAX_NODES) throw stop;
        const id = nodes.length;
        const {loc} = node;
        const range = loc ? span(loc.start.offset, loc.end.offset) : null;
        nodes.push({id, parent: parents.at(-1) ?? null, kind: node.type, range});
        parents.push(id);
        if (node.type === 'Raw') incomplete.add('RAW_CSS');
        if (node.type === 'Declaration' && scalarProperties.has(node.property.toLowerCase())) {
          const tokens = node.value.children?.toArray();
          const checked = tokens?.length > 0 && tokens.length <= 16 && tokens.every(token => scalarTokens.has(token.type));
          if (checked) {
            const verdict = css.lexer.matchProperty(node.property.toLowerCase(), node.value);
            if (verdict.error?.name === 'SyntaxMatchError') {
              diagnostics.push({code: 'invalid-css-property-value', property: node.property,
                ...span(node.value.loc.start.offset, node.value.loc.end.offset)});
            }
          } else {
            incomplete.add('UNMODELED_PROPERTY_VALUE');
          }
        }
        if (node.type === 'Atrule' && node.name.toLowerCase() === 'import') {
          const target = node.prelude?.children.first;
          if (target?.type === 'String') {
            references.push({kind: 'CSS_IMPORT', target: target.value, ...span(target.loc.start.offset, target.loc.end.offset)});
          } else if (target?.type !== 'Url') {
            incomplete.add('UNMODELED_IMPORT');
          }
        }
        if (node.type === 'Url') {
          const importRule = this.atrule?.name.toLowerCase() === 'import';
          references.push({kind: importRule ? 'CSS_IMPORT' : 'CSS_URL', target: node.value, ...range});
        }
      },
      leave() { parents.pop(); },
    });
  } catch (error) {
    if (error === stop || error instanceof RangeError) limited = true;
    else throw error;
  }
  return {nodes, references, diagnostics, incomplete, limited};
}

const validPath = path => typeof path === 'string' && path.length <= 4096 &&
  !/[\\\x00-\x1f\x7f]/.test(path) && path.split('/').every(part => part && part !== '.' && part !== '..');

/** Parse bounded HTML or CSS as data with exact UTF-8 ranges. */
export function analyzeWebSource(path, source) {
  if (!validPath(path) || typeof source !== 'string' || !source.isWellFormed() || Buffer.byteLength(source) > MAX_BYTES) {
    throw new TypeError('Bounded UTF-8 web source and canonical path required');
  }
  const language = supported.get(posix.extname(path).toLowerCase());
  if (!language) throw new TypeError('Unsupported web source extension');
  const span = byteRanges(source);
  const report = language === 'html' ? htmlObservation(source, span) : cssObservation(source, span);
  return {
    schemaVersion: 1, language, sourcePath: path, sourceSha256: createHash('sha256').update(source).digest('hex'),
    toolchain: language === 'html' ? 'parse5@8.1.1' : 'css-tree@3.2.1',
    status: report.limited ? 'LIMIT' : report.diagnostics.length ? 'DIAGNOSTICS' : 'ANALYZED',
    scope: 'HTML_RESOURCE_AND_CSS_IMPORT_URL_DECLARATIONS',
    nodes: report.limited ? [] : report.nodes,
    references: report.limited ? [] : report.references,
    diagnostics: report.diagnostics.slice(0, MAX_DIAGNOSTICS),
    diagnosticsTruncated: report.diagnostics.length > MAX_DIAGNOSTICS,
    incomplete: [...report.incomplete].sort(),
    executed: false,
  };
}

function resolveReference(path, reference, inventory, hasBase) {
  const unresolved = status => ({...reference, status, resolvedPath: null});
  const value = reference.target.trim();
  if (hasBase) return unresolved('BASE_URL_NOT_APPLIED');
  if (!value || value.startsWith('#')) return unresolved('NON_FILE_REFERENCE');
  if (/^(?:[a-z][a-z\d+.-]*:|\/\/)/i.test(value)) return unresolved('EXTERNAL_NOT_FOLLOWED');
  const pathname = value.split(/[?#]/, 1)[0];
  if (pathname.startsWith('/') || /[%\\\x00-\x20\x7f]/.test(pathname)) return unresolved('URL_CONTEXT_REQUIRED');
  const target = posix.normalize(posix.join(posix.dirname(path), pathname));
  if (!validPath(target) || target.endsWith('/')) return unresolved('OUTSIDE_SUBMITTED_SCOPE');
  if (!inventory.has(target)) return unresolved('SUBMITTED_TARGET_MISSING');
  return {...reference, status: 'SUBMITTED_TARGET', resolvedPath: target};
}

export function resolveSubmittedWebDependencies(input, inventory) {
  if (!Array.isArray(input) || input.length < 1 || input.length > 128 || !(inventory instanceof Map)) {
    throw new TypeError('Bounded submitted web files and inventory required');
  }
  return input.map(({path, source}) => {
    const report = analyzeWebSource(path, source);
    if (inventory.get(path) !== report.sourceSha256) throw Error('Web source does not match inventory');
    const references = report.references.map(reference =>
      resolveReference(path, reference, inventory, report.incomplete.includes('BASE_URL')));
    return {
      path, language: report.language, sourceSha256: report.sourceSha256, references,
      dependencies: [...new Set(references.flatMap(reference => reference.resolvedPath === null ? [] : [reference.resolvedPath]))],
      // The graph is advisory for these declarations even with no unresolved URLs.
      complete: false,
    };
  });
}

export function webLanguageCatalogProfiles() {
  const entries = [
    ['html', 'parse5@8.1.1', 'HTML tree, resource attributes and duplicate declared IDs. Embedded scripts and styles are not analyzed.'],
    ['css', 'css-tree@3.2.1', 'CSS tree, import and URL references, and selected scalar property grammars. Cascade and dynamic values are not evaluated.'],
  ];
  return Object.fromEntries(entries.map(([language, toolchain, limitation]) => [language, {
    qualification: 'PARTIAL', runStatus: 'NOT_EXECUTED', scope: 'SINGLE_FILE',
    capabilities: ['AST_RANGES', 'RESOURCE_REFERENCES'],
    limitations: [limitation],
    profiles: [{
      id: language + '-static-resource-declarations', qualification: 'PARTIAL', platform: 'engineering',
      toolchains: [toolchain], limitations: [limitation],
      evidence: {
        independentQualification: 'NOT_QUALIFIED',
        fixtures: ['backend/test/web-static-dependencies.test.js'],
      },
    }],
  }]));
}
