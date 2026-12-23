const messageFieldMax = 536870911;
const enumValueMax = 2147483647;
const unescapeRe = /\\([0-7]{1,3}|[xX][0-9a-fA-F]{1,2}|.?)/g;
const unescapeMap = {a: '\x07', b: '\b', f: '\f', r: '\r', n: '\n', t: '\t', v: '\v', '?': '?', "'": "'", '"': '"'};

function utf8Length(codePoint) {
  if (codePoint <= 0x7f) return 1;
  if (codePoint <= 0x7ff) return 2;
  if (codePoint <= 0xffff) return 3;
  return 4;
}

function unescapeString(value) {
  return value.replace(unescapeRe, (_match, code) => {
    const first = code.charAt(0);
    if (first >= '0' && first <= '7') return String.fromCharCode(parseInt(code, 8) & 255);
    if (first === 'x' || first === 'X') return String.fromCharCode(parseInt(code.substring(1), 16));
    if (code === '\\' || code === '') return code;
    return unescapeMap[code] || '';
  });
}

function notRecorded(reason, construct) {
  return {status: 'NOT_RECORDED', reason, ...(construct ? {construct} : {})};
}

function scanProto3(source) {
  const tokens = [];
  const length = source.length;
  let index = 0;
  let byte = 0;
  let line = 1;
  let column = 0;

  const place = () => ({byte, line, column});
  const advance = (codePoint) => {
    const size = utf8Length(codePoint);
    index += codePoint > 0xffff ? 2 : 1;
    byte += size;
    column += size;
  };
  const mark = (start) => ({
    startByte: start.byte, endByte: byte, startLine: start.line, endLine: line,
    startColumn: start.column, endColumn: column,
  });

  while (index < length) {
    const codePoint = source.codePointAt(index);
    if (codePoint === 0x20 || codePoint === 0x09 || codePoint === 0x0b || codePoint === 0x0c) {
      advance(codePoint);
      continue;
    }
    if (codePoint === 0x0d || codePoint === 0x0a) {
      advance(codePoint);
      if (codePoint === 0x0d && source.codePointAt(index) === 0x0a) advance(0x0a);
      line += 1;
      column = 0;
      continue;
    }
    if (codePoint === 0x2f) {
      advance(codePoint);
      const next = source.codePointAt(index);
      if (next === 0x2f) {
        advance(next);
        while (index < length) {
          const comment = source.codePointAt(index);
          if (comment === 0x0a || comment === 0x0d) break;
          advance(comment);
        }
        continue;
      }
      if (next === 0x2a) {
        advance(next);
        let closed = false;
        while (index < length) {
          const comment = source.codePointAt(index);
          if (comment === 0x0a || comment === 0x0d) {
            advance(comment);
            if (comment === 0x0d && source.codePointAt(index) === 0x0a) advance(0x0a);
            line += 1;
            column = 0;
            continue;
          }
          advance(comment);
          if (comment === 0x2a && source.codePointAt(index) === 0x2f) {
            advance(0x2f);
            closed = true;
            break;
          }
        }
        if (!closed) return {error: notRecorded('UNTERMINATED_COMMENT')};
        continue;
      }
      return {error: notRecorded('UNMODELED_CONSTRUCT', '/')};
    }

    const start = place();
    if (codePoint === 0x22 || codePoint === 0x27) {
      const quote = codePoint;
      advance(codePoint);
      let raw = '';
      let closed = false;
      while (index < length) {
        const current = source.codePointAt(index);
        if (current === 0x0a || current === 0x0d) break;
        if (current === quote) {
          advance(current);
          closed = true;
          break;
        }
        if (current === 0x5c) {
          raw += source[index];
          advance(current);
          if (index >= length) break;
          const escaped = source.codePointAt(index);
          raw += source.slice(index, index + (escaped > 0xffff ? 2 : 1));
          advance(escaped);
          continue;
        }
        raw += source.slice(index, index + (current > 0xffff ? 2 : 1));
        advance(current);
      }
      if (!closed) return {error: notRecorded('UNTERMINATED_STRING')};
      tokens.push({kind: 'string', text: unescapeString(raw), ...mark(start)});
      continue;
    }
    if ((codePoint >= 0x41 && codePoint <= 0x5a) || (codePoint >= 0x61 && codePoint <= 0x7a) || codePoint === 0x5f) {
      let text = '';
      while (index < length) {
        const current = source.codePointAt(index);
        if (!((current >= 0x41 && current <= 0x5a) || (current >= 0x61 && current <= 0x7a) ||
            (current >= 0x30 && current <= 0x39) || current === 0x5f)) break;
        text += String.fromCharCode(current);
        advance(current);
      }
      tokens.push({kind: 'ident', text, ...mark(start)});
      continue;
    }
    if (codePoint >= 0x30 && codePoint <= 0x39) {
      let text = '';
      while (index < length) {
        const current = source.codePointAt(index);
        if (current < 0x30 || current > 0x39) break;
        text += String.fromCharCode(current);
        advance(current);
      }
      tokens.push({kind: 'number', text, ...mark(start)});
      continue;
    }
    if ('{}=;,.<>()[]:+-'.includes(String.fromCodePoint(codePoint))) {
      advance(codePoint);
      tokens.push({kind: 'symbol', text: String.fromCodePoint(codePoint), ...mark(start)});
      continue;
    }
    return {error: notRecorded('UNMODELED_CONSTRUCT', String.fromCodePoint(codePoint))};
  }
  return {tokens};
}

function span(from, to) {
  return {
    startByte: from.startByte, endByte: to.endByte, startLine: from.startLine, endLine: to.endLine,
    startColumn: from.startColumn, endColumn: to.endColumn,
  };
}

function locateProto3Declarations(source) {
  const scanned = scanProto3(source);
  if (scanned.error) return scanned.error;
  const tokens = scanned.tokens;
  let cursor = 0;
  const peek = () => tokens[cursor] ?? null;
  const take = () => tokens[cursor++] ?? null;
  const fail = (construct) => notRecorded('UNMODELED_CONSTRUCT', construct ?? peek()?.text ?? 'EOF');

  function expect(kind, text) {
    const token = take();
    if (!token || token.kind !== kind || (text !== undefined && token.text !== text)) return null;
    return token;
  }

  function skipThrough(terminator) {
    const start = take();
    if (!start) return null;
    let depth = 0;
    let end = start;
    if ('{(['.includes(start.text)) depth = 1;
    while (depth > 0 || end.text !== terminator) {
      const token = take();
      if (!token) return null;
      end = token;
      if ('{(['.includes(token.text)) depth += 1;
      else if ('})]'.includes(token.text)) depth -= 1;
      if (depth < 0) return null;
      if (depth === 0 && token.text === terminator) break;
    }
    return end;
  }

  function skipOption() {
    return skipThrough(';');
  }

  function parseType() {
    let text = '';
    if (peek()?.text === '.') {
      text += '.';
      take();
    }
    const first = expect('ident');
    if (!first) return null;
    text += first.text;
    while (peek()?.text === '.') {
      take();
      const part = expect('ident');
      if (!part) return null;
      text += `.${part.text}`;
    }
    return text;
  }

  function parseNumber() {
    let sign = 1;
    if (peek()?.text === '-') {
      take();
      sign = -1;
    }
    const token = expect('number');
    if (!token || !/^(0|[1-9][0-9]*)$/.test(token.text)) return null;
    const value = sign * Number(token.text);
    return Number.isSafeInteger(value) ? value : null;
  }

  function parseField(labelToken) {
    let cardinality = 'SINGULAR';
    let mapKey = null;
    let type;
    const start = labelToken ?? peek();
    if (!labelToken && (peek()?.text === 'optional' || peek()?.text === 'repeated')) labelToken = take();
    if (labelToken?.text === 'optional') cardinality = 'OPTIONAL';
    if (labelToken?.text === 'repeated') cardinality = 'REPEATED';
    if (peek()?.text === 'map') {
      if (cardinality === 'REPEATED') return null;
      take();
      if (!expect('symbol', '<')) return null;
      mapKey = parseType();
      if (!expect('symbol', ',')) return null;
      type = parseType();
      if (!mapKey || !type || !expect('symbol', '>')) return null;
      cardinality = 'MAP';
    } else {
      type = parseType();
      if (!type) return null;
    }
    const name = expect('ident');
    if (!name || !expect('symbol', '=')) return null;
    const number = parseNumber();
    if (!Number.isSafeInteger(number)) return null;
    if (peek()?.text === '[') {
      if (!skipThrough(']')) return null;
    }
    const end = expect('symbol', ';');
    if (!end) return null;
    return {
      name: name.text, number, type, mapKey, cardinality, oneof: null, range: span(start, end),
    };
  }

  function parseReserved(maxValue) {
    const start = expect('ident', 'reserved');
    if (!start) return null;
    const entries = [];
    while (true) {
      if (peek()?.kind === 'string') {
        entries.push(take().text);
      } else {
        const first = parseNumber();
        if (!Number.isSafeInteger(first)) return null;
        let second = first;
        if (peek()?.text === 'to') {
          take();
          if (peek()?.text === 'max') {
            take();
            second = maxValue;
          } else {
            second = parseNumber();
            if (!Number.isSafeInteger(second)) return null;
          }
        }
        entries.push([first, second]);
      }
      if (peek()?.text === ',') {
        take();
        continue;
      }
      break;
    }
    const end = expect('symbol', ';');
    return end ? {entries, range: span(start, end)} : null;
  }

  function parseMessage(parts) {
    const start = expect('ident', 'message');
    const name = expect('ident');
    if (!start || !name || !expect('symbol', '{')) return null;
    const fullName = `.${[...parts, name.text].join('.')}`;
    const nestedParts = [...parts, name.text];
    const fields = [];
    const nested = [];
    const oneofs = [];
    const reservedStatements = [];
    while (peek() && peek().text !== '}') {
      const token = peek();
      if (token.text === ';') {
        take();
        continue;
      }
      if (token.text === 'option') {
        if (!skipOption()) return null;
        continue;
      }
      if (token.text === 'reserved') {
        const reserved = parseReserved(messageFieldMax);
        if (!reserved) return null;
        reservedStatements.push(reserved);
        continue;
      }
      if (token.text === 'message') {
        const child = parseMessage(nestedParts);
        if (!child) return null;
        nested.push(child);
        continue;
      }
      if (token.text === 'enum') {
        const child = parseEnum(nestedParts);
        if (!child) return null;
        nested.push(child);
        continue;
      }
      if (token.text === 'extend' || token.text === 'extensions' || token.text === 'group' || token.text === 'service') {
        return null;
      }
      if (token.text === 'oneof') {
        const oneofStart = take();
        const oneofName = expect('ident');
        if (!oneofName || !expect('symbol', '{')) return null;
        const members = [];
        while (peek() && peek().text !== '}') {
          if (peek().text === ';') {
            take();
            continue;
          }
          if (peek().text === 'option') {
            if (!skipOption()) return null;
            continue;
          }
          if (peek().text === 'map' || peek().text === 'repeated' || peek().text === 'optional' ||
              peek().text === 'message' || peek().text === 'enum' || peek().text === 'oneof') return null;
          const field = parseField();
          if (!field) return null;
          field.oneof = oneofName.text;
          fields.push(field);
          members.push(field);
        }
        const oneofEnd = expect('symbol', '}');
        if (!oneofEnd) return null;
        oneofs.push({name: oneofName.text, range: span(oneofStart, oneofEnd), fields: members});
        continue;
      }
      const label = token.text === 'optional' || token.text === 'repeated' ? take() : null;
      const field = parseField(label);
      if (!field) return null;
      fields.push(field);
    }
    const end = expect('symbol', '}');
    if (!end) return null;
    return {
      declaration: {
        kind: 'MESSAGE', name: fullName, fields, reserved: reservedStatements.flatMap(item => item.entries),
        oneofs, reservedStatements, range: span(start, end),
      },
      nested,
    };
  }

  function parseEnum(parts) {
    const start = expect('ident', 'enum');
    const name = expect('ident');
    if (!start || !name || !expect('symbol', '{')) return null;
    const values = [];
    const reservedStatements = [];
    while (peek() && peek().text !== '}') {
      const token = peek();
      if (token.text === ';') {
        take();
        continue;
      }
      if (token.text === 'option') {
        if (!skipOption()) return null;
        continue;
      }
      if (token.text === 'reserved') {
        const reserved = parseReserved(enumValueMax);
        if (!reserved) return null;
        reservedStatements.push(reserved);
        continue;
      }
      if (token.kind !== 'ident') return null;
      const valueName = take();
      if (!expect('symbol', '=')) return null;
      const number = parseNumber();
      if (!Number.isSafeInteger(number)) return null;
      if (peek()?.text === '[') {
        if (!skipThrough(']')) return null;
      }
      const end = expect('symbol', ';');
      if (!end) return null;
      values.push({name: valueName.text, number, range: span(valueName, end)});
    }
    const end = expect('symbol', '}');
    if (!end) return null;
    return {
      declaration: {
        kind: 'ENUM', name: `.${[...parts, name.text].join('.')}`, values,
        reserved: reservedStatements.flatMap(item => item.entries), reservedStatements, range: span(start, end),
      },
      nested: [],
    };
  }

  function parseService(parts) {
    const start = expect('ident', 'service');
    const name = expect('ident');
    if (!start || !name || !expect('symbol', '{')) return null;
    const methods = [];
    while (peek() && peek().text !== '}') {
      const token = peek();
      if (token.text === ';') {
        take();
        continue;
      }
      if (token.text === 'option') {
        if (!skipOption()) return null;
        continue;
      }
      if (token.text !== 'rpc') return null;
      const rpc = take();
      const methodName = expect('ident');
      if (!methodName || !expect('symbol', '(')) return null;
      const requestStream = peek()?.text === 'stream' ? Boolean(take()) : false;
      const request = parseType();
      if (!request || !expect('symbol', ')') || !expect('ident', 'returns') || !expect('symbol', '(')) return null;
      const responseStream = peek()?.text === 'stream' ? Boolean(take()) : false;
      const response = parseType();
      if (!response || !expect('symbol', ')')) return null;
      let end;
      if (peek()?.text === '{') end = skipThrough('}');
      else end = expect('symbol', ';');
      if (!end) return null;
      methods.push({
        name: methodName.text, request, response, requestStream, responseStream, range: span(rpc, end),
      });
    }
    const end = expect('symbol', '}');
    if (!end) return null;
    return {
      declaration: {kind: 'SERVICE', name: `.${[...parts, name.text].join('.')}`, methods, range: span(start, end)},
      nested: [],
    };
  }

  if (peek()?.text !== 'syntax') return fail('syntax');
  const syntaxStart = take();
  if (!expect('symbol', '=')) return fail('syntax');
  const syntaxValue = expect('string');
  const syntaxEnd = expect('symbol', ';');
  if (!syntaxValue || syntaxValue.text !== 'proto3' || !syntaxEnd) return fail('syntax');

  let packageName = null;
  let packageRange = null;
  const imports = [];
  const trees = [];
  while (peek()) {
    const token = peek();
    if (token.text === ';') {
      take();
      continue;
    }
    if (token.text === 'package') {
      if (packageName !== null) return fail('package');
      const start = take();
      const parts = [];
      const first = expect('ident');
      if (!first) return fail('package');
      parts.push(first.text);
      while (peek()?.text === '.') {
        take();
        const part = expect('ident');
        if (!part) return fail('package');
        parts.push(part.text);
      }
      const end = expect('symbol', ';');
      if (!end) return fail('package');
      packageName = parts.join('.');
      packageRange = span(start, end);
      continue;
    }
    if (token.text === 'import') {
      const start = take();
      let mode = 'DIRECT';
      if (peek()?.text === 'public' || peek()?.text === 'weak') mode = take().text.toUpperCase();
      const imported = expect('string');
      const end = expect('symbol', ';');
      if (!imported || !end) return fail('import');
      imports.push({path: imported.text, mode, range: span(start, end)});
      continue;
    }
    if (token.text === 'option') {
      if (!skipOption()) return fail('option');
      continue;
    }
    const parts = packageName ? packageName.split('.') : [];
    let tree = null;
    if (token.text === 'message') tree = parseMessage(parts);
    else if (token.text === 'enum') tree = parseEnum(parts);
    else if (token.text === 'service') tree = parseService(parts);
    else return fail(token.text);
    if (!tree) return fail(token.text);
    trees.push(tree);
  }

  const flatten = (tree) => [tree.declaration, ...tree.nested.flatMap(flatten)];
  return {
    status: 'LOCATED', syntax: span(syntaxStart, syntaxEnd), packageName, packageRange, imports,
    declarations: trees.flatMap(flatten),
  };
}

function contract(declaration) {
  if (declaration.kind === 'MESSAGE') {
    return {
      kind: declaration.kind, name: declaration.name, reserved: declaration.reserved ?? [],
      fields: (declaration.fields ?? []).map(field => ({
        name: field.name, number: field.number, type: field.type, mapKey: field.mapKey,
        cardinality: field.cardinality, oneof: field.oneof,
      })),
    };
  }
  if (declaration.kind === 'ENUM') {
    return {
      kind: declaration.kind, name: declaration.name, reserved: declaration.reserved ?? [],
      values: (declaration.values ?? []).map(value => ({name: value.name, number: value.number})),
    };
  }
  return {
    kind: declaration.kind, name: declaration.name,
    methods: (declaration.methods ?? []).map(method => ({
      name: method.name, request: method.request, response: method.response,
      requestStream: method.requestStream, responseStream: method.responseStream,
    })),
  };
}

function rangesFit(source, located) {
  const size = Buffer.byteLength(source);
  const seen = [];
  const accept = (range, parent) => {
    if (!range || range.startByte < 0 || range.endByte > size || range.startByte >= range.endByte ||
        range.startLine < 1 || range.endLine < range.startLine || range.startColumn < 0 || range.endColumn < 0) {
      return false;
    }
    if (parent && (range.startByte < parent.startByte || range.endByte > parent.endByte)) return false;
    const bytes = Buffer.from(source).subarray(range.startByte, range.endByte);
    if (!Buffer.from(bytes.toString('utf8')).equals(bytes)) return false;
    seen.push(range);
    return true;
  };
  const disjoint = (ranges) => {
    const ordered = [...ranges].sort((left, right) => left.startByte - right.startByte);
    return ordered.every((range, index) => index === 0 || ordered[index - 1].endByte <= range.startByte);
  };
  if (!accept(located.syntax) || (located.packageRange && !accept(located.packageRange))) return false;
  if (!located.imports.every(item => accept(item.range))) return false;
  const visit = (declaration, parentRange) => {
    if (!accept(declaration.range, parentRange)) return false;
    if (declaration.kind === 'MESSAGE') {
      const siblings = [
        ...declaration.fields.filter(field => !field.oneof),
        ...declaration.oneofs,
        ...declaration.nestedDeclarations ?? [],
        ...declaration.reservedStatements,
      ];
      if (!disjoint(siblings.map(item => item.range))) return false;
      for (const field of declaration.fields) {
        const parent = field.oneof ? declaration.oneofs.find(item => item.name === field.oneof)?.range : declaration.range;
        if (!parent || !accept(field.range, parent)) return false;
      }
      if (!declaration.oneofs.every(item => accept(item.range, declaration.range))) return false;
      if (!declaration.reservedStatements.every(item => accept(item.range, declaration.range))) return false;
      const oneofNames = new Set(declaration.oneofs.map(item => item.name));
      if (declaration.fields.some(field => field.oneof && !oneofNames.has(field.oneof))) return false;
    } else if (declaration.kind === 'ENUM') {
      if (!disjoint([...declaration.values, ...declaration.reservedStatements].map(item => item.range))) return false;
      if (!declaration.values.every(item => accept(item.range, declaration.range))) return false;
      if (!declaration.reservedStatements.every(item => accept(item.range, declaration.range))) return false;
    } else if (!disjoint(declaration.methods.map(item => item.range)) ||
        !declaration.methods.every(item => accept(item.range, declaration.range))) return false;
    return true;
  };
  const topLevel = [];
  const byName = new Map(located.declarations.map(item => [item.name, item]));
  for (const declaration of located.declarations) {
    const parentName = declaration.name.slice(0, declaration.name.lastIndexOf('.'));
    const parent = parentName !== '.' && byName.get(parentName);
    if (parent?.kind === 'MESSAGE') {
      parent.nestedDeclarations ??= [];
      parent.nestedDeclarations.push(declaration);
    } else topLevel.push(declaration);
  }
  if (!disjoint([located.syntax, located.packageRange, ...located.imports.map(item => item.range), ...topLevel.map(item => item.range)].filter(Boolean))) {
    return false;
  }
  return located.declarations.every(declaration => {
    const parentName = declaration.name.slice(0, declaration.name.lastIndexOf('.'));
    const parent = parentName && byName.get(parentName);
    return visit(declaration, parent?.kind === 'MESSAGE' ? parent.range : null);
  }) && seen.length > 0;
}

function publish(declaration) {
  const range = declaration.range;
  if (declaration.kind === 'MESSAGE') {
    return {
      kind: 'MESSAGE', name: declaration.name, reserved: declaration.reserved, range,
      fields: declaration.fields.map(field => ({
        name: field.name, number: field.number, type: field.type, mapKey: field.mapKey,
        cardinality: field.cardinality, oneof: field.oneof, range: field.range,
      })),
      oneofs: declaration.oneofs.map(item => ({name: item.name, range: item.range})),
      reservedStatements: declaration.reservedStatements.map(item => ({range: item.range})),
    };
  }
  if (declaration.kind === 'ENUM') {
    return {
      kind: 'ENUM', name: declaration.name, reserved: declaration.reserved, range,
      values: declaration.values.map(value => ({name: value.name, number: value.number, range: value.range})),
      reservedStatements: declaration.reservedStatements.map(item => ({range: item.range})),
    };
  }
  return {
    kind: 'SERVICE', name: declaration.name, range,
    methods: declaration.methods.map(method => ({
      name: method.name, request: method.request, response: method.response,
      requestStream: method.requestStream, responseStream: method.responseStream, range: method.range,
    })),
  };
}

export function bindProto3SourceRanges(source, observed) {
  const located = locateProto3Declarations(source);
  if (located.status !== 'LOCATED') return {sourceRanges: located};
  const observedImports = observed.imports.map(item => ({path: item.path, mode: item.mode}));
  const locatedImports = located.imports.map(item => ({path: item.path, mode: item.mode}));
  const sameContracts = located.declarations.length === observed.declarations.length &&
    located.declarations.every((item, index) => JSON.stringify(contract(item)) === JSON.stringify(contract(observed.declarations[index])));
  if (located.packageName !== observed.packageName ||
      JSON.stringify(locatedImports) !== JSON.stringify(observedImports) || !sameContracts ||
      !rangesFit(source, located)) {
    return {sourceRanges: notRecorded('DISAGREEMENT')};
  }
  return {
    sourceRanges: {status: 'RECORDED', syntax: located.syntax, package: located.packageRange},
    imports: located.imports.map(item => ({path: item.path, mode: item.mode, range: item.range})),
    declarations: located.declarations.map(publish),
  };
}
