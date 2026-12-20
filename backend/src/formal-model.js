import {createHash} from 'node:crypto';

const name = /^[A-Za-z][A-Za-z0-9_]{0,31}$/;
const requirement = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sha = /^[0-9a-f]{64}$/;
const operators = {not: 1, and: 2, or: 2, implies: 2, equals: 2};

export const formalDigest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function identifier(value, pattern) {
  return typeof value === 'string' && pattern.test(value);
}

function uniqueList(values, pattern, limit) {
  return Array.isArray(values) && values.length > 0 && values.length <= limit &&
    [...values].every(value => identifier(value, pattern)) && new Set(values).size === values.length;
}

// Only an operator-registered finite Boolean model is accepted. Expressions
// are compiled from data. Variable names never become SMT identifiers.
export function normalizeFormalModel(input) {
  if (!isRecord(input) || input.version !== 1 || !identifier(input.id, requirement) ||
      !identifier(input.revisionSha256, sha) || !uniqueList(input.requirements, requirement, 32) ||
      !uniqueList(input.variables, name, 8) || !Number.isInteger(input.steps) ||
      input.steps < 1 || input.steps > 8 || !Array.isArray(input.actions) ||
      input.actions.length < 1 || input.actions.length > 8) {
    throw Error('Invalid registered formal model');
  }
  const variables = [...input.variables];
  let nodes = 0;
  function expression(value, depth = 0) {
    if (++nodes > 384 || depth > 12) throw Error('Formal expression budget exceeded');
    if (typeof value === 'boolean') return value;
    if (variables.includes(value)) return value;
    if (!Array.isArray(value) || typeof value[0] !== 'string' ||
        !Object.hasOwn(operators, value[0]) || value.length !== operators[value[0]] + 1) {
      throw Error('Invalid formal expression');
    }
    const [, ...operands] = value;
    return [value[0], ...operands.map(operand => expression(operand, depth + 1))];
  }
  const initial = expression(input.initial);
  const invariant = expression(input.invariant);
  const actions = [...input.actions].map(action => {
    if (!isRecord(action) || !identifier(action.id, name) || action.id === 'stutter' ||
        !isRecord(action.set) || Object.keys(action.set).some(key => !variables.includes(key))) {
      throw Error('Invalid formal transition');
    }
    const when = expression(action.when);
    const updates = variables.map(variable =>
      Object.hasOwn(action.set, variable) ? expression(action.set[variable]) : variable);
    return {id: action.id, when, updates};
  });
  if (new Set(actions.map(action => action.id)).size !== actions.length) throw Error('Duplicate formal transition');
  return {
    version: 1, id: input.id, revisionSha256: input.revisionSha256,
    requirements: [...input.requirements].sort(), variables, steps: input.steps, initial, invariant, actions
  };
}

export function buildBoundedQuery(model) {
  const symbol = (step, index) => 's' + step + '_' + index;
  const operations = {not: 'not', and: 'and', or: 'or', implies: '=>', equals: '='};
  function term(expression, step) {
    if (typeof expression === 'boolean') return String(expression);
    if (typeof expression === 'string') return symbol(step, model.variables.indexOf(expression));
    const [operation, ...operands] = expression;
    return '(' + operations[operation] + ' ' + operands.map(operand => term(operand, step)).join(' ') + ')';
  }
  const lines = ['(set-option :timeout 1500)', '(set-logic QF_UF)'];
  for (let step = 0; step <= model.steps; step++) {
    for (const index of model.variables.keys()) lines.push('(declare-const ' + symbol(step, index) + ' Bool)');
  }
  lines.push('(assert ' + term(model.initial, 0) + ')');
  const stutter = {when: true, updates: model.variables};
  for (let step = 0; step < model.steps; step++) {
    const branches = [...model.actions, stutter].map(action => {
      const updates = action.updates.map((update, index) =>
        '(= ' + symbol(step + 1, index) + ' ' + term(update, step) + ')');
      return '(and ' + term(action.when, step) + ' ' + updates.join(' ') + ')';
    });
    lines.push('(assert (or ' + branches.join(' ') + '))');
  }
  const violations = Array.from({length: model.steps + 1}, (_, step) =>
    '(not ' + term(model.invariant, step) + ')');
  lines.push('(assert (or ' + violations.join(' ') + '))', '(check-sat)', '(get-info :reason-unknown)');
  return lines.join('\n') + '\n';
}

// Independent replay enumerates reachable Boolean assignments directly.
// Reaching a fixed point proves the invariant for this finite model.
export function checkReachability(model, {observeTransition} = {}) {
  const index = new Map(model.variables.map((variable, i) => [variable, i]));
  const read = (state, i) => Boolean((state >>> i) & 1);
  const evaluate = (expression, state) => {
    if (typeof expression === 'boolean') return expression;
    if (typeof expression === 'string') return read(state, index.get(expression));
    const [operation, left, right] = expression;
    switch (operation) {
      case 'not': return !evaluate(left, state);
      case 'and': return evaluate(left, state) && evaluate(right, state);
      case 'or': return evaluate(left, state) || evaluate(right, state);
      case 'implies': return !evaluate(left, state) || evaluate(right, state);
      case 'equals': return evaluate(left, state) === evaluate(right, state);
      default: throw Error('Unknown formal expression');
    }
  };
  const reached = new Map();
  let frontier = [];
  for (let state = 0; state < 2 ** model.variables.length; state++) {
    if (evaluate(model.initial, state)) {
      reached.set(state, null);
      frontier.push(state);
    }
  }
  if (!frontier.length) return {status: 'VACUOUS_INITIAL_STATE'};
  const project = state => Object.fromEntries(model.variables.map((variable, i) => [variable, read(state, i)]));
  function trace(state) {
    const path = [];
    for (let entry = reached.get(state); ; entry = reached.get(state)) {
      path.push({
        action: entry?.action ?? null,
        state: project(state)
      });
      if (!entry) return path.reverse();
      state = entry.previous;
    }
  }
  for (let depth = 0; depth <= model.steps; depth++) {
    const next = [];
    for (const state of frontier) {
      if (!evaluate(model.invariant, state)) return {status: 'COUNTEREXAMPLE', trace: trace(state)};
      for (const action of model.actions) {
        const enabled = evaluate(action.when, state);
        const successor = enabled ? action.updates.reduce((mask, update, i) =>
          mask | (Number(evaluate(update, state)) << i), 0) : state;
        if (observeTransition?.({trace: trace(state), action: action.id, enabled, state: project(successor)}) === false) {
          return {status: 'OBSERVATION_LIMIT'};
        }
        if (!enabled) continue;
        if (reached.has(successor)) continue;
        reached.set(successor, {action: action.id, previous: state});
        next.push(successor);
      }
    }
    if (!next.length) return {status: 'FIXED_POINT', states: reached.size};
    frontier = next;
  }
  return {status: 'BOUND_EXHAUSTED', states: reached.size - frontier.length};
}
