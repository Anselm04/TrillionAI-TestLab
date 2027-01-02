import assert from 'node:assert/strict';
import {test} from 'node:test';
import {analyzeGrammarSubset, grammarBoundedLanguageIds} from '../src/grammar-bounded-subset.js';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';

const samples = [
  ['julia', 'src/name.jl', 'function name(x)\n  if x > 0\n    return x\n  else\n    return 0\n  end\nend\n'],
  ['r', 'src/name.R', 'name <- function(x) {\n  if (x > 0) {\n    return(x)\n  } else {\n    return(0)\n  }\n}\n'],
  ['matlab', 'src/name.m', 'function y = name(x)\n  if x > 0\n    y = x;\n  else\n    y = 0;\n  end\nend\n'],
  ['powershell', 'src/name.ps1', 'function name($x) {\n  if ($x -gt 0) {\n    return $x\n  } else {\n    return 0\n  }\n}\n'],
  ['swift', 'src/name.swift', 'func name(x: Int) -> Int {\n  if x > 0 {\n    return x\n  } else {\n    return 0\n  }\n}\n'],
  ['objective-c', 'src/name.m', 'int name(int x) {\n  if (x > 0) {\n    return x;\n  } else {\n    return 0;\n  }\n}\n'],
  ['haskell', 'src/name.hs', 'name x = if x > 0 then x else 0\n'],
  ['elixir', 'src/name.ex', 'def name(x) do\n  if x > 0 do\n    x\n  else\n    0\n  end\nend\n'],
  ['erlang', 'src/name.erl', 'name(X) ->\n  if\n    X > 0 -> X;\n    true -> 0\n  end.\n'],
  ['ocaml', 'src/name.ml', 'let name x = if x > 0 then x else 0\n'],
  ['fsharp', 'src/name.fs', 'let name x = if x > 0 then x else 0\n'],
  ['clojure', 'src/name.clj', '(defn name [x] (if (> x 0) x 0))\n'],
  ['terraform', 'src/name.tf', 'variable "limit" {\n  type = number\n  default = 1\n}\n'],
  ['solidity', 'src/name.sol', 'function name(int x) returns (int) {\n  if (x > 0) {\n    return x;\n  } else {\n    return 0;\n  }\n}\n'],
  ['vyper', 'src/name.vy', 'def name(x: int128) -> int128:\n  if x > 0:\n    return x\n  else:\n    return 0\n'],
  ['fortran', 'src/name.f90', 'function name(x) result(y)\n  if (x > 0) then\n    y = x\n  else\n    y = 0\n  end if\nend function name\n'],
  ['cobol', 'src/name.cob', 'NAME.\nIF X > 0 THEN\nMOVE X TO Y\nELSE\nMOVE 0 TO Y\nEND-IF.\n'],
  ['verilog', 'src/name.v', 'function int name;\n  input int x;\n  if (x > 0) name = x;\n  else name = 0;\nendfunction\n'],
  ['vhdl', 'src/name.vhd', 'function name(x: integer) return integer is\nbegin\n  if x > 0 then\n    return x;\n  else\n    return 0;\n  end if;\nend function;\n'],
  ['systemverilog', 'src/name.sv', 'function int name(int x);\n  if (x > 0) name = x;\n  else name = 0;\nendfunction\n'],
];

test('every grammar-only language has a bounded component that records structure and does not execute', () => {
  assert.equal(samples.length, grammarBoundedLanguageIds.length);
  assert.deepEqual(samples.map(item => item[0]), grammarBoundedLanguageIds);
  for (const [language, path, source] of samples) {
    const report = analyzeGrammarSubset(language, source, path);
    assert.equal(report.status, 'PARSED', language + ' ' + report.diagnostics[0]?.message);
    assert.equal(report.language, language);
    assert.equal(report.executed, false, language);
    assert.equal(report.nativeExecution, 'NOT_PERFORMED', language);
    assert.equal(report.semanticAnalysis, 'NOT_IMPLEMENTED', language);
    assert.equal(report.reachingDefinitions, 'NOT_DECIDED', language);
    assert.equal(report.proof, 'NOT_A_PROOF', language);
    assert.equal(report.functions[0].name, language === 'cobol' ? 'NAME' : language === 'terraform' ? 'limit' : 'name', language);
    assert.equal(report.dependencies.status, 'NO_EXTERNAL_DEPENDENCY', language);
    assert.deepEqual(report.completedCapabilities, ['DECLARATIONS', 'DECLARATION_RANGES']);
    const declared = report.symbols[0];
    assert.equal(Buffer.from(source).subarray(declared.startByte, declared.endByte).toString('utf8'), declared.name, language);
    if (language === 'terraform') {
      assert.equal(report.controlFlow.status, 'NOT_RECORDED');
    } else {
      assert.equal(report.controlFlow.successors.some(item => item.edge === 'THEN'), true, language);
      assert.equal(report.controlFlow.successors.some(item => item.edge === 'ELSE'), true, language);
    }
  }
});

test('imports, loops and broken syntax stay unresolved and unexecuted', () => {
  const rejected = analyzeGrammarSubset('swift', 'import Foundation\n', 'src/name.swift');
  assert.equal(rejected.status, 'REJECTED');
  assert.equal(rejected.dependencies.status, 'REJECTED_NOT_FOLLOWED');
  assert.equal(rejected.executed, false);
  const looped = analyzeGrammarSubset('julia', 'function name(x)\n  while x > 0\n  end\nend\n', 'src/name.jl');
  assert.equal(looped.status, 'UNSUPPORTED');
  assert.equal(looped.executed, false);
  const broken = analyzeGrammarSubset('haskell', 'name x =\n', 'src/name.hs');
  assert.equal(broken.status, 'SYNTAX_ERROR');
  assert.equal(broken.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.throws(() => analyzeGrammarSubset('julia', 'function name(x)\nend\n', '../name.jl'));
  assert.throws(() => analyzeGrammarSubset('julia', 'function name(x)\nend\n', 'src/name.swift'));
});

test('catalog keeps the native grammar profile first and adds the bounded component', () => {
  const catalog = catalogLanguageCapabilities();
  for (const language of grammarBoundedLanguageIds) {
    const coverage = catalog.languages.find(item => item.id === language).coverage;
    assert.equal(coverage.parsing.profiles[0].id, 'grammar-syntax:' + language);
    assert.equal(coverage.parsing.profiles[1].id, language + '-bounded-subset-syntax');
    assert.equal(coverage.parsing.profiles[1].evidence.independentQualification, 'NOT_QUALIFIED');
    assert.equal(coverage.syntacticDataFlow.profiles[0].id, language + '-bounded-subset-syntactic-data-flow');
    assert.equal(coverage.submittedDependencies.profiles[0].id, language + '-bounded-subset-dependencies');
    assert.equal(coverage.syntacticDataFlow.runStatus, 'NOT_EXECUTED');
    if (language === 'vyper') {
      assert.equal(coverage.syntacticControlFlow.profiles[0].id, 'vyper-reviewed-statement-flow');
    } else {
      assert.equal(coverage.syntacticControlFlow.profiles[0].id, language + '-bounded-subset-control-flow');
    }
  }
});
