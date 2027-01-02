import assert from 'node:assert/strict';
import {test} from 'node:test';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
import {structuredSyntaxEvidence, structuredSyntaxLanguageIds} from '../src/structured-syntax-evidence.js';

const samples = [
  ['julia', 'src/name.jl', 'function name(x)\n  if x > 0\n    return x\n  else\n    return 0\n  end\nend\n', 'name'],
  ['r', 'src/name.R', 'name <- function(x) {\n  if (x > 0) {\n    return(x)\n  } else {\n    return(0)\n  }\n}\n', 'name'],
  ['matlab', 'src/name.m', 'function y = name(x)\n  if x > 0\n    y = x;\n  else\n    y = 0;\n  end\nend\n', 'name'],
  ['powershell', 'src/name.ps1', 'function name($x) {\n  if ($x -gt 0) {\n    return $x\n  } else {\n    return 0\n  }\n}\n', 'name'],
  ['swift', 'src/name.swift', 'func name(x: Int) -> Int {\n  if x > 0 {\n    return x\n  } else {\n    return 0\n  }\n}\n', 'name'],
  ['objective-c', 'src/name.m', 'int name(int x) {\n  if (x > 0) {\n    return x;\n  } else {\n    return 0;\n  }\n}\n', 'name'],
  ['haskell', 'src/name.hs', 'name x = if x > 0 then x else 0\n', 'name'],
  ['elixir', 'src/name.ex', 'def name(x) do\n  if x > 0 do\n    x\n  else\n    0\n  end\nend\n', 'name'],
  ['erlang', 'src/name.erl', 'name(X) ->\n  if\n    X > 0 -> X;\n    true -> 0\n  end.\n', 'name'],
  ['ocaml', 'src/name.ml', 'let name x = if x > 0 then x else 0\n', 'name'],
  ['fsharp', 'src/name.fs', 'let name x = if x > 0 then x else 0\n', 'name'],
  ['clojure', 'src/name.clj', '(defn name [x] (if (> x 0) x 0))\n', 'name'],
  ['terraform', 'src/name.tf', 'variable "limit" {\n  type = number\n  default = 1\n}\n', 'limit'],
  ['solidity', 'src/name.sol', 'function name(int x) returns (int) {\n  if (x > 0) {\n    return x;\n  } else {\n    return 0;\n  }\n}\n', 'name'],
  ['vyper', 'src/name.vy', 'def name(x: int128) -> int128:\n  if x > 0:\n    return x\n  else:\n    return 0\n', 'name'],
  ['fortran', 'src/name.f90', 'function name(x) result(y)\n  if (x > 0) then\n    y = x\n  else\n    y = 0\n  end if\nend function name\n', 'name'],
  ['cobol', 'src/name.cob', 'NAME.\nIF X > 0 THEN\nMOVE X TO Y\nELSE\nMOVE 0 TO Y\nEND-IF.\n', 'NAME'],
  ['verilog', 'src/name.v', 'function int name;\n  input int x;\n  if (x > 0) name = x;\n  else name = 0;\nendfunction\n', 'name'],
  ['vhdl', 'src/name.vhd', 'function name(x: integer) return integer is\nbegin\n  if x > 0 then\n    return x;\n  else\n    return 0;\n  end if;\nend function;\n', 'name'],
  ['systemverilog', 'src/name.sv', 'function int name(int x);\n  if (x > 0) name = x;\n  else name = 0;\nendfunction\n', 'name'],
  ['c', 'pick.c', 'int pick(int n) {\n  if (n > 0) {\n    return 1;\n  } else {\n    return 0;\n  }\n}\n', 'pick'],
  ['cpp', 'flag.cpp', 'bool flag(int n) {\n  if (n > 0) {\n    return true;\n  } else {\n    return false;\n  }\n}\n', 'flag'],
  ['rust', 'add.rs', 'fn add(left: i32, right: i32) -> i32 {\n  let sum = left + right;\n  sum\n}\n', 'add'],
  ['java', 'Sample.java', 'public class Sample {\n  public static int add(int left, int right) {\n    return left + right;\n  }\n}\n', 'add'],
  ['shell', 'count.sh', 'count=0\nif [ "$count" = 0 ]; then\n  count=1\nelse\n  count=2\nfi\n', null],
  ['php', 'add.php', '<?php\nfunction add($left, $right) {\n  return $left + $right;\n}\n', 'add'],
  ['ruby', 'pick.rb', 'def pick(n)\n  if n > 0\n    return 1\n  else\n    return 0\n  end\nend\n', 'pick'],
  ['lua', 'add.lua', 'function add(left, right)\n  local sum = left + right\n  return sum\nend\n', 'add'],
  ['sql', 'adults.sql', 'SELECT name FROM people WHERE age > 17\n', 'name'],
  ['graphql', 'person.graphql', 'query Person {\n  person(age: 18) {\n    name\n  }\n}\n', 'Person'],
  ['ada', 'lib/add.adb', 'function Add(Left : Integer; Right : Integer) return Integer is\n   Sum : Integer := Left + Right;\nbegin\n   if Sum > 0 then\n      return Sum;\n   else\n      return 0;\n   end if;\nend Add;\n', 'Add'],
  ['assembly', 'lib/start.s', '.text\n.globl start\nstart:\nnop\nret\n', 'start'],
  ['csharp', 'lib/add.cs', 'int add(int left, int right) {\n  int sum = left + right;\n  if (sum > 0) {\n    return sum;\n  } else {\n    return 0;\n  }\n}\n', 'add'],
  ['dart', 'lib/add.dart', 'int add(int left, int right) {\n  int sum = left + right;\n  if (sum > 0) {\n    return sum;\n  } else {\n    return 0;\n  }\n}\n', 'add'],
  ['kotlin', 'lib/add.kt', 'fun add(left: Int, right: Int): Int {\n  val sum: Int = left + right\n  if (sum > 0) {\n    return sum\n  } else {\n    return 0\n  }\n}\n', 'add'],
  ['scala', 'lib.scala', 'def increment(value: Int): Int = value + 1\n', 'increment'],
  ['zig', 'lib/add.zig', 'fn add(left: i32, right: i32) i32 {\n  const sum = left + right;\n  if (sum > 0) {\n    return sum;\n  } else {\n    return 0;\n  }\n}\n', 'add'],
  ['html', 'page.html', '<!doctype html><p>ok</p>\n', null],
  ['css', 'site.css', 'p { color: #fff; }\n', null],
  ['yaml', 'config.yaml', '%YAML 1.2\n---\nlimit: &base 1\nother: *base\n', null],
  ['dockerfile', 'Dockerfile', 'FROM scratch AS base\nFROM base AS build\nCOPY --from=base /a /b\n', null],
];

test('bounded parsers project structured ranges without a semantic claim', () => {
  assert.deepEqual(samples.map(row => row[0]), structuredSyntaxLanguageIds);
  for (const [language, path, source, name] of samples) {
    const evidence = structuredSyntaxEvidence(language, source, path);
    assert.equal(evidence.status, 'RECORDED', language + ' ' + evidence.reason);
    assert.equal(evidence.executed, false, language);
    assert.equal(evidence.semanticAnalysis, 'NOT_IMPLEMENTED', language);
    assert.equal(evidence.proof, 'NOT_A_PROOF', language);
    assert.equal(evidence.productionReady, false, language);
    assert.equal(evidence.runtimeResolution, 'NOT_EVALUATED', language);
    if (name) {
      const declaration = evidence.declarations.find(row => row.name === name);
      assert.ok(declaration, language);
      const slice = Buffer.from(source).subarray(declaration.startByte, declaration.endByte).toString();
      assert.equal(slice.includes(name), true, language);
    } else {
      assert.ok(evidence.successors.length > 0 || evidence.reads.length > 0, language);
    }
  }
});

test('a rejected import is recorded as unresolved and is not executed', () => {
  const evidence = structuredSyntaxEvidence('swift', 'import Foundation\n', 'src/name.swift');
  assert.equal(evidence.status, 'NOT_RECORDED');
  assert.equal(evidence.executed, false);
  assert.equal(evidence.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.deepEqual(evidence.declarations, []);
});

test('the language trace keeps this evidence partial and unverified', () => {
  const trace = languageRequirementTrace();
  assert.equal(trace.productionReady, false);
  assert.equal(trace.summary.counts.FULLY_IMPLEMENTED_VERIFIED, 0);
  for (const language of structuredSyntaxLanguageIds) {
    const row = trace.languages.find(item => item.id === language).requirements.find(item => item.id === 'LANG-21');
    assert.equal(row.status, 'PARTIALLY_IMPLEMENTED', language);
    const structured = row.evidence.find(profile => profile.implementation === 'backend/src/structured-syntax-evidence.js');
    assert.ok(structured, language);
    assert.equal(structured.evidence.independentQualification, 'NOT_QUALIFIED', language);
  }
});
