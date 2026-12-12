import base64
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
WORKER = BACKEND / "tools" / "python-bounded-flow.py"
REVISION = "b" * 64


def digest(value):
    return hashlib.sha256(value).hexdigest()


def run_flow(source, path="src/example.py"):
    if isinstance(source, str):
        source = source.encode("utf-8")
    request = {
        "schemaVersion": 1,
        "path": path,
        "revisionSha256": REVISION,
        "sourceSha256": digest(source),
        "sourceBase64": base64.b64encode(source).decode("ascii"),
    }
    process = subprocess.run(
        [sys.executable, "-I", "-S", "-B", str(WORKER)],
        input=json.dumps(request).encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=15,
        check=False,
    )
    try:
        result = json.loads(process.stdout.decode("utf-8"))
    except Exception as error:
        raise AssertionError(
            "Flow analyzer did not return JSON: " + str(error) +
            process.stderr.decode("utf-8", "replace")
        ) from error
    return process, result


def call_named(result, callee, scope=None):
    matches = [item for item in result["calls"] if item.get("callee") == callee]
    if scope is not None:
        matches = [item for item in matches if item["scope"] == scope]
    if len(matches) != 1:
        raise AssertionError(callee + " calls: " + json.dumps(result["calls"]))
    return matches[0]


def function_named(result, name):
    matches = [item for item in result["functions"] if item["name"] == name]
    if len(matches) != 1:
        raise AssertionError(name + " functions: " + json.dumps(result["functions"]))
    return matches[0]


class PythonBoundedFlowTests(unittest.TestCase):
    def test_conditional_return_does_not_hide_implicit_none(self):
        _, report = run_flow(
            "def maybe(flag):\n    if flag:\n        return 4\n"
            "def complete(flag):\n    if flag:\n        return 4\n    else:\n        return 4\n"
            "def caller(flag):\n    a = maybe(flag)\n    return complete(flag)\n"
        )
        self.assertEqual(function_named(report, "maybe")["returnStatus"], "AMBIGUOUS")
        self.assertEqual(call_named(report, "maybe")["flow"]["status"], "AMBIGUOUS")
        self.assertEqual(call_named(report, "complete")["flow"]["status"], "LITERAL")

    def test_required_keyword_arguments_and_unpacking(self):
        _, report = run_flow(
            "def choose(first, /, second):\n    return second\n"
            "def keyword():\n    return choose(1, second=4)\n"
            "def positional_only():\n    return choose(first=1, second=4)\n"
            "def duplicate():\n    return choose(1, 2, second=4)\n"
            "def unpack_positional(values):\n    return choose(*values, 4)\n"
            "def unpack_keywords(values):\n    return choose(1, **values)\n"
        )
        self.assertEqual(call_named(report, "choose", "keyword")["flow"],
                         {"status": "LITERAL", "literal": {"type": "int", "value": "4"}})
        for scope in ("positional_only", "duplicate", "unpack_positional", "unpack_keywords"):
            self.assertEqual(call_named(report, "choose", scope)["flow"]["status"], "NOT_MODELED")

    def test_keyword_only_arguments_and_immutable_defaults(self):
        _, report = run_flow(
            "def choose(prefix=1, /, *, result=7):\n    return result\n"
            "def required(*, result):\n    return result\n"
            "def dynamic(value=other()):\n    return value\n"
            "def defaulted():\n    return choose()\n"
            "def override():\n    return choose(result=8)\n"
            "def named():\n    return required(result=9)\n"
            "def positional():\n    return required(9)\n"
            "def missing():\n    return required()\n"
            "def undecided():\n    return dynamic()\n"
        )
        for callee, scope, value in (("choose", "defaulted", "7"), ("choose", "override", "8"),
                                     ("required", "named", "9")):
            self.assertEqual(call_named(report, callee, scope)["flow"],
                             {"status": "LITERAL", "literal": {"type": "int", "value": value}})
        for callee, scope in (("required", "positional"), ("required", "missing"),
                              ("dynamic", "undecided")):
            self.assertEqual(call_named(report, callee, scope)["flow"]["status"], "NOT_MODELED")

    def test_unrepresentable_default_stays_unresolved(self):
        process, report = run_flow(
            r"def take(value='\ud800'):" + "\n    return value\n"
            "def caller():\n    return take()\n"
        )
        self.assertEqual(process.returncode, 0)
        self.assertEqual(call_named(report, "take", "caller")["flow"]["status"], "NOT_MODELED")

    def test_toolchain_is_pinned_and_does_not_execute_source(self):
        self.assertEqual(sys.version_info[:3], (3, 12, 8))
        source = 'print("EXECUTED_SENTINEL")\nraise SystemExit(7)\n'
        process, result = run_flow(source)
        self.assertEqual(process.returncode, 0)
        self.assertEqual(process.stderr, b"")
        self.assertNotIn(b"EXECUTED_SENTINEL", process.stdout)
        self.assertEqual(result["executed"], False)
        self.assertEqual(result["semanticAnalysis"], "NOT_IMPLEMENTED")
        self.assertEqual(result["assurance"]["wholeSystem"], "NOT_ASSURED")
        self.assertEqual(result["assurance"]["proof"], "NOT_A_PROOF")
        self.assertEqual(result["assurance"]["customerRunStatus"], "NOT_EXECUTED")
        self.assertEqual(result["languageVersion"], "3.12.8")
        self.assertEqual(result["analyzer"]["analyzerId"], "testlab-python-bounded-flow")
        self.assertEqual(result["analyzer"]["grammarId"], "cpython-ast")
        self.assertEqual(result["analyzer"]["analyzerSha256"], digest(WORKER.read_bytes()))
        self.assertNotIn(b"exec(", WORKER.read_bytes())
        self.assertNotIn(b"eval(", WORKER.read_bytes())

    def test_parameter_passthrough_and_stable_local_are_bounded(self):
        source = (
            "def inner(value):\n"
            "    return value\n"
            "def outer(item):\n"
            "    return inner(item)\n"
            "def stable():\n"
            "    number = 4\n"
            "    return inner(number)\n"
        )
        process, result = run_flow(source)
        self.assertEqual(process.returncode, 0)
        self.assertEqual(result["status"], "STRUCTURED")
        self.assertEqual(function_named(result, "inner")["returnStatus"], "PARAMETER")
        outer = call_named(result, "inner", "outer")
        self.assertEqual(outer["resolution"], "DIRECT")
        self.assertEqual(outer["flow"]["status"], "PARAMETER")
        self.assertEqual(outer["flow"]["parameter"], "item")
        stable = [item for item in result["calls"] if item["scope"] == "stable"]
        self.assertEqual(len(stable), 1)
        self.assertEqual(stable[0]["flow"], {"literal": {"type": "int", "value": "4"}, "status": "LITERAL"})
        number = [item for item in result["mutations"] if item["name"] == "number"]
        self.assertEqual(number[0]["classification"], "STABLE_CONST")

    def test_mutable_store_is_not_a_stable_value(self):
        source = (
            "def counter(start):\n"
            "    total = 0\n"
            "    total += start\n"
            "    total = total\n"
            "    return 1\n"
        )
        _, result = run_flow(source)
        self.assertEqual(result["status"], "STRUCTURED")
        self.assertEqual(function_named(result, "counter")["returnStatus"], "LITERAL")
        self.assertEqual(function_named(result, "counter")["literal"], {"type": "int", "value": "1"})
        total = [item for item in result["mutations"] if item["name"] == "total"][0]
        self.assertEqual(total["classification"], "MUTABLE")
        self.assertGreaterEqual(total["stores"], 2)

    def test_dynamic_properties_and_indirect_calls_stay_unresolved(self):
        source = (
            "def dynamic(obj, key):\n"
            "    reflected = getattr(obj, key)\n"
            "    indexed = obj[key]\n"
            "    named = getattr(obj, \"ready\")\n"
            "    return reflected\n"
            "def parameter_call(func, value):\n"
            "    return func(value)\n"
        )
        _, result = run_flow(source)
        self.assertEqual(result["status"], "UNRESOLVED_REMAINS")
        resolutions = {item["resolution"] for item in result["properties"]}
        self.assertIn("DYNAMIC_NOT_RESOLVED", resolutions)
        self.assertIn("CONSTANT_NAME_UNRESOLVED", resolutions)
        named = [item for item in result["properties"] if item.get("name") == "ready"]
        self.assertEqual(named[0]["op"], "getattr")
        indirect = call_named(result, "func")
        self.assertEqual(indirect["resolution"], "PARAMETER_INDIRECT")
        self.assertEqual(indirect["flow"]["status"], "NOT_FOLLOWED")
        self.assertEqual(result["coverage"]["semanticAnalysis"], "NOT_IMPLEMENTED")

    def test_stable_indirect_call_passes_a_literal(self):
        source = (
            "def target(value):\n"
            "    return value\n"
            "def choose():\n"
            "    selected = target\n"
            "    return selected(2)\n"
        )
        _, result = run_flow(source)
        self.assertEqual(result["status"], "STRUCTURED")
        chosen = call_named(result, "selected")
        self.assertEqual(chosen["resolution"], "INDIRECT_STABLE_FUNCTION")
        self.assertEqual(chosen["target"], "target")
        self.assertEqual(chosen["flow"]["status"], "LITERAL")
        self.assertEqual(chosen["flow"]["literal"]["value"], "2")

    def test_reassigned_function_is_not_a_stable_call(self):
        source = (
            "def first(value):\n"
            "    return value\n"
            "def second(value):\n"
            "    return 1\n"
            "def choose():\n"
            "    selected = first\n"
            "    selected = second\n"
            "    return selected(1)\n"
        )
        _, result = run_flow(source)
        self.assertEqual(result["status"], "UNRESOLVED_REMAINS")
        chosen = call_named(result, "selected")
        self.assertEqual(chosen["resolution"], "INDIRECT_MUTABLE")
        self.assertNotIn("target", chosen)

    def test_direct_and_mutual_recursion_are_not_unfolded(self):
        source = (
            "def fact(number):\n"
            "    return fact(number)\n"
            "def left(value):\n"
            "    return right(value)\n"
            "def right(value):\n"
            "    return left(value)\n"
        )
        _, result = run_flow(source)
        self.assertEqual(result["status"], "UNRESOLVED_REMAINS")
        recursive = call_named(result, "fact")
        self.assertEqual(recursive["resolution"], "DIRECT")
        self.assertTrue(recursive["recursive"])
        self.assertEqual(recursive["flow"]["status"], "RECURSION_NOT_UNFOLDED")
        self.assertNotIn("literal", recursive["flow"])
        kinds = {(item["kind"], tuple(item["functions"])) for item in result["recursion"]}
        self.assertIn(("DIRECT", ("fact",)), kinds)
        self.assertIn(("MUTUAL", ("left", "right")), kinds)

    def test_class_method_literal_is_bounded_and_inheritance_is_not(self):
        source = (
            "class Box:\n"
            "    def read(self):\n"
            "        return 1\n"
            "def use():\n"
            "    box = Box()\n"
            "    return box.read()\n"
            "class Base:\n"
            "    pass\n"
            "class Child(Base):\n"
            "    def read(self):\n"
            "        return 1\n"
            "def inherited():\n"
            "    child = Child()\n"
            "    return child.read()\n"
        )
        _, result = run_flow(source)
        self.assertEqual(result["status"], "UNRESOLVED_REMAINS")
        direct = [item for item in result["calls"] if item["scope"] == "use" and item.get("callee") == "read"][0]
        self.assertEqual(direct["resolution"], "BOUNDED_CLASS_METHOD")
        self.assertEqual(direct["target"], "Box.read")
        self.assertEqual(direct["flow"]["status"], "LITERAL")
        self.assertEqual(direct["flow"]["literal"]["value"], "1")
        blocked = [item for item in result["calls"] if item["scope"] == "inherited"][0]
        self.assertEqual(blocked["resolution"], "INDIRECT_NOT_RESOLVED")
        self.assertFalse(blocked["recursive"])

    def test_method_recursion_and_reassigned_receiver(self):
        source = (
            "class Box:\n"
            "    def walk(self, count):\n"
            "        return self.walk(count)\n"
            "def reassigned():\n"
            "    box = Box()\n"
            "    box = Box()\n"
            "    return box.walk(1)\n"
        )
        _, result = run_flow(source)
        self.assertEqual(result["status"], "UNRESOLVED_REMAINS")
        recursive = [item for item in result["calls"] if item["scope"] == "Box.walk"][0]
        self.assertEqual(recursive["resolution"], "METHOD_SELF")
        self.assertTrue(recursive["recursive"])
        self.assertEqual(recursive["flow"]["status"], "RECURSION_NOT_UNFOLDED")
        moved = [item for item in result["calls"] if item["scope"] == "reassigned"][0]
        self.assertEqual(moved["resolution"], "INDIRECT_NOT_RESOLVED")
        groups = [item for item in result["recursion"] if "Box.walk" in item["functions"]]
        self.assertEqual(groups[0]["kind"], "DIRECT")

    def test_imports_are_not_followed(self):
        source = (
            "import math\n"
            "def use(value):\n"
            "    return math.floor(value)\n"
        )
        _, result = run_flow(source)
        self.assertEqual(result["dependencies"], [{"followed": False, "requested": "math"}])
        self.assertEqual(call_named(result, "floor")["resolution"], "IMPORT_NOT_FOLLOWED")
        self.assertEqual(result["status"], "UNRESOLVED_REMAINS")
        self.assertEqual(result["assurance"]["imports"], "NOT_FOLLOWED")

    def test_syntax_errors_and_digest_mismatch_fail_closed(self):
        process, result = run_flow("def\n")
        self.assertEqual(process.returncode, 0)
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["diagnostics"][0]["code"], "SYNTAX_ERROR")
        self.assertEqual(result["executed"], False)
        source = b"value = 1\n"
        request = {
            "schemaVersion": 1,
            "path": "src/example.py",
            "revisionSha256": REVISION,
            "sourceSha256": digest(b"other"),
            "sourceBase64": base64.b64encode(source).decode("ascii"),
        }
        blocked = subprocess.run(
            [sys.executable, "-I", "-S", "-B", str(WORKER)],
            input=json.dumps(request).encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=15,
            check=False,
        )
        self.assertEqual(blocked.returncode, 2)
        self.assertEqual(json.loads(blocked.stdout.decode("utf-8"))["reason"], "SOURCE_DIGEST_OR_SIZE_MISMATCH")


if __name__ == "__main__":
    unittest.main()
