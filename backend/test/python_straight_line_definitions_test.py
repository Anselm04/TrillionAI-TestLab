import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

WORKER = Path(__file__).resolve().parents[1] / "tools" / "python-straight-line-definitions.py"


def run_loads(text, **changes):
    source = text.encode()
    request = {
        "schemaVersion": 1, "path": "src/module.py",
        "sourceBase64": base64.b64encode(source).decode(),
        "sourceSha256": hashlib.sha256(source).hexdigest(),
        "revisionSha256": "c" * 64,
        **changes,
    }
    result = subprocess.run([sys.executable, "-I", "-S", "-B", str(WORKER)],
                            input=json.dumps(request), capture_output=True,
                            encoding="utf-8", timeout=15, check=True)
    return json.loads(result.stdout)


class StraightLineTests(unittest.TestCase):
    def test_parameter_then_reassignment_and_rhs_order(self):
        result = run_loads("def f(x):\n    y = x\n    x = y\n    return x\n")
        self.assertEqual(result["status"], "CLASSIFIED", result)
        self.assertEqual(result["reachingDefinitions"], "BOUNDED_STRAIGHT_LINE_ONLY")
        self.assertFalse(result["executed"])
        self.assertFalse(result["implementationLinked"])
        self.assertEqual(result["proof"], "NOT_A_PROOF")
        self.assertEqual([(u["name"], u["definition"]["kind"], u["definition"]["line"]) for u in result["uses"]],
                         [("x", "PARAMETER", 1), ("y", "ASSIGNMENT", 2), ("x", "ASSIGNMENT", 3)])
        self.assertEqual(result["analyzerSha256"], hashlib.sha256(WORKER.read_bytes()).hexdigest())

    def test_unbound_local_and_external(self):
        result = run_loads("def f():\n    x = x\n    return external\n")
        self.assertEqual(result["status"], "CLASSIFIED", result)
        self.assertEqual([u["classification"] for u in result["uses"]],
                         ["LOCAL_BEFORE_DEFINITION", "OUTSIDE_SCOPE_UNRESOLVED"])
        self.assertTrue(all(u["definition"] is None for u in result["uses"]))

    def test_scope_separation(self):
        result = run_loads("def f(x):\n    return x\ndef g(x):\n    return x\n")
        self.assertEqual(result["status"], "CLASSIFIED", result)
        self.assertEqual([u["definition"]["line"] for u in result["uses"]], [1, 3])

    def test_unsupported_clears_partial_evidence(self):
        for body in ["    if x:\n        x = 1\n", "    x = call()\n", "    del x\n",
                     "    global x\n", "    return x\n    x = 1\n", "    x += 1\n",
                     "    x = [i for i in x]\n"]:
            result = run_loads("def f(x):\n    y = x\n" + body)
            self.assertIn(result["status"], ("UNMODELED_SCOPE", "FAILED"), result)
            self.assertEqual(result["uses"], [])
            self.assertEqual(result["reachingDefinitions"], "NOT_DECIDED")

    def test_invalid_source_and_digest(self):
        self.assertEqual(run_loads("def f(:\n")["status"], "FAILED")
        self.assertEqual(run_loads("def f():\n    pass\n", sourceSha256="0" * 64)["status"], "BLOCKED")


class StructuredControlFlowTests(unittest.TestCase):
    def test_if_else_may_reaching(self):
        result = run_loads("def f(x):\n    if x:\n        y = 1\n    else:\n        y = 2\n    return y\n", schemaVersion=2)
        self.assertEqual(result["status"], "CLASSIFIED", result)
        self.assertEqual(result["reachingDefinitions"], "BOUNDED_SYNTACTIC_CONTROL_FLOW")
        self.assertEqual(result["schemaVersion"], 2)
        self.assertEqual(result["scope"], "STRUCTURED_LOCAL_DEFINITIONS")
        [use] = [u for u in result["uses"] if u["name"] == "y"]
        self.assertEqual(use["classification"], "MULTIPLE_REACHING_DEFINITIONS")
        self.assertFalse(use["mayBeUnbound"])
        self.assertEqual([definition["line"] for definition in use["definitions"]], [3, 5])

    def test_for_loop_target_and_zero_iterations(self):
        result = run_loads("def f(items):\n    for x in items:\n        y = x\n    return y\n", schemaVersion=2)
        self.assertEqual(result["status"], "CLASSIFIED", result)
        self.assertEqual(result["reachingDefinitions"], "BOUNDED_SYNTACTIC_CONTROL_FLOW")

        loop_use, later_use = result["uses"][1:]
        self.assertEqual(loop_use["definitions"], [{"kind": "LOOP_TARGET", "line": 2, "column": 8}])
        self.assertEqual(later_use["classification"], "POSSIBLY_UNBOUND_LOCAL")
        self.assertTrue(later_use["mayBeUnbound"])

    def test_unsupported_still_clears(self):
        result = run_loads("def f(x):\n    with open(x) as f:\n        pass\n", schemaVersion=2)
        self.assertIn(result["status"], ("UNMODELED_SCOPE", "FAILED"), result)
        self.assertEqual(result["uses"], [])
        self.assertEqual(result["reachingDefinitions"], "NOT_DECIDED")
        if result["status"] == "UNMODELED_SCOPE":
            self.assertEqual(result["reason"], "OUTSIDE_STRUCTURED_SUBSET")


if __name__ == "__main__":
    unittest.main()
