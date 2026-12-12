import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

WORKER = Path(__file__).resolve().parents[1] / "tools" / "python-same-scope-loads.py"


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


class SameScopeLoadTests(unittest.TestCase):
    def test_binds_an_unassigned_parameter_and_refuses_other_loads(self):
        result = run_loads("""
def outer(parameter):
    value = 1
    def inner(kept):
        return value + kept
    return value + parameter
""")
        self.assertEqual(result["status"], "CLASSIFIED", result.get("detail"))
        self.assertFalse(result["executed"])
        self.assertEqual(result["reachingDefinitions"], "NOT_DECIDED")
        self.assertEqual(result["semanticAnalysis"], "NOT_IMPLEMENTED")
        self.assertEqual(result["analyzerSha256"], hashlib.sha256(WORKER.read_bytes()).hexdigest())
        uses = {(item["scopeName"], item["name"]): item["classification"] for item in result["uses"]}
        self.assertEqual(uses[("outer", "parameter")], "BOUND_TO_PARAMETER")
        self.assertEqual(uses[("outer", "value")], "REACHING_DEFINITION_NOT_DECIDED")
        self.assertEqual(uses[("inner", "value")], "OUTSIDE_SCOPE_UNRESOLVED")
        self.assertEqual(uses[("inner", "kept")], "BOUND_TO_PARAMETER")

    def test_binds_only_a_parameter_that_is_not_assigned(self):
        result = run_loads("def shown(parameter):\n    return parameter\n")
        self.assertEqual(result["status"], "CLASSIFIED", result.get("detail"))
        self.assertEqual(result["uses"], [{
            "name": "parameter", "line": 2, "scopeName": "shown", "scopeLine": 1,
            "classification": "BOUND_TO_PARAMETER",
        }])

    def test_leaves_globals_and_unmodeled_scopes_unresolved(self):
        missing = run_loads("def inner():\n    return missing\n")
        self.assertEqual(missing["status"], "CLASSIFIED", missing.get("detail"))
        self.assertEqual(missing["uses"][0]["classification"], "OUTSIDE_SCOPE_UNRESOLVED")
        declared = run_loads("def inner():\n    global module_value\n    return module_value\n")
        self.assertEqual(declared["status"], "CLASSIFIED", declared.get("detail"))
        self.assertEqual(declared["uses"][0]["classification"], "OUTSIDE_SCOPE_UNRESOLVED")
        refused = run_loads("values = [item for item in items]\n")
        self.assertEqual(refused["status"], "UNMODELED_SCOPE")
        self.assertEqual(refused["uses"], [])
        syntax = run_loads("def inner(:\n")
        self.assertEqual(syntax["status"], "FAILED")
        self.assertEqual(syntax["uses"], [])
        drift = run_loads("value = 1\n", sourceSha256="0" * 64)
        self.assertEqual(drift["status"], "BLOCKED")
        self.assertEqual(drift["uses"], [])


if __name__ == "__main__":
    unittest.main()
