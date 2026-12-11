import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

WORKER = Path(__file__).resolve().parents[1] / "tools" / "python-lexical-scopes.py"


def run_scope(text, **changes):
    source = text.encode()
    request = {
        "schemaVersion": 1, "path": "src/module.py",
        "sourceBase64": base64.b64encode(source).decode(),
        "sourceSha256": hashlib.sha256(source).hexdigest(),
        "revisionSha256": "b" * 64,
        **changes,
    }
    result = subprocess.run([sys.executable, "-I", "-S", "-B", str(WORKER)],
                            input=json.dumps(request), capture_output=True,
                            encoding="utf-8", timeout=15, check=True)
    return json.loads(result.stdout)


class LexicalScopesTests(unittest.TestCase):
    def test_classifies_nonlocal_parameter_import_and_explicit_global(self):
        result = run_scope("""
import package
raise AssertionError("must not execute")
def outer(parameter):
    captured = parameter
    def inner():
        global module_value
        nonlocal captured
        captured = package.value
        module_value = captured
    return inner
""")
        self.assertEqual(result["status"], "CLASSIFIED")
        self.assertFalse(result["executed"])
        self.assertEqual(result["revisionSha256"], "b" * 64)
        self.assertEqual(result["analyzerSha256"], hashlib.sha256(WORKER.read_bytes()).hexdigest())
        module, outer, inner = result["scopes"]
        self.assertEqual([module["parentId"], outer["parentId"], inner["parentId"]], [None, 0, 1])
        symbols = lambda scope: {entry["name"]: entry for entry in scope["symbols"]}
        self.assertTrue(symbols(module)["package"]["imported"])
        self.assertTrue(symbols(outer)["parameter"]["parameter"])
        self.assertTrue(symbols(inner)["module_value"]["declaredGlobal"])
        self.assertTrue(symbols(inner)["captured"]["free"])
        self.assertTrue(symbols(inner)["captured"]["nonlocal"])
        self.assertTrue(symbols(inner)["package"]["global"])

    def test_rejects_scope_errors_and_digest_mismatch(self):
        bad = run_scope("def inner():\n    nonlocal missing\n")
        self.assertEqual(bad["status"], "FAILED")
        self.assertEqual(bad["reason"], "INVALID_PYTHON_SCOPE_OR_SYNTAX")
        self.assertEqual(bad["scopes"], [])
        drift = run_scope("value = 1\n", sourceSha256="0" * 64)
        self.assertEqual(drift["status"], "BLOCKED")
        self.assertEqual(drift["scopes"], [])

    def test_discards_all_output_on_scope_budget(self):
        subject = "\n".join(f"def fun_{index}(): pass" for index in range(2050))
        result = run_scope(subject)
        self.assertEqual(result["status"], "TRUNCATED")
        self.assertEqual(result["scopes"], [])


if __name__ == "__main__":
    unittest.main()
