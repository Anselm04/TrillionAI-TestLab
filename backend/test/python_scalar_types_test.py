import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

WORKER=Path(__file__).resolve().parents[1]/"tools"/"python-scalar-types.py"
spec=importlib.util.spec_from_file_location("scalar_types",WORKER)
worker=importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)

class ScalarTypeTests(unittest.TestCase):
    def request(self, text, **changes):
        source=text.encode("utf-8")
        return dict(schemaVersion=1,path="src/fixture.py",sourceBase64=base64.b64encode(source).decode(),sourceSha256=hashlib.sha256(source).hexdigest(),revisionSha256="a"*64,**changes)

    def test_typed_parameters_local_and_return(self):
        source="def probe(a: int, b: float) -> float:\n    café: float = a + b\n    return café\n"
        result=worker.analyze(self.request(source))
        self.assertEqual(result["status"],"CHECKED")
        self.assertFalse(result["executed"])
        self.assertEqual([r["inferred"] for r in result["checks"]],["float","float"])
        first=result["checks"][0]
        self.assertEqual(source.encode()[first["startByte"]:first["endByte"]],b"a + b")
        # Independent execution of this test-authored trusted literal fixture only.
        namespace={}
        exec(compile(source,"fixed.py","exec"),namespace)
        self.assertIs(type(namespace["probe"](7,3.0)),float)

    def test_mismatches_preserve_literal_and_return_locations(self):
        text="def probe(a: int) -> str:\n    local: int = 'bad'\n    return a\n"
        result=worker.analyze(self.request(text))
        self.assertEqual(result["status"],"TYPE_MISMATCH")
        self.assertEqual([r["status"] for r in result["checks"]],["MISMATCH","MISMATCH"])
        self.assertEqual([r["inferred"] for r in result["checks"]],["str","int"])

    def test_unsupported_is_not_passed_and_never_evaluated(self):
        for text in [
            "import package\nvalue: int = 1\n",
            "x: int = __import__('os').getpid()\n",
            "int: str = 'shadowed'\nx: int = 2\n",
            "def probe(a: int) -> int:\n    if a:\n        return 1\n    return 0\n",
            "def probe(a: int) -> int:\n    value: int = missing\n    return a\n",
            "def probe(a: int) -> int:\n    value: int = a\n",
            "def probe(a: int) -> int:\n    a: int = 1\n    return a\n",
        ]:
            r=worker.analyze(self.request(text))
            self.assertEqual(r["status"],"UNSUPPORTED",text)
            self.assertEqual(r["checks"],[])
            self.assertFalse(r["executed"])

    def test_identity_and_negative_syntax(self):
        r=self.request("x: int = 1\n")
        r["sourceSha256"]="b"*64
        self.assertEqual(worker.analyze(r)["status"],"BLOCKED")
        self.assertEqual(worker.analyze(self.request("x: int = [\n"))["status"],"INVALID")
        self.assertEqual(worker.analyze(self.request("x: int = 1\n"))["status"],"CHECKED")

    def test_pinned_worker_protocol(self):
        result=subprocess.run([sys.executable,"-I","-S","-B",str(WORKER)],input=json.dumps(self.request("x: int = 1\n")),capture_output=True,text=True,timeout=15,check=True)
        report=json.loads(result.stdout)
        expected="CHECKED" if sys.version_info[:3]==(3,12,8) else "BLOCKED"
        self.assertEqual(report["status"],expected)
        self.assertFalse(report["executed"])

if __name__=="__main__":
    unittest.main()
