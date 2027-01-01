import base64
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
WORKER = BACKEND / "tools" / "python-ast-worker.py"
GRAMMAR = BACKEND / "grammars" / "python" / "3.12.8" / "python.gram"
REVISION = "a" * 64


def digest(value):
    return hashlib.sha256(value).hexdigest()


def run_worker(source, path="src/example.py", source_sha=None, cwd=None):
    source_sha = source_sha or digest(source)
    request = {
        "schemaVersion": 1,
        "path": path,
        "revisionSha256": REVISION,
        "sourceSha256": source_sha,
        "sourceBase64": base64.b64encode(source).decode("ascii")
    }
    process = subprocess.run(
        [sys.executable, "-I", "-S", "-B", str(WORKER)],
        input=json.dumps(request).encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd,
        timeout=15,
        check=False
    )
    try:
        result = json.loads(process.stdout.decode("utf-8"))
    except Exception as error:
        raise AssertionError("Worker did not return bounded JSON: " + str(error) + process.stderr.decode("utf-8", "replace"))
    return process, result


class PythonAstWorkerTests(unittest.TestCase):
    def test_reproduces_discovery_fixtures(self):
        path = BACKEND / "test" / "fixtures" / "python-discovery.json"
        for fixture in json.loads(path.read_text(encoding="utf-8")):
            name = fixture["report"]["sourcePath"]
            with self.subTest(path=name):
                process, report = run_worker(fixture["text"].encode("utf-8"), name)
                self.assertEqual(process.returncode, 0)
                for field in ("runtime", "analyzer"):
                    report.pop(field)
                self.assertEqual(report, fixture["report"])

    def test_parses_real_python_grammar_and_binds_toolchain_digests(self):
        source = b"import math\nVALUE = 3\ndef add(a: int, b: int) -> int:\n    return a + b\n"
        process, result = run_worker(source)
        self.assertEqual(process.returncode, 0)
        self.assertEqual(result["parseStatus"], "PARSED")
        self.assertEqual(result["language"], "python")
        self.assertEqual(result["languageVersion"], "3.12.8")
        self.assertEqual(result["sourceSha256"], digest(source))
        self.assertEqual(result["analyzer"]["analyzerSha256"], digest(WORKER.read_bytes()))
        self.assertEqual(result["analyzer"]["grammarSha256"], digest(GRAMMAR.read_bytes()))
        self.assertEqual(result["analyzer"]["grammarVersion"], "3.12.8")
        self.assertEqual(len(result["topLevelNodes"]), 3)
        self.assertIn("add", [symbol["name"] for symbol in result["symbols"]])
        self.assertIn("VALUE", [symbol["name"] for symbol in result["symbols"]])
        self.assertIn("math", [edge["requested"] for edge in result["dependencies"]])
        self.assertTrue(all(ref["resolution"] == "UNRESOLVED" for ref in result["references"]))
        self.assertTrue(all(ref["targetSymbolIds"] == [] for ref in result["references"]))

    def test_from_import_declares_members_with_aliases(self):
        _, result = run_worker(b"from .helper import chosen as local, other\nfrom .module import *\n")
        self.assertEqual(result["parseStatus"], "PARSED")
        self.assertEqual([(edge["requested"], edge["importedMembers"]) for edge in result["dependencies"]], [
            (".helper", [{"name": "chosen", "alias": "local"}, {"name": "other", "alias": None}]),
            (".module", [{"name": "*", "alias": None}]),
        ])

    def test_ast_ranges_are_exact_utf8_byte_ranges(self):
        source = "π = 1\nprint(π)\n".encode("utf-8")
        process, result = run_worker(source)
        self.assertEqual(process.returncode, 0)
        self.assertEqual(result["parseStatus"], "PARSED")
        pi = [symbol for symbol in result["symbols"] if symbol["name"] == "π"]
        self.assertTrue(pi)
        first = min(pi, key=lambda item: item["startByte"])
        self.assertEqual(source[first["startByte"]:first["endByte"]], "π".encode("utf-8"))
        for node in result["topLevelNodes"]:
            self.assertGreater(node["endByte"], node["startByte"])
            self.assertLessEqual(node["endByte"], len(source))

    def test_source_without_final_newline_keeps_exact_end_offset(self):
        source = b"answer = 42"
        process, result = run_worker(source)
        self.assertEqual(process.returncode, 0)
        self.assertEqual(result["parseStatus"], "PARSED")
        self.assertEqual(result["topLevelNodes"][0]["endByte"], len(source))

    def test_line_offsets_handle_lf_crlf_and_bare_cr(self):
        source = b"x = 1\r\ny = 2\rz = 3\n"
        process, result = run_worker(source)
        self.assertEqual(process.returncode, 0)
        self.assertEqual(result["parseStatus"], "PARSED")
        self.assertEqual([node["startLine"] for node in result["topLevelNodes"]], [1, 2, 3])
        self.assertEqual([node["endLine"] for node in result["topLevelNodes"]], [1, 2, 3])
        for node in result["topLevelNodes"]:
            self.assertIn(source[node["startByte"]:node["endByte"]], (b"x = 1", b"y = 2", b"z = 3"))

    def test_syntax_errors_are_findings_not_success(self):
        process, result = run_worker(b"def broken(:\n    pass\n")
        self.assertEqual(process.returncode, 0)
        self.assertEqual(result["parseStatus"], "FAILED")
        self.assertEqual(result["diagnostics"][0]["code"], "SYNTAX_ERROR")
        self.assertEqual(result["topLevelNodes"], [])

    def test_non_utf8_source_is_explicitly_unsupported(self):
        source = b"\xff\xfe"
        process, result = run_worker(source)
        self.assertEqual(process.returncode, 0)
        self.assertEqual(result["parseStatus"], "UNSUPPORTED")
        self.assertEqual(result["diagnostics"][0]["code"], "UNSUPPORTED_ENCODING")

    def test_source_is_parsed_as_data_and_never_executed(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "must-not-exist.txt"
            source = ('open(' + repr(str(marker)) + ', "w").write("executed")\n').encode("utf-8")
            process, result = run_worker(source, cwd=directory)
            self.assertEqual(process.returncode, 0)
            self.assertEqual(result["parseStatus"], "PARSED")
            self.assertFalse(marker.exists())

    def test_bad_source_digest_and_noncanonical_paths_fail_closed(self):
        source = b"value = 1\n"
        process, result = run_worker(source, source_sha="f" * 64)
        self.assertNotEqual(process.returncode, 0)
        self.assertEqual(result["reason"], "SOURCE_DIGEST_OR_SIZE_MISMATCH")
        process, result = run_worker(source, path="../escape.py")
        self.assertNotEqual(process.returncode, 0)
        self.assertEqual(result["reason"], "INVALID_SOURCE_SCOPE")
        process, result = run_worker(source, path="src/bad\nname.py")
        self.assertNotEqual(process.returncode, 0)
        self.assertEqual(result["reason"], "INVALID_SOURCE_SCOPE")

    def test_imports_and_references_are_not_misreported_as_resolved(self):
        source = b"from package.module import thing\nresult = thing()\n"
        process, result = run_worker(source)
        self.assertEqual(process.returncode, 0)
        self.assertEqual(result["parseStatus"], "PARSED")
        self.assertTrue(result["dependencies"])
        self.assertTrue(all(edge["status"] == "UNRESOLVED" for edge in result["dependencies"]))
        self.assertTrue(all(edge["unresolvedReason"] for edge in result["dependencies"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
