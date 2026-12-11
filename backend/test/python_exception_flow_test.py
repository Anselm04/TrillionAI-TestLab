import base64
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
WORKER = BACKEND / "tools" / "python-exception-flow.py"
REVISION = "c" * 64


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
        raise AssertionError("Exception analyzer did not return JSON: " + str(error) +
                             process.stderr.decode("utf-8", "replace")) from error
    return process, result


class PythonExceptionFlowTests(unittest.TestCase):
    def test_no_exception_syntax_is_structured_and_source_is_not_executed(self):
        self.assertEqual(sys.version_info[:3], (3, 12, 8))
        process, result = run_flow('print("EXECUTED_SENTINEL")\nvalue = 1\n')
        self.assertEqual(process.returncode, 0)
        self.assertEqual(process.stderr, b"")
        self.assertNotIn(b"EXECUTED_SENTINEL", process.stdout)
        self.assertEqual(result["status"], "STRUCTURED")
        self.assertEqual(result["tries"], [])
        self.assertEqual(result["unhandledRaises"], [])
        self.assertEqual(result["executed"], False)
        self.assertEqual(result["semanticAnalysis"], "NOT_IMPLEMENTED")
        self.assertEqual(result["assurance"]["wholeSystem"], "NOT_ASSURED")
        self.assertEqual(result["assurance"]["reachability"], "NOT_DECIDED")
        self.assertEqual(result["coverage"]["nameOverlap"], "NOT_A_CATCH_DECISION")
        self.assertEqual(result["analyzer"]["analyzerId"], "testlab-python-exception-flow")
        self.assertEqual(result["analyzer"]["analyzerSha256"], digest(WORKER.read_bytes()))

    def test_named_overlap_is_not_a_catch_decision(self):
        source = (
            "def read(value):\n"
            "    try:\n"
            "        if value:\n"
            "            raise ValueError(value)\n"
            "    except ValueError:\n"
            "        return 0\n"
            "    except (TypeError, KeyError):\n"
            "        return 1\n"
        )
        _, result = run_flow(source)
        self.assertEqual(result["status"], "UNRESOLVED_REMAINS")
        self.assertEqual(len(result["tries"]), 1)
        item = result["tries"][0]
        self.assertEqual(item["scope"], "read")
        self.assertEqual(item["handlers"][0], {"kind": "NAMED", "names": ["ValueError"]})
        self.assertEqual(item["handlers"][1]["names"], ["TypeError", "KeyError"])
        self.assertFalse(item["hasFinally"])
        self.assertEqual(item["bodyRaises"][0]["kind"], "INSTANCE")
        self.assertEqual(item["bodyRaises"][0]["name"], "ValueError")
        self.assertTrue(item["bodyRaises"][0]["nameOverlap"])
        self.assertEqual(result["coverage"]["reachability"], "NOT_DECIDED")
        self.assertEqual(result["unhandledRaises"], [])

    def test_bare_handler_finally_and_unhandled_raise_stay_unresolved(self):
        source = (
            "def bare():\n"
            "    try:\n"
            "        raise KeyError()\n"
            "    except:\n"
            "        pass\n"
            "    finally:\n"
            "        marker = 1\n"
            "def loose():\n"
            "    raise RuntimeError\n"
            "def nested():\n"
            "    try:\n"
            "        def hidden():\n"
            "            raise TypeError()\n"
            "        return hidden\n"
            "    except TypeError:\n"
            "        return None\n"
        )
        _, result = run_flow(source)
        self.assertEqual(result["status"], "UNRESOLVED_REMAINS")
        bare = [item for item in result["tries"] if item["scope"] == "bare"][0]
        self.assertEqual(bare["handlers"][0]["kind"], "BARE")
        self.assertTrue(bare["hasFinally"])
        self.assertFalse(bare["bodyRaises"][0]["nameOverlap"])
        loose = [item for item in result["unhandledRaises"] if item["scope"] == "loose"][0]
        self.assertEqual(loose["kind"], "TYPE")
        self.assertEqual(loose["name"], "RuntimeError")
        hidden = [item for item in result["unhandledRaises"] if item["scope"] == "nested.hidden"][0]
        self.assertEqual(hidden["name"], "TypeError")
        nested = [item for item in result["tries"] if item["scope"] == "nested"][0]
        self.assertEqual(nested["bodyRaises"], [])

    def test_successors_use_pinned_exception_worker_output(self):
        source = (
            "try:\n"
            "    raise ValueError()\n"
            "except ValueError:\n"
            "    raise RuntimeError()\n"
            "finally:\n"
            "    cleanup()\n"
        )
        parsed, report = run_flow(source)
        self.assertEqual(parsed.returncode, 0, parsed.stderr)
        payload = {
            "report": report,
            "pins": {
                "revisionSha256": REVISION,
                "sourceSha256": digest(source.encode("utf-8")),
                "analyzerSha256": digest(WORKER.read_bytes()),
            },
        }
        node = subprocess.run(
            ["node", "--input-type=module", "-e",
             "import {readFileSync} from 'node:fs';"
             "import {derivePythonExceptionSuccessors} from './src/python-exception-successors.js';"
             "const {report, pins} = JSON.parse(readFileSync(0));"
             "console.log(JSON.stringify(derivePythonExceptionSuccessors(report, pins)));"],
            input=json.dumps(payload), encoding="utf-8", capture_output=True, cwd=BACKEND, timeout=15,
            check=False,
        )
        self.assertEqual(node.returncode, 0, node.stderr)
        result = json.loads(node.stdout)
        item = result["tries"][0]
        self.assertEqual(item["sites"]["bodyRaises"][0]["successors"], ["ORDERED_HANDLER_SEARCH"])
        self.assertEqual(item["sites"]["handlerRaises"][0]["successors"], ["ENTER_FINALLY_WITH_PENDING_EXCEPTION"])
        self.assertEqual(item["noMatch"], "ENTER_FINALLY_WITH_PENDING_EXCEPTION")
        self.assertEqual(result["reachability"], "NOT_DECIDED")

    def test_syntax_error_fails_closed(self):
        process, result = run_flow("try\n")
        self.assertEqual(process.returncode, 0)
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["diagnostics"][0]["code"], "SYNTAX_ERROR")
        self.assertEqual(result["executed"], False)
        self.assertEqual(result["tries"], [])


if __name__ == "__main__":
    unittest.main()
