import asyncio
import base64
import inspect
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

WORKER=Path(__file__).resolve().parents[1]/"tools"/"python-async-intelligence.py"
spec=importlib.util.spec_from_file_location("async_intelligence",WORKER)
worker=importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)

def request(text):
    raw=text.encode("utf-8")
    return dict(schemaVersion=1,path="src/fixture.py",sourceBase64=base64.b64encode(raw).decode(),sourceSha256=hashlib.sha256(raw).hexdigest(),revisionSha256="a"*64)

class AsyncIntelligenceTests(unittest.TestCase):
    def test_actual_compiler_and_symbol_table_distinguish_await_drop_and_return(self):
        source="async def load():\n    return 7\nasync def main():\n    # café\n    await load()\n    load()\n    p = load()\n    await p\n    return load()\n"
        report=worker.analyze(request(source))
        self.assertEqual(report["status"],"OBSERVED")
        self.assertFalse(report["executed"])
        self.assertEqual([c["disposition"] for c in report["calls"]],["AWAITED","DISCARDED","STORED_AND_AWAITED","RETURNED_UNAWAITED"])
        self.assertEqual([f["code"] for f in report["findings"]],["DISCARDED_COROUTINE","RETURNED_UNAWAITED_COROUTINE"])
        raw=source.encode()
        for c in report["calls"]:
            self.assertEqual(raw[c["startByte"]:c["endByte"]],b"load()")
            self.assertEqual(c["callee"],"load")
        self.assertEqual(worker.analyze(request(source)),report)

    def test_scope_and_async_generator_are_not_misattributed(self):
        for source in [
            "async def load():\n    return 7\nasync def main(load):\n    await load()\n",
            "async def load():\n    yield 7\nasync def main():\n    await load()\n",
            "async def load():\n    return 7\nasync def main():\n    load = 1\n    await load()\n",
            "async def load():\n    return 7\nasync def main():\n    import os\n    await load()\n",
        ]:
            report=worker.analyze(request(source))
            self.assertNotEqual(report["status"],"OBSERVED",source)
            self.assertFalse(report["executed"])

    def test_conditional_or_reassigned_stored_coroutine_remains_partial(self):
        for body in ["p = load()\n    if flag:\n        await p", "p = load()\n    p = 1\n    await p", "p = load()\n    if flag:\n        return\n    await p"]:
            source="async def load():\n    return 7\nasync def main(flag):\n    "+body+"\n"
            report=worker.analyze(request(source))
            self.assertEqual(report["status"],"PARTIAL",report)
            self.assertEqual(report["calls"][0]["disposition"],"STORED_UNRESOLVED")

    def test_compile_rejects_invalid_await_arity_and_untrusted_hash(self):
        source="async def load(x):\n    return x\nasync def main():\n    await load()\n"
        report=worker.analyze(request(source))
        self.assertEqual(report["status"],"INVALID_CALL")
        self.assertEqual(report["calls"][0]["disposition"],"ARGUMENT_COUNT_MISMATCH")
        self.assertEqual(worker.analyze(request("def wrong():\n    await unknown()\n"))["status"],"INVALID")
        large="async def f():\n"+"    x = 1\n"*800
        self.assertEqual(worker.analyze(request(large))["reason"],"AST_BUDGET")
        bad=request(source);bad["sourceSha256"]="b"*64
        self.assertEqual(worker.analyze(bad)["status"],"BLOCKED")

    def test_real_trusted_runtime_counterexample_and_unresolved_await(self):
        # Execute only this test-authored fixed fixture, never worker input.
        async def target():
            return 7
        async def transfers():
            return target()
        async def observes():
            return await target()
        transferred=asyncio.run(transfers())
        self.assertTrue(inspect.iscoroutine(transferred))
        transferred.close()
        self.assertEqual(asyncio.run(observes()),7)
        self.assertEqual(worker.analyze(request("async def main(other):\n    await other\n"))["status"],"PARTIAL")
        self.assertEqual(worker.analyze(request("async def main():\n    return 1\n"))["status"],"PARTIAL")

    def test_pinned_cli_refuses_unenrolled_interpreter(self):
        source="async def load():\n    return 7\nasync def main():\n    await load()\n"
        result=subprocess.run([sys.executable,"-I","-S","-B",str(WORKER)],input=json.dumps(request(source)),capture_output=True,text=True,timeout=15,check=True)
        report=json.loads(result.stdout)
        expected="OBSERVED" if sys.version_info[:3]==(3,12,8) else "BLOCKED"
        self.assertEqual(report["status"],expected)

if __name__=="__main__":
    unittest.main()
