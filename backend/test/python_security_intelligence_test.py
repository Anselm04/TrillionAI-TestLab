import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

WORKER=Path(__file__).resolve().parents[1]/"tools"/"python-security-intelligence.py"
spec=importlib.util.spec_from_file_location("security_intelligence",WORKER)
worker=importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)

def request(text):
    raw=text.encode("utf-8")
    return dict(schemaVersion=1,path="src/fixture.py",sourceBase64=base64.b64encode(raw).decode(),sourceSha256=hashlib.sha256(raw).hexdigest(),revisionSha256="a"*64)

class SecurityIntelligenceTests(unittest.TestCase):
    def test_actual_compiler_symbol_table_bindings_for_shell_and_dynamic_code(self):
        source="import subprocess as sp\nfrom os import system as run_cmd\ndef inspect(user):\n    # café\n    local = user + ' ' \n    sp.run(local, shell=True)\n    run_cmd(user)\n    eval(user)\n    exec('pass')\n"
        r=worker.analyze(request(source))
        self.assertEqual(r["status"],"FINDINGS_OBSERVED",r)
        self.assertFalse(r["executed"])
        self.assertFalse(r["securityProved"])
        self.assertEqual([(f["sink"],f["origin"]) for f in r["findings"]],[
            ("SUBPROCESS_SHELL","PARAMETER_DERIVED"),("OS_SYSTEM","PARAMETER_DERIVED"),
            ("BUILTIN_EVAL","PARAMETER_DERIVED"),("BUILTIN_EXEC","LITERAL")])
        raw=source.encode()
        self.assertEqual(raw[r["findings"][0]["inputRange"]["startByte"]:r["findings"][0]["inputRange"]["endByte"]],b"local")
        self.assertEqual(worker.analyze(request(source)),r)

    def test_non_shell_literal_argv_is_not_a_shell_finding(self):
        source="import subprocess\ndef inspect(user):\n    return subprocess.run(['echo', user], shell=False)\n"
        r=worker.analyze(request(source))
        self.assertEqual(r["status"],"NO_FINDINGS_OBSERVED",r)
        self.assertFalse(r["securityProved"])
        self.assertEqual(r["findings"],[])

    def test_actual_native_shadowing_unknown_alias_and_branch_are_partial(self):
        for source in [
            "import subprocess as sp\ndef inspect(sp,user):\n    sp.run(user, shell=True)\n",
            "import subprocess as sp\ndef inspect(user):\n    local=sp.run\n    local(user,shell=True)\n",
            "def inspect(user,flag):\n    if flag:\n        eval(user)\n",
            "def inspect(user):\n    return (lambda eval: eval(user))(user)\n",
            "import subprocess as sp\ndef inspect(user,flag):\n    sp.run(user,shell=flag)\n",
        ]:
            r=worker.analyze(request(source))
            self.assertEqual(r["status"],"PARTIAL",r)
            self.assertFalse(r["securityProved"])
        self.assertEqual(worker.analyze(request("import requests\ndef inspect():\n    return 7\n"))["status"],"UNSUPPORTED")

    def test_compiler_and_identity_controls(self):
        self.assertEqual(worker.analyze(request("def wrong():\n    await f()\n"))["status"],"INVALID")
        bad=request("def inspect():\n    return 7\n");bad["sourceSha256"]="b"*64
        self.assertEqual(worker.analyze(bad)["status"],"BLOCKED")
        result=subprocess.run([sys.executable,"-I","-S","-B",str(WORKER)],input=json.dumps(request("def inspect(user):\n    eval(user)\n")),capture_output=True,text=True,timeout=15,check=True)
        got=json.loads(result.stdout)
        self.assertEqual(got["status"],"FINDINGS_OBSERVED" if sys.version_info[:3]==(3,12,8) else "BLOCKED")
if __name__=="__main__":
    unittest.main()
