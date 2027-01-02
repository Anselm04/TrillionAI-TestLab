import base64,hashlib,importlib.util,json,subprocess,sys,unittest
from pathlib import Path
worker=Path(__file__).resolve().parents[1]/"tools"/"python-information-flow.py"
spec=importlib.util.spec_from_file_location("python_flow",worker);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
source='def publish(value):\n    pass\ndef retain(value):\n    pass\ndef transform(value):\n    return "prefix-" + value\ndef entry(secret,label):\n    local=transform(secret)\n    publish(local)\n    retain(local)\n    publish(label)\n'
policy={"entryFunction":"entry","sensitiveParameters":[0],"sinks":[{"function":"publish","authorized":False},{"function":"retain","authorized":True}]}
def request(s=source,p=policy):
 b=s.encode();return {"path":"fixture.py","sourceBase64":base64.b64encode(b).decode(),"sourceSha256":hashlib.sha256(b).hexdigest(),"revisionSha256":"a"*64,"policy":p}
class PythonInformationFlow(unittest.TestCase):
 def test_native_symbols_and_interprocedural_flow(self):
  r=module.analyze(request());self.assertEqual(r["status"],"LEAK_OBSERVED",r)
  self.assertEqual(r["counts"],{"LEAK":1,"AUTHORIZED":1,"PUBLIC":1,"UNRESOLVED":0})
  self.assertEqual([f["sink"] for f in r["flows"]],["publish","retain","publish"])
  leak=r["flows"][0];self.assertEqual(source.encode()[leak["argumentRange"]["startByte"]:leak["argumentRange"]["endByte"]],b"local");self.assertFalse(r["executed"])
  native=subprocess.run([sys.executable,"-I","-B",str(worker)],input=json.dumps(request()),text=True,capture_output=True,check=True);self.assertEqual(json.loads(native.stdout),r)
 def test_unknown_branches_shadowing_and_mutation_never_pass(self):
  for s in [source.replace("    local=transform(secret)","    if label:\n        publish(secret)\n    local=transform(secret)"),source.replace("    publish(local)","    publish=retain\n    publish(local)"),source.replace("    publish(local)","    local=label\n    publish(local)")]:
   r=module.analyze(request(s));self.assertEqual(r["status"],"PARTIAL_FLOW",r);self.assertFalse(r["executed"])
  self.assertEqual(module.analyze(request(p={**policy,"sensitiveParameters":[9]}))["status"],"BLOCKED")
if __name__=="__main__":unittest.main()
