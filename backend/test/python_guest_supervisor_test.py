"""Trusted local subprocess fixtures for the VM supervisor's bounded pipes."""
import importlib.util
import json
import tempfile
from pathlib import Path
import subprocess
import sys
import unittest

path = Path(__file__).resolve().parents[2] / "vm" / "python-ast-guest-runner.py"
spec = importlib.util.spec_from_file_location("guest_supervisor", path)
guest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guest)


class BoundedPipesTest(unittest.TestCase):
    def run_child(self, code, data=b"", timeout=3, out=4096, err=4096):
        process = subprocess.Popen([sys.executable, "-I", "-c", code],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, start_new_session=True)
        try:
            result = guest.collect_bounded(process, data, timeout, out, err)
            self.assertIsNotNone(process.poll())
            return result
        finally:
            if process.poll() is None:
                guest.kill_and_reap(process)
            for pipe in (process.stdin, process.stdout, process.stderr):
                pipe.close()

    def test_input_and_both_outputs(self):
        result = self.run_child("import sys; b=sys.stdin.buffer.read(); sys.stdout.buffer.write(b[::-1]); sys.stderr.write('warning')", b"abc")
        self.assertEqual(result, (b"cba", b"warning", False, False, True))

    def test_exact_limit_is_not_truncated(self):
        result = self.run_child("import sys; sys.stdout.buffer.write(b'x'*4096)")
        self.assertEqual(result, (b"x"*4096, b"", False, False, True))

    def test_stdout_overflow_terminates(self):
        data, _, timed_out, truncated, cleanup = self.run_child("import os; exec('while True: os.write(1, b\"x\"*65536)')")
        self.assertEqual(len(data), 4096)
        self.assertEqual((timed_out, truncated, cleanup), (False, True, True))

    def test_stderr_overflow_terminates(self):
        _, data, timed_out, truncated, cleanup = self.run_child("import os; exec('while True: os.write(2, b\"x\"*65536)')")
        self.assertEqual(len(data), 4096)
        self.assertEqual((timed_out, truncated, cleanup), (False, True, True))

    def test_deadline_covers_blocked_stdin(self):
        _, _, timed_out, truncated, cleanup = self.run_child("import time; time.sleep(10)", b"x"*1048576, timeout=0.15)
        self.assertEqual((timed_out, truncated, cleanup), (True, False, True))

    def test_early_stdin_close(self):
        result = self.run_child("import os; os.close(0); os.write(1,b'ok')", b"x"*1048576)
        self.assertEqual(result, (b"ok", b"", False, False, True))

class ApprovedProjectTest(unittest.TestCase):
    def test_exact_manifest_and_real_two_module_unittest_execution(self):
        for faulty in (False, True):
            with tempfile.TemporaryDirectory() as directory:
                source_root = Path(directory)
                (source_root / "tests").mkdir()
                fixtures = {
                    "maths.py": b"def double(value): return value * " + (b"3" if faulty else b"2") + b"\n",
                    "tests/__init__.py": b"",
                    "tests/test_maths.py": b"from unittest import TestCase\nfrom maths import double\nclass Tests(TestCase):\n def test_positive(self): self.assertEqual(double(2), 4)\n def test_zero(self): self.assertEqual(double(0), 0)\n",
                }
                for name, content in fixtures.items():
                    (source_root / name).write_bytes(content)
                entries = [{"path": name, "sha256": guest.digest(content), "bytes": len(content)} for name, content in sorted(fixtures.items())]
                revision = "a" * 64
                identity = {"testModule": "tests.test_maths", "entries": entries}
                inventory = guest.digest(b"testlab-python-project-v1\n" + revision.encode() + b"\n" + json.dumps(identity, separators=(",", ":")).encode() + b"\n")
                manifest = {"version": 3, "revisionSha256": revision, "inventoryDigest": inventory, **identity, "toolchain": {}}
                self.assertEqual(guest.project_source_inventory(manifest, revision, directory), inventory)
                result = subprocess.run([sys.executable, "-I", "-S", "-B", "-"], input=guest.project_worker_source("tests.test_maths", directory), capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 1 if faulty else 0, result.stderr)
                summary = json.loads(result.stdout)
                self.assertEqual(result.stdout, (json.dumps(summary, separators=(",", ":")) + "\n").encode())
                self.assertEqual(summary["testsRun"], 2)
                self.assertEqual(summary["failures"], 1 if faulty else 0)
                self.assertEqual(summary["errors"], 0)
                self.assertEqual(result.stderr, b"")
                (source_root / "maths.py").write_bytes(b"tampered")
                with self.assertRaises(ValueError):
                    guest.project_source_inventory(manifest, revision, directory)
                (source_root / "maths.py").write_bytes(fixtures["maths.py"])
                (source_root / "unlisted.py").write_bytes(b"# not approved")
                with self.assertRaises(ValueError):
                    guest.project_source_inventory(manifest, revision, directory)
                (source_root / "unlisted.py").unlink()
                (source_root / "unlisted").mkdir()
                with self.assertRaises(ValueError):
                    guest.project_source_inventory(manifest, revision, directory)
        with self.assertRaises(ValueError):
            guest.project_worker_source("os")


if __name__ == "__main__":
    unittest.main()
