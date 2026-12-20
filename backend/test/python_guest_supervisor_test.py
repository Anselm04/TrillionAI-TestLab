"""Trusted local subprocess fixtures for the VM supervisor's bounded pipes."""
import importlib.util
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

if __name__ == "__main__":
    unittest.main()
