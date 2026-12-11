#!/usr/bin/env python3
"""Run a synthetic process under the real TestLab systemd policy on CI."""
import errno
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile

def verify_policy(host, port, outsider):
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    assert os.getuid() != 0 and int(status["CapEff"].strip(), 16) == 0
    assert int(status["NoNewPrivs"].strip()) == 1
    state = Path(os.environ["STATE_DIRECTORY"])
    (state / "probe").write_text("private service state")
    try:
        outsider.write_text("must be denied")
    except OSError as error:
        assert error.errno in (errno.EACCES, errno.EPERM, errno.EROFS), error
    else:
        raise AssertionError("service wrote outside its allowed state")
    with socket.create_connection(("127.0.0.1", port), timeout=2):
        pass
    try:
        connection = socket.create_connection((host, port), timeout=2)
    except OSError:
        pass
    else:
        connection.close()
        raise AssertionError("service connected to a non-loopback address")
    hierarchy = Path("/proc/self/cgroup").read_text().strip()
    assert hierarchy.startswith("0::/"), hierarchy
    group = Path("/sys/fs/cgroup") / hierarchy.removeprefix("0::/")
    assert int((group / "memory.max").read_text()) == 6 * 1024**3
    assert int((group / "pids.max").read_text()) == 128
    print("Verified service privileges, state mounts, loopback filtering and cgroup limits", flush=True)


def run(*args):
    return subprocess.run(args, check=True, text=True, timeout=60, capture_output=True).stdout


def qualify():
    policy = Path(__file__).resolve().with_name("testlab-node@.service")
    name = "qualification-" + secrets.token_hex(8)
    instance = f"testlab-node@{name}.service"
    unit = Path("/run/systemd/system") / instance
    dropin = unit.with_name(instance + ".d")
    with tempfile.TemporaryDirectory(prefix="testlab-containment-", dir="/run") as tmpdir:
        root = Path(tmpdir)
        root.chmod(0o755)
        probe = root / "probe.py"
        shutil.copyfile(__file__, probe)
        outside = root / "other"
        outside.mkdir(mode=0o777)
        outside.chmod(0o777)
        outsider = outside / "unexpected"
        run("runuser", "--user", "nobody", "--", "test", "-w", str(outside))
        addresses = json.loads(run("ip", "-4", "-j", "address", "show", "scope", "global"))
        host = next(info["local"] for interface in addresses for info in interface["addr_info"])
        with socket.socket() as server:
            server.bind(("0.0.0.0", 0))
            server.listen(4)
            port = server.getsockname()[1]
            # Establish that the target is reachable from outside the unit.
            with socket.create_connection((host, port), timeout=2):
                server.accept()[0].close()
            shutil.copyfile(policy, unit)
            dropin.mkdir()
            (dropin / "qualification.conf").write_text(
                "[Unit]\nConditionPathExists=\n"
                "[Service]\nType=oneshot\nUser=nobody\nGroup=nogroup\n"
                "ExecStart=\n"
                f"ExecStart=/usr/bin/python3 {probe} --inside {host} {port} {outsider}\n"
            )
            try:
                run("systemctl", "daemon-reload")
                try:
                    run("systemctl", "start", instance)
                finally:
                    journal = run("journalctl", "-b", "-u", instance, "--no-pager")
                    print(journal, end="")
                assert "Verified service privileges, state mounts, loopback filtering and cgroup limits" in journal
                assert not outsider.exists()
            finally:
                shutil.rmtree(dropin)
                unit.unlink()
                shutil.rmtree(Path("/var/lib") / ("testlab-node-" + name), ignore_errors=True)
                run("systemctl", "daemon-reload")


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "--inside":
        verify_policy(sys.argv[2], int(sys.argv[3]), Path(sys.argv[4]))
    else:
        qualify()
