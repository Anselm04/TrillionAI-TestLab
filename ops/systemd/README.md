# QEMU Node service containment

The template applies a systemd filesystem, privilege, network and cgroup policy to the existing separated Node VM worker and reviewer. Its supported instances are `testlab-node@worker.service` and `testlab-node@reviewer.service`. Use the template on a dedicated Linux TCG host with cgroup v2 and systemd IP filtering support.

Place the reviewed program under `/opt/testlab` and Node under `/usr/bin/node`. Configure distinct `testlab-worker` and `testlab-reviewer` OS accounts with the UIDs recorded in the protected service configurations. Give each account read access to its own JSON file in `/etc/testlab`, its own signing key and its registered submitted source root. Keep these files privately owned per the backend startup checks. Use the instance's `/var/lib/testlab-node-worker` or `/var/lib/testlab-node-reviewer` for all writable journals, snapshots and reports. The controller exchanges evidence with these services over loopback.

`PrivateDevices=yes` gives this profile the TCG path. The service can write its own state directory and private temporary directory. Its cgroup applies process and memory limits and covers processes that change their process group. A systemd host can check the unit syntax using `systemd-analyze verify ops/systemd/testlab-node@.service`.

Qualify the actual host before accepting workloads. Verify rejected writes outside each state directory, owner-private key access, blocked non-loopback connections, enforced resource limits and cleanup after service stop. Record the host, systemd and kernel versions and observed enforcement. A syntax check establishes unit validity.
