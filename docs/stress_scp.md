# Concurrent SCP transfers

Use `tools/stress_scp.py` from a host with Python 3 and OpenSSH to exercise one or more CorgOS network interfaces. Keep an existing console or SSH session available to check `free -v`, `netstat` and `dmesg` while the test runs.

Verify the guest's SSH host key against its local console and put the verified key in a known_hosts file before testing. Use a key or agent accepted by the guest, or set `SSH_ASKPASS` to a trusted helper suitable for concurrent requests. The tool does not prompt on the terminal. Do not put a password on the command line.

Each target is an SSH host or alias followed by the payload size in KiB per file. For two interfaces on the same guest, configure two aliases with their respective `HostName` values and the same `HostKeyAlias` matching the verified entry. Set `User`, `Port` and `IdentityFile` per alias as needed. The tool uses your regular SSH config unless you pass `-F FILE`.

```sh
python3 tools/stress_scp.py --known-hosts ~/.ssh/known_hosts --streams 3 \
    corgos-ethernet=4096 corgos-wifi=128
```

This starts three uploads and three downloads per interface together, for twelve independent SSH connections. The tool uses `scp -O` and disables connection sharing and compression. The limit of seven pairs across all targets leaves two of CorgOS sshd's sixteen sessions available. Existing connections count toward the server limit.

Each target gets a new directory in `/tmp`. One generated file supplies all downloads on that interface. Each upload has its own random contents. The total remote budget is 24 MiB, counting whole 16 KiB tmpfs chunks, including directory ownership markers. Leave enough space for existing files in the 32 MiB tmpfs.

Reported rates combine uploads and downloads. They include SSH setup and run from the common start until the last measured copy for that target or the full group. Seed preparation and byte comparisons are outside the timed interval. Each upload is downloaded again for verification. A mismatch, transfer failure or unconfirmed cleanup makes the test exit unsuccessfully.

`--timeout` limits each SSH or SCP command to 60 seconds by default. The tool waits for workers to exit before cleanup, removes only its named files and then removes each empty directory. If a guest becomes unreachable, check the exact directory reported on stderr after reconnecting.

Run `python3 tools/test_stress_scp.py` to test the harness offline.
