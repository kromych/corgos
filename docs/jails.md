# Inspecting jails and setting network policy

Run the following commands as root on the CorgOS host. Replace `one` with a registered jail name.

```sh
cat /proc/jails
jail stat one
jail inspect one
jail fw show one
```

Opening `/proc/jails` captures one table ordered by jail ID. Open it again for current data. `PROCS` counts live processes, `CPU_MS` accumulates CPU time, `MEM_BYTES` tracks charged memory and `DISK_BYTES` counts the logical length of named regular files. Hard links within a tree count once. `TX_BYTES` and `RX_BYTES` count application data. `FILTERED` counts denied network operations. Names use `\xNN` escapes for whitespace, backslashes and non-ASCII bytes.

`jail inspect` adds limits, peak memory and process charges, PID, parent PID, effective UID, executable, guest ABI and open socket endpoints. Peaks cover the lifetime of the jail, including earlier jobs. Compare idle memory and process counts before and after each build. A compiler can finish and release all its memory while leaving object files on disk.

The most recent 32 allow and deny decisions include the matching rule number or default action. Bind denials identify the local port. The history contains no payloads. Policy changes clear the history because rule numbers can change. Totals and hit counts for retained rules survive edits.

## Two local services

Start with two separate roots containing Alpine BusyBox and BusyBox Extras and an `/etc/message` file in each. The jails share the host IPv4 stack and port space. Choose an unused port. No virtual network interface is created.

```sh
jail exec two /bin/busybox-extras httpd -f -p 18081 -h /etc &
jail inspect two
jail exec one /bin/busybox wget -O /tmp/result http://127.0.0.1:18081/message
jail exec one /bin/busybox cat /tmp/result
```

In a disposable jail with an empty, default-allow rule table, block the next outgoing connection to that port. Rules apply in order. Read the decision, remove the newly added rule and stop the test service.

```sh
jail fw add one deny out tcp 127.0.0.1/32 18081
jail exec one /bin/busybox wget -O /tmp/blocked http://127.0.0.1:18081/message
jail inspect one
jail fw del one 0
jail kill two -9
```

## Compatibility and resource accounting

Jails support a subset of the FreeBSD 14.4 and Linux ABIs. FreeBSD signal delivery and process creation are partial. Programs that require Casper services, including FreeBSD `wc` and `head`, are unsupported. Building a guest kernel leaves CorgOS as the running kernel.

For Linux and FreeBSD, `wait4` reports combined CPU time in `ru_utime` for the process, its earlier images and its reaped children. The `ru_stime` field and other unmeasured fields are zero. Use `jail inspect` for peak memory and process counts.
