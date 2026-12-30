# Pairing two CorgOS hosts

The LE test uses one central and one peripheral. It supports Secure Connections Numeric Comparison with a public or static random address. Advertising and scanning are off by default. One bond stays in memory per attached controller. A detach, controller fault or reboot erases it.

On each machine, sign in with your regular account at the active, unlocked text console. Run the commands in the foreground without `sudo`, tmux or redirection. Keep device names, addresses and comparison numbers out of shared logs and screenshots.

Use `btctl controllers` on both machines. Choose a compatible controller on each, then run `btctl attach VID PID ID` with its two hexadecimal IDs and decimal enumeration ID. Wait for `btctl status` to show Ready. Listing controllers is passive. Attaching one can reset the radio. To load supported firmware, follow the [USB instructions](bluetooth_usb.md#probing-and-initializing-firmware) and use `initialize` in place of `attach`.

Check the **local** address type in status. The lab's two UB500 adapters report the same factory address. For USB ID `2357:0604` the host now requests a [static random LE address](https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core-60/out/en/low-energy-controller/link-layer-specification.html) for each physical enumeration. The USB service retains it across lease changes. Unplugging the adapter can change this address. The host leaves the factory value intact.

## Concurrent lab checks

The [matrix runner](../tools/test_bluetooth_matrix.py) schedules each of the 15 pairs once across five rounds. Each round uses three simultaneous links. Use isolated machines and idle radio slots. Check the USB IDs and physical routes in the runner against the local inventory.

**SSH control is for dedicated lab builds only.** To run the hardware matrix, build each test image with `--test-ssh-media` using [run.py](../run.py) or [build_live_media.py](../tools/build_live_media.py). This allows an authenticated root SSH session to control Bluetooth and play audio. An ordinary SSH login followed by `sudo` does not qualify. The option never authorizes remote activation of desktop input, the camera or the microphone. Leave it off for normal builds.

Provide one executable wrapper per laptop. Each wrapper takes one command string and runs it over a verified SSH connection as root. Disable command logging in the wrappers. Start with `--probe-only`. Use `--authorize-test-pairing` only for the intended lab peers. The runner checks both peer addresses and compares the two six-digit values before confirming.

```sh
python3 tools/test_bt_matrix_offline.py
python3 tools/test_bluetooth_matrix.py --hosts ./dell ./x1 --probe-only
python3 tools/test_bluetooth_matrix.py --hosts ./dell ./x1 --authorize-test-pairing --reads 5
```

Use `--dell-only ./dell` or `--x1-only ./x1` instead of `--hosts` for the three pairs on one machine. An independent shell checks each machine's uptime and daemons throughout. Investigate heartbeat delays above two seconds, service or scheduling delays above 250 ms, and command waits over one second. These are lab thresholds. Remote timings include SSH and network overhead. A slow radio, a restarted daemon or incomplete cleanup can fail a run even when the data checks pass.

## Connect and compare

1. On the first machine run `btctl advertise 60`. This machine is the peripheral. It advertises as CorgOS and accepts one connection within the next minute.
2. On the other machine run `btctl scan 10`, wait for scanning to finish and run `btctl devices`. This machine is the central. Use `btctl connect ADDRESS public` or `btctl connect ADDRESS random`, matching both the address and type listed for the peripheral. Check both status displays. A name or an address alone cannot establish identity.
3. Once connected, run `btctl pair` on the peripheral first, then the central. Both machines need to take part in the same attempt.
4. Run `btctl status` on both machines. Compare all six digits in person. If either number is missing, the displays differ or the connection is unexpected, run `btctl reject` and disconnect. If the displays match, run `btctl confirm NNNNNN` on **each** machine with the number shown, including leading zeros.
5. Check for `Security Authenticated` on both sides. The host waits for controller confirmation that the link is encrypted before retaining the bond.

Use `btctl disconnect` and repeat the first two steps to reconnect. Run `btctl encrypt` on the central to resume the bonded link. A failed comparison requires a new connection. Repeated failures trigger a delay before the next attempt.

Radio slots and their in-memory bonds are shared across logins. Before handing a machine to another user, run `btctl forget` on each host to erase the bond. Wait for `btctl status` to show `Ready` before releasing the controller with `btctl detach`.

The software-controller replay in `btctl selftest` exercises both host roles, sends fragmented pairing traffic through the ACL path, compares the encryption commands, reconnects and forgets the bond. Controller events are simulated. Physical radio operation and interoperability require separate qualification. This flow does not provision a HID device, exchange identity resolving keys, or enable Classic Bluetooth.

## Desktop input

An encrypted link alone grants no input access. Use a peer that supports LE Secure Connections with Numeric Comparison and the HID over GATT service. The two-host pairing example above exercises a test service. It does not act as a keyboard.

1. Sign in at the active physical text console. Connect, pair and verify both displays. After reconnecting a bonded peer, resume encryption first.
2. With the desktop closed, check the slot, address and address type in `btctl -a 1 status`. Run `btctl -a 1 input on ADDRESS public` with that address. Use `random` for a random address. SSH and tmux cannot issue this grant, even on builds with `--test-ssh-media`.
3. Wait for `Desktop input enabled` in status. The host discovers the report map and subscribes to eligible reports. Start `desktop` from the same login. Generic GATT results are unavailable on the dedicated input link.
4. Return to the text console to revoke the grant. If the input link is still active, run `btctl -a 1 input off` to disconnect it. On a [lab build](#concurrent-lab-checks), the authenticated root SSH session can also issue `input off`. A lost connection, console lock or logout releases wireless keys and buttons. Reconnect and grant permission again to resume.

The broker permits one wireless input source at a time. Wired input remains available. Devices that only offer Just Works or a passkey entry flow cannot complete this pairing procedure. Physical compatibility must be checked separately for each device.
