# Pairing two CorgOS hosts

The LE test uses one central and one peripheral. It supports Secure Connections Numeric Comparison with a public or static random address. Both operators need host root. Advertising and scanning are off by default. One bond stays in memory per attached controller. A detach, controller fault or reboot erases it.

Use `sudo btctl controllers` on both machines. Choose a compatible controller on each, then run `sudo btctl attach VID PID ID` with its two hexadecimal IDs and decimal enumeration ID. Wait for `sudo btctl status` to show Ready. Listing controllers is passive. Attaching one can reset the radio.

## Connect and compare

1. On the first machine run `sudo btctl advertise 60`. This machine is the peripheral. It advertises as CorgOS and accepts one connection within the next minute.
2. On the other machine run `sudo btctl scan 10`, wait for scanning to finish and run `sudo btctl devices`. This machine is the central. Use `sudo btctl connect ADDRESS public` with the listed address of the peripheral. Check both status displays. A name or an address alone cannot establish identity.
3. Once connected, run `sudo btctl pair` on the peripheral first, then the central. Both machines need to take part in the same attempt.
4. Run `sudo btctl status` on both machines. Compare all six digits in person. If either number is missing, the displays differ or the connection is unexpected, run `sudo btctl reject` and disconnect. If the displays match, run `sudo btctl confirm NNNNNN` on **each** machine with the number shown, including leading zeros.
5. Check for `Security Authenticated` on both sides. The host waits for controller confirmation that the link is encrypted before retaining the bond.

Use `sudo btctl disconnect` and repeat the first two steps to reconnect. Run `sudo btctl encrypt` on the central to resume the bonded link. Run `sudo btctl forget` on each host to erase the bond. A failed comparison requires a new connection. Repeated failures trigger a delay before the next attempt.

The software-controller replay in `btctl selftest` exercises both host roles, sends fragmented pairing traffic through the ACL path, compares the encryption commands, reconnects and forgets the bond. Controller events are simulated. Physical radio operation and interoperability require separate qualification. This flow does not provision a HID device, exchange identity resolving keys, or enable Classic Bluetooth.
