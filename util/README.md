# Host utilities

## Pair the existing on-device Termux ADB key

For Windows and an already-authorized USB device, use the
[USB pairing harness](../harness/README.md) to pair and recover without knowing
the current native wireless connection port in advance.

`pair_termux.py` lets Android keep its Wireless debugging pairing dialog open while you type in your computer's terminal. The Android device's Termux installation performs the pairing, **not** the computer's ADB client. This is for reauthorizing the existing Termux client used by the [optional guardian](../integrations/termux/README.md).

### Requirements

- Python 3.11+ and a trusted `adb` executable on your computer (or pass `--adb /path/to/adb`).
- An **already authorized**, active native Wireless debugging ADB connection to the device over a trusted LAN. Obtain its current **connection** address and port from Android; if necessary, connect using `adb connect <device-LAN-IP>:<connection-port>`. The utility will not discover targets, connect arbitrary devices, or bypass Android authorization.
- The exact Android serial from your provisioned device records, the existing debuggable `com.termux` installation, and its installed `private-adbd` wrapper and key. Choose the wrapper's `phone` or `tablet` **profile**; this selects the existing key location, not an arbitrary path.

### Use

The address and serial below are examples, not real device values:

```sh
python util/pair_termux.py --endpoint 192.0.2.10:37123 --serial FIXTURE-SERIAL-001 --profile tablet
```

When prompted, open **Pair device with pairing code** in Android's Wireless debugging settings. Leave the dialog on screen. In the **computer** terminal, enter the pairing dialog's port, which is different from the connection port passed to `--endpoint`. Enter the six-digit code at the hidden prompt. Do not put the code on a command line, in chat, or in a file.

The helper validates the device serial, shell identity, and existing key/wrapper metadata, pins the active ADB transport ID, and rechecks it before sending the code. It invokes the fixed `private-adbd pair` command via `run-as com.termux`. The code travels as standard input over the existing authorized ADB connection; it is not passed as an argument, printed, written to a file, or automatically replayed. The key stays on Android. Pairing changes Android's native wireless authorization for the Termux key, not `private-adbd`'s separate controller allowlist.

- `--check` checks the existing connection and key/wrapper metadata without asking for a code or pairing.
- `--verify` asks the existing Termux client to authenticate to Android over loopback and read the managed service status. It doesn't pair or start the daemon; the installed wrapper may remember the verified connection port. The helper performs the same verification after pairing and reports pairing success separately from verification failure.

After verification, turn off manually opened Wireless debugging in Settings. The helper does not manage the system setting. Verify the normal private entrypoint separately. Successful pairing and a local status response are prerequisites for, not evidence of, autonomous recovery after a real outage.

Tests: `python -m unittest discover -s util/tests -v`.
