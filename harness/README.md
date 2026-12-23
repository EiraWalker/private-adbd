# Termux USB re-pairing harness

For ordinary recovery, run `private-adbd reconnect` in Termux. If Android rejects
its existing Wireless debugging authorization, this harness lets you re-pair
without switching away from Android Settings on the phone. The workstation is
only a USB relay; Android reauthorizes **the existing Termux key**, not the PC.

## Windows

Double-click **`Pair-Termux.cmd`** in this directory. Requires Python 3.11+ and
Android platform-tools `adb` on PATH, one already-authorized USB device, and
this checkout's reconnect-capable wrapper already installed in the debuggable
Termux fork. The harness does not install or update anything on the device.

1. Keep USB connected and open **Developer options → Wireless debugging** on the
   phone. If the guardian is using a temporary window, let it close before you
   turn Wireless debugging on manually. Do not copy the IP or connection port
   from the main screen yet.
2. Open **Pair device with pairing code** and leave the dialog in the foreground.
   Type its **pairing port** and **six-digit code** into the computer terminal.
   The code is hidden and goes only to the on-device wrapper's standard input.
3. After confirmation the harness discovers and authenticates the **current
   connection port**. If automatic discovery does not verify one, stay in the
   phone's Settings and enter the current connection port on the computer.
   The harness invokes `private-adbd reconnect` once through the existing client.
4. Turn off manually enabled Wireless debugging once done. A local recovery
   confirmation is distinct from an authenticated Tailnet connection.

Read-only check (no pairing): `Pair-Termux.cmd --check`. For an existing tablet
profile use `Pair-Termux.cmd --profile tablet`; `--serial` can additionally pin
the expected serial, and `--adb` can select an installed `adb` executable. These
options are not needed with one authorized device and the default phone profile.

The existing [native Wi-Fi helper](../util/README.md) is an alternative when a
separately authenticated native wireless transport is already available.

Offline tests: `python -m unittest discover -s harness/tests -v`.
