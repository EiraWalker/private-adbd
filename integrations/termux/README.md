# Optional integration with the existing Termux fork guardian

The base integration adds a CLI and, for the phone profile, a separate health
publisher. It adds no APK, permission bypass, boot hook, or daemon supervisor.
It requires the existing debuggable `com.termux` fork with
`PrivateAdbService`/`AutostartConfig` (the same APK on every participating device).
Recovery after a watch PID is reused requires the updated
[`lifecycle/service.sh`](../../lifecycle/service.sh). To replace it, use the
[lifecycle update procedure](../../lifecycle/README.md#installation-contract)
with an independent authorized connection. The private daemon retains its own
keys and fixed `127.0.0.1:27184` endpoint.

## Source ownership

Maintain private-adbd-specific integration updates in this repository. Termux is
the Android build/integration target, not a separate source of truth for those
updates. The existing fork guardian remains a prerequisite for the scripts below.

The optional [APK maintenance extension](maintenance-api/README.md) contains its
Java source, Java tests, CLI helper, protocol documentation and the narrow patch
for the existing guardian service. Integrate that source into a separate, clean
Termux checkout when building an APK; do not maintain a second independent copy
on a Termux feature branch. Source ownership does not change which APK contains
the compiled classes.

This extension is not required by the independent
[core bootstrap installer](../../install/CORE-BOOTSTRAP.md). Keeping its source
here is not an APK release, device installation, or Android maintenance-upgrade
acceptance claim.

## Fixed installation contract

### Select the wrapper before deployment

`private-adbd` is the shared Bash source and the ready-to-install phone wrapper.
To build the tablet wrapper offline, use Python 3 and the tablet's already
verified, canonical serial record. Keep the serial record and generated wrapper
outside the checkout; a generated tablet wrapper contains its deployment serial.
The host command creates a new file, never overwrites one, and does not run ADB:

```sh
python3 integrations/termux/build-wrapper.py tablet "$PRIVATE_OUT/private-adbd" \
  --serial-file "$PRIVATE_INPUT/device.serial"
```

| Profile | Existing shell core | Heartbeat | Termux native ADB |
| --- | --- | --- | --- |
| Phone (default source) | `/data/local/tmp/private-adbd/service.sh` | Independent `health-publisher.sh` | localhost:5038, `.config/tablet-daemon/native-home/.android` |
| Tablet (generated) | `/data/local/tmp/hermes-private-adb/service.sh` | Existing inline core writer | localhost:5037, `$HOME/.android`; pre-existing keys required |

Both go at the same fixed APK manager path below. Neither CLI arguments nor
environment variables select a profile, service path, ADB port or key HOME.
The tablet's built-in serial must match the existing core and app config; use
the tablet's original serial, not the phone's. It does not need a new on-device
`device.serial` file. The tablet keeps its guarded core unchanged and must not
be given the phone's publisher, port or native key directory. Keep any legacy
tablet aliases outside this CLI until their callers have been reviewed.

| File | Owner | Mode |
| --- | --- | --- |
| `/data/local/tmp/private-adbd/health-publisher.sh` (phone only) | shell UID 2000 | 0700 |
| `/data/data/com.termux/files/usr/bin/private-adbd` | existing Termux app UID | 0700 |
| `/data/data/com.termux/files/home/.config/tablet-daemon` | Termux app UID | 0700 directory |
| `device.serial` (phone), `autostart.json` (both) under that directory | Termux app UID | 0600 |
| `health.json` (created by the profile's health writer) | Termux app UID | 0600 |

The base directory must already be shell-owned 0700, containing the reviewed
`service.sh`, daemon and authorized keys. The phone core uses canonical 0600
`service.serial`; preserve the tablet core's existing fixed serial binding.

For the phone, provision `device.serial` as **required data**, copied from that deployment's
canonical identity, not a command, environment fallback or public default. It
must contain exactly one nonempty ASCII `[A-Za-z0-9._-]{1,128}` serial plus LF,
with no NUL, CR or trailing bytes. Use the **same value** in `service.serial` and
`autostart.json.expectedSerial`. When the APK provides
`TABLET_DAEMON_EXPECTED_SERIAL`, the wrapper also requires it to match the file.
The wrapper does not parse or execute JSON configuration.

`autostart.json` must contain these exact fields (replace the bracketed data
placeholder; it is deliberately not a usable serial):

```json
{
  "version": 1,
  "enabled": true,
  "expectedSerial": "<deployment serial>",
  "managerPath": "/data/data/com.termux/files/usr/bin/private-adbd",
  "heartbeatPath": "/data/data/com.termux/files/home/.config/tablet-daemon/health.json"
}
```

The renamed command requires an updated fork APK whose fixed `MANAGER` path is
`/data/data/com.termux/files/usr/bin/private-adbd`, matching `managerPath` above.
An older APK hardcoded to the old command cannot use this rename. Deploy the
matching APK and configuration together; no old-command alias is provided.

The state directory **intentionally remains `.config/tablet-daemon`**. Preserve
the profile's existing keys/pairing, serial configuration, `autostart.json`,
`health.json`, `session.lock`, `port` and `start.pending`; do not migrate or
reset them for a CLI upgrade. `TABLET_DAEMON_EXPECTED_SERIAL`, the
configuration and heartbeat formats, and `PrivateAdbService` remain unchanged.
On a phone with no remaining caller, remove the legacy `tablet-guardian`
script only after the new `private-adbd` is installed and verified. Do not
remove it from an older tablet setup that still uses it.
Within `autostart.json`, update only `managerPath` to the new command path;
retain the existing identity, enabled setting and heartbeat path.

When introducing guarded pending recovery to an older phone, update
`service.sh` **first**, then the Termux wrapper, then the guardian APK. Keep
recovery disabled during the upgrade. On a tablet already running the guarded
inline core and pending-aware APK, this change replaces only the CLI; verify
those prerequisites and preserve the existing core, APK and native authority.
The new manager still supports the prior wrapper's `start` and `status`. A
new wrapper with an old manager retains pending and returns retryable (there
is no fallback to `start`). For a healthy heartbeat with a possibly pending
start, the matching guardian calls `reconcile-pending <observed TLS port>`, not
`start`. Install a wrapper with that verb before enabling the matching APK.
The guardian treats wrapper exit 1 and a wrapper-process timeout as transient;
only exit 2 is a safety refusal. An older guardian may skip healthy-plus-pending
or pause on a wrapper-process timeout.
The upgrade does not clear an existing Stop or safety pause; use the existing
Enable confirmation after verifying the complete set.

The Termux Bash wrapper and shell-owned daemon ELF are both named `private-adbd`
but have different paths and interfaces: the wrapper above takes
`status|reconnect|restart|enable|disable|start|ensure|reconcile-pending|reconcile|pair`; `/data/local/tmp/private-adbd/private-adbd`
is the existing daemon binary, not the Termux command.

`private-adbd reconnect` requests recovery and waits for local health; it does
not stop a healthy daemon. `restart` is an alias. If ADB reports or logs a fresh
authentication rejection for the exact local endpoint, interactive reconnect
offers `[y/N]`. The default is no.
Yes runs Android's normal Wireless debugging re-pairing flow for the existing
key, reads the code without echo, then makes one guarded recovery attempt.
An ordinary timeout or connection failure does not prompt. Background guardian
commands never prompt. If switching apps dismisses Android's pairing dialog,
use the [Windows USB pairing harness](../../harness/README.md) to enter the
pairing information while the phone stays in Settings. The
[native Wi-Fi relay](../../util/README.md) is an alternative when already authorized.

If automatic port discovery times out, use the current **connection** port shown
on Android's Wireless debugging main screen on trusted Wi-Fi:
`private-adbd reconnect <connection-port>`. Do not
use the pairing dialog's port or a previously cached value. This path uses the
existing paired Termux client and guarded recovery; it does not toggle Android
Wireless debugging, clear a safety pause, or replace a key. Turn off Wireless
debugging after recovery if you enabled it manually.

### Safe deployment responsibilities

For upgrades of an already provisioned installation, the optional
[host installer](../../install/README.md) checks local release/profile inputs and
keeps explicit execution and recovery checkpoints. It does not replace the initial
provisioning responsibilities below or turn the integration scripts into an APK,
permission grant, pairing service, or unattended recovery guarantee.

These are deployment instructions, not an installer that runs an application:

1. Verify the intended fork APK's bytes/version/signature and complete its
   separate backup/migration first. Keep the guardian disabled during setup.
2. Verify source/artifact hashes before copying. Use an already authorized
   shell channel for shell-owned files, and `run-as com.termux` for app-owned
   files. Do not chmod app-private paths from shell, broaden permissions, or
   work around a rejected run-as/SELinux transition.
3. Before staging/replacing a file, reject symlink ancestors and targets,
   wrong ownership, wrong type/mode, multiple hard links, or a physical
   directory different from the intended app/base directory. Validate the
   already existing `files`, `home`, `.config`, `usr`, `usr/bin` ancestors too.
   Do not silently repair unsafe pre-existing paths.
4. Copy bytes to an exclusively created same-directory temporary file owned
   by the destination UID; set its final mode, verify its hash, then atomically
   rename it. Remove only a temporary file that this installation created.
   On the phone, do not overwrite a running publisher: first disable the
   guardian, then use the publisher's identity-checked `stop` command below.
5. Copy required serial/config as **data**; never source/eval them. The
   app-owned directory must already exist with safe permissions. On the tablet,
   neither stage nor launch a separate publisher.
6. Parent deployment must later grant the existing fork's declared
   `android.permission.WRITE_SECURE_SETTINGS` and approve its battery exemption.
   This integration does not grant either or modify app preferences silently.

## CLI and pairing (inside Termux)

For daily use, no system Wireless debugging port is needed:

```sh
private-adbd status       # local health and any recovery blocker
private-adbd reconnect    # recover and wait for confirmation
private-adbd enable       # open the confirmation to allow automatic recovery
private-adbd disable      # stop automatic recovery, not the running service
private-adbd status --raw # machine-readable health and pending snapshot
```

`status` and `status --raw` do not run ADB or change state. They return 0 for a fresh
healthy heartbeat from the current boot (less than 45 seconds old), and 1 for
stale, failed or unavailable health. This is **local** health, not a Tailnet
connectivity check. `status <connection port>` remains the explicit live
diagnostic through authenticated system ADB.

`private-adbd` without arguments shows help. `enable` opens the existing Termux
confirmation. `disable` saves the automatic recovery Stop state through the
existing Termux service without stopping private-adbd. Use the Termux `am`
command shipped with your setup; no separate recovery script is required.
An exact unconfirmed start does not prevent `enable` from opening its
confirmation, and opening the dialog does not modify the pending record or
stored flags. Unknown pending state blocks Enable.

`reconnect` does not restart a healthy daemon. If recovery is necessary, it
asks the Termux recovery service to start once and waits about 75 seconds for a fresh
healthy local heartbeat and no unconfirmed start. Exit 0 means local health
was observed, not that another device can connect over Tailnet. Exit 1 means
recovery did not finish or needs Wi-Fi. Exit 2 means a safety check blocked
recovery. If the request returns without confirmation, the command continues
to check local health through the original deadline. If the guardian is still
waiting to retry, the command shows when to check again. The command does not
enable a stopped or paused guardian, reset its retry timer, or send another
start request. A healthy heartbeat with an unconfirmed start still needs
reconciliation. The guardian can reconcile it over its existing paired native
TLS channel; do not delete the pending record.

Install the Termux `android-tools`, Bash, coreutils and `flock` dependencies.
The ADB client must support `transport-id`, `-t` and raw shell-v2 (`shell -T`).
Pair **once, explicitly** using the pairing port in Android Wireless debugging;
enter the pairing code only at the local prompt. The pairing port and connection
port are different. Substitute observed ports for these shell variables:

```sh
private-adbd pair "$PAIRING_PORT"
private-adbd start "$TLS_CONNECTION_PORT"
private-adbd status "$TLS_CONNECTION_PORT"
# Saved connection port may be reused, but is never scanned or guessed:
private-adbd ensure
```

`start` and `ensure` are noninteractive and bounded. The APK always calls
`private-adbd start <NSD-observed TLS port>`; the tablet refuses `start`
without an explicit valid port. `ensure` may use a saved port. No new discovery
logic lives here. Only `127.0.0.1` is contacted. Manual ports must come from the device's
native **TLS** Wireless debugging UI, not a legacy TCP listener. The wrapper
never enables a listener, sets `adb tcpip`, scans ports, or changes network/key
policy. Native TLS recovery is Wi-Fi-dependent in the existing guardian;
cellular-only continuity/recovery remains a separate real-device acceptance
question, not something host fixtures prove.

The phone wrapper uses its own loopback ADB server (`tcp:localhost:5038`, not a shared
5037 server), disables mDNS auto-connect/emulator range auto-connect in its
launch environment, and uses a dedicated key under
`.config/tablet-daemon/native-home/.android/adbkey`. Inherited HOME/key/server
redirects are cleared or overridden. **Never add that helper public key to the
private daemon's authorized_keys**: it is only for native Android recovery.
Existing pairing for another ADB key/server does not pair this new key.
Deployment must verify the actual android-tools build honors the bind/key and
no-auto-connect settings; the host tests verify argv/environment, not its
network implementation. Do not reuse an unverified pre-existing 5038 server.
Every ADB invocation closes the wrapper's flock FD 9 before execution.

The tablet uses its existing Termux native server on `tcp:localhost:5037` and
the native default key under the fixed Termux `$HOME/.android`, with no vendor
key override. The wrapper requires the existing nonempty, private key and
public-key files even for explicit `pair`. It never provisions replacement
keys or automatically pairs. Verify independently that any existing listener
on 5037 is the expected Termux server using that key HOME; local key metadata
does not authenticate the process listening on a TCP port. Do not deploy or
run this profile against an unknown listener. An authorized host-side ADB
connection does not establish on-device TLS readiness.

Before any remote control, `ro.serialno` must match the required app-private
serial and `id -u` must be exactly 2000. ADB transport ID pins those probes and
the dispatch to the same connected transport; a replacement at the same port
requires new probes. The dispatch rechecks both identities in the mutating
shell itself before calling `service.sh recover`. The phone then runs
`health-publisher.sh ensure` only if the guard succeeds; the tablet has no
separate publisher. The native TLS port still comes from the trusted
guardian or Android Wireless debugging UI, not from ADB's generic online state.
Recovery never issues plain `start`, `stop`, or `restart`. An exact
healthy daemon is left running; only the manager's exact stopped check can
authorize a launch.

A 0600 `start.pending` file containing exactly `unconfirmed` plus LF is
published atomically before dispatch. It survives wrapper kill, timeout or an
uncertain response. A retry reuses the existing paired key and runs the
same guard. Pending is cleared only on the exact `private-adbd-recover-v1:complete`
line and its matching shell-v2 terminal status, after the successful manager
result and, on the phone, a successful publisher result. This is not a
journal/fsync guarantee across power loss.

For `start` and `ensure`, wrapper exit 0 means confirmed completion. Exit 1 is
retryable: busy or transitional state, transport errors, timeouts, or any unconfirmed command or
publisher result. Exit 2 means local safety refusal (including unknown pending
bytes or an identity mismatch) or the exact `private-adbd-recover-v1:refused`
line with the manager's shell-v2 failure status. An ADB client exit code alone
does not prove either outcome.

`reconcile-pending <native TLS connection port>` is the guardian's fixed
pending-only verb. It requires an explicit observed port and does not use or
update the saved port. It checks the existing app configuration and reads
`start.pending` under the same `session.lock` as `start` and `ensure` (creating
the lock file on first use if needed). If the latch is already gone, it exits
0 silently, without requiring the ADB client,
opening a connection, or dispatching anything. A canonical latch takes the
same authenticated `recover` path as `start`; malformed or unsafe latch state
exits 2, and lock contention or an unconfirmed attempt exits 1. This verb
never reserves a new latch. The guardian consumes only the exit status.

After an uncertain result, inspect status, repair separately if needed, and use
this **explicit operator action**, which does not start/restart the daemon:

```sh
private-adbd status "$TLS_CONNECTION_PORT"
private-adbd reconcile "$TLS_CONNECTION_PORT"
```

`reconcile` runs only `service.sh status` (then `health-publisher.sh ensure` on
the phone) and clears pending only on confirmed success. If status is stopped, failed or
unknown, pending remains; diagnose the base service through its own reviewed
CLI. Do not delete the pending record. To clear `safetyPaused` or `userStopped`,
use the fork's existing Enable confirmation; reconciliation does not silently
re-enable its guardian.

## Independent shell-owned publisher (phone only)

From an already authorized UID-2000 shell, always use the fixed absolute path:

```sh
/system/bin/sh /data/local/tmp/private-adbd/health-publisher.sh ensure
/system/bin/sh /data/local/tmp/private-adbd/health-publisher.sh status
/system/bin/sh /data/local/tmp/private-adbd/health-publisher.sh stop
```

`ensure` detaches one `watch` under its own kernel flock. The protected record
`health.watch` contains PID, starttime and boot; identity also requires exact
exe/argv/UID/context and a second starttime check. A live mismatch or unknown
lock/record fails closed. `stop` only sends TERM after immediately revalidating
that publisher identity, never signals daemon/watch records, and never
escalates to KILL. `status`: 0 exact locked publisher, 1 absent/dead, 2 unsafe or
unknown. Disabling the app guardian does not stop the daemon or publisher.
Disable the guardian before intentionally stopping these shell processes.

The publisher polls `service.sh status`; **healthy** requires exit 0 plus its
canonical `watch=exact child=exact lock=yes failure=no` snapshot, matching boot,
UID and context. Heartbeat PIDs are the **manager's actual watch and child**,
not the publisher PID. Exit 3 publishes stopped; explicit failure/unknown
identity (including exits 2/4), other unrecognized results, and malformed exit-0
snapshots publish failure with zero PIDs when due. There are only two
unobserved-result exceptions: exit 1 with the exact
`watch=transition child=transition birth=busy` snapshot, and toybox timeout's
default deadline exit 124 (which the service itself does not use). Neither calls
the writer, advances the publication cap, nor fabricates fresh healthy/failure.
The last genuine heartbeat is left byte-for-byte unchanged; if there was none,
none is created. Continued contention/timeouts therefore age into the existing
app's stale/missing-heartbeat policy rather than appearing healthy indefinitely.
No daemon process records are sourced or changed. This is an advisory identity
snapshot, not authenticated protocol readiness.

`run-as com.termux /system/bin/sh -c <fixed writer>` drops to the existing app
UID. JSON is stdin data only. The writer rejects unsafe app paths/destination,
exclusively opens a 0600 temporary, retains its FD, then atomically renames.
Only the stdin-transfer child is timed out, **after UID drop**, so the app shell
can still clean its owned temp. File validation/metadata operations are not a
hard real-time deadline. A completely externally killed writer can leave its
own temporary; it must not delete another writer's pre-existing collision.

Every publication attempt, including failures and terminal states, shares a
15-second fractional-uptime cap. Milliseconds are concatenated rather than
multiplied in mksh int32 arithmetic; uptime seconds above 999999999 are rejected.
Run-as/write/clock failures are advisory, cannot stop or mutate the daemon, and
produce no persistent publisher log. Owned ordinary failed-write temporaries
are removed. If the publisher dies, no healthy sample is refreshed; the
unchanged app's boot/freshness policy makes the old sample stale naturally.
For a stale/missing heartbeat, compare its unchanged boot/uptime with current
uptime and query the core's `service.sh status` through an already authorized
shell; a publisher `status` of 0 proves only publisher identity/lock, not a
successful recent core observation or write. Repeated `birth=busy`/deadline
results require separate diagnosis, not a fabricated healthy refresh.

## Host verification and limits

`tests/test_integration.py` requires Linux, Python 3, real mksh/toybox, root for
wrong-owner fixtures, and isolated Linux-permission-capable scratch storage:

```sh
export MKSH=/absolute/path/to/mksh TOYBOX=/absolute/path/to/toybox
export INTEGRATION_WORK=/absolute/path/to/isolated-linux-scratch
export PYTHONDONTWRITEBYTECODE=1
python3 -m unittest discover -s integrations/termux/tests -v
```

The fixtures adapt fixed Android paths, UID/context and clock only inside their
private scratch copies. They exercise real /proc identities, ELF processes,
kernel flocks, detach/signal/staleness, mksh exclusive writes, toybox timeout,
canonical status parsing, byte-canonical serial/pending rejection, ADB
argv/env/FDs, exact terminal acknowledgement, and guarded recovery after a
killed bootstrap. A smoke test calls the lifecycle's real-process fixture,
kills its watch and checks that
the separate publisher can no longer refresh healthy for its surviving child.

ADB and run-as are fixture shims: these tests are **not** acceptance of APK
permissions, Android SELinux/UID transitions, native TLS pairing/binding,
private two-key authorization, NSD, Wi-Fi/cellular behavior, or battery policy.
Those remain the parent deployment's explicit real-device tests.
