#!/usr/bin/env python3
"""Pair a provisioned Termux key through an already authorized Android ADB shell."""
import argparse
import getpass
import ipaddress
import os
import re
import subprocess
import sys
import warnings

TERMUX = '/data/data/com.termux/files'
HOME = TERMUX + '/home'
PREFIX = TERMUX + '/usr'
WRAPPER = PREFIX + '/bin/private-adbd'
KEY_DIRS = {'phone': HOME + '/.config/tablet-daemon/native-home/.android',
            'tablet': HOME + '/.android'}
TERMUX_COMMAND = (f'run-as com.termux /system/bin/env -i HOME={HOME} PREFIX={PREFIX} '
                  f'PATH={PREFIX}/bin:/system/bin TMPDIR={PREFIX}/tmp {WRAPPER}')
PROBE = ('getprop ro.serialno; id -u; cat /proc/$$/attr/current; '
         'printf "\\n"; getenforce; settings get global adb_wifi_enabled')
SERIAL_RE = r'[A-Za-z0-9._-]{1,128}'
BOOT_RE = rb'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
STATUS_TAIL = rb' failure=no boot=' + BOOT_RE + rb' uid=2000 context=u:r:shell:s0\n'
HEALTHY = (rb'watch=exact watch_pid=[1-9][0-9]* watch_start=[1-9][0-9]* '
           rb'child=exact child_pid=[1-9][0-9]* child_start=[1-9][0-9]* lock=yes' + STATUS_TAIL)
STOPPED = (rb'watch=(?:absent|dead) watch_pid=(?:-|[1-9][0-9]*) watch_start=(?:-|[1-9][0-9]*) '
           rb'child=(?:absent|dead) child_pid=(?:-|[1-9][0-9]*) child_start=(?:-|[1-9][0-9]*) lock=no'
           + STATUS_TAIL)


class PairingError(Exception):
    """A status safe to report without dumping subprocess commands or output."""


def port_number(value):
    if re.fullmatch(r'[1-9][0-9]{0,4}', value) and int(value) <= 65535:
        return int(value)
    raise ValueError('port must be a decimal number from 1 to 65535')


def endpoint_port(value):
    ip, sep, port = value.rpartition(':')
    if not sep:
        raise ValueError('endpoint must be an IPv4 address followed by a connection port')
    addr = ipaddress.IPv4Address(ip)
    if addr.is_unspecified or addr.is_multicast or addr.is_loopback or addr.is_global:
        raise ValueError('use the device address on a trusted local network')
    return port_number(port)


def adb_command(executable: str, *args: str, secret: bytes | None = None, timeout: int = 9,
                include_stderr: bool = False) -> tuple[int, bytes]:
    env = os.environ.copy()
    env.pop('ADB_TRACE', None)
    result = subprocess.run([executable, *args], capture_output=True, check=False,
                            timeout=timeout, env=env, input=secret,
                            stdin=subprocess.DEVNULL if secret is None else None)
    text = result.stdout + (result.stderr if include_stderr else b'')
    return result.returncode, text.replace(b'\r\n', b'\n')


def verify_transport(args, pinned=None):
    rc, data = adb_command(args.adb, '-s', args.endpoint, 'transport-id')
    if rc or not re.fullmatch(rb'[1-9][0-9]{0,17}\n', data):
        raise PairingError('No active wireless ADB transport for the specified endpoint.')
    transport = data[:-1].decode('ascii')
    if pinned is not None and transport != pinned:
        raise PairingError('The wireless transport changed; no pairing request was sent.')
    rc, data = adb_command(args.adb, '-t', transport, 'shell', '-T', PROBE)
    # procattr may have exactly one trailing NUL; never normalize other fields.
    identity = re.escape(args.serial.encode('ascii')) + rb'\n2000\nu:r:shell:s0\x00?\nEnforcing\n1\n'
    if rc or re.fullmatch(identity, data) is None:
        raise PairingError('Device identity, shell context, or Wireless debugging state does not match.')
    verify_existing_key(args, transport)
    return transport


def verify_existing_key(args, transport):
    # Validate the original files as their owner. Do not read or generate a key.
    keys = KEY_DIRS[args.profile]
    marker = 'existing-termux-key-ready'
    probe = (f'base={keys}; u=$(id -u) || exit 2; '
             '[ "$u" -ge 10000 ] && [ ! -L "$base" ] && [ -d "$base" ] && '
             '[ "$(stat -c %u:%a "$base")" = "$u:700" ] || exit 2; '
             'for f in "$base/adbkey" "$base/adbkey.pub"; do '
             '[ ! -L "$f" ] && [ -f "$f" ] && [ -s "$f" ] && '
             '[ "$(stat -c %u:%a:%h "$f")" = "$u:600:1" ] || exit 2; done; '
             f'[ ! -L {WRAPPER} ] && [ -x {WRAPPER} ] && '
             f'[ "$(stat -c %u:%a:%h {WRAPPER})" = "$u:700:1" ] || exit 2; '
             f'printf "{marker}\\n"')
    rc, data = adb_command(args.adb, '-t', transport, 'shell', '-T',
                           f"run-as com.termux /system/bin/sh -c '{probe}'")
    if rc or data != (marker + '\n').encode('ascii'):
        raise PairingError('The selected Termux profile does not have a verified existing key and wrapper.')


def verify_loopback(args, transport, connection_port):
    rc, data = adb_command(args.adb, '-t', transport, 'shell', '-T',
                           f'{TERMUX_COMMAND} status {connection_port}', timeout=22)
    return bool((rc == 0 and re.fullmatch(HEALTHY, data)) or (rc == 3 and re.fullmatch(STOPPED, data)))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint', required=True, help='already connected native wireless IPv4:port')
    parser.add_argument('--serial', required=True, help='exact expected Android ro.serialno')
    parser.add_argument('--profile', required=True, choices=KEY_DIRS, help='provisioned Termux wrapper profile')
    parser.add_argument('--adb', default='adb', help='trusted host adb executable (default: adb on PATH)')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check', action='store_true', help='check the existing transport and key metadata only')
    mode.add_argument('--verify', action='store_true', help='verify Termux loopback TLS and status without pairing')
    args = parser.parse_args(argv)
    if re.fullmatch(SERIAL_RE, args.serial) is None:
        parser.error('serial must be 1–128 ASCII alphanumeric, dot, hyphen, or underscore characters')
    try:
        connection_port = endpoint_port(args.endpoint)
        transport = verify_transport(args)
        if args.check:
            print('Authorized device and existing Termux key metadata verified; no pairing requested.')
            return 0
        if args.verify:
            if not verify_loopback(args, transport, connection_port):
                raise PairingError('Termux loopback TLS or managed service status could not be verified.')
            print('Termux authenticated over loopback and read the managed service status.')
            return 0
        if not sys.stdin.isatty():
            raise PairingError('Run pairing interactively in your computer terminal.')
        print('On Android, open “Pair device with pairing code” and leave the dialog visible.')
        port = port_number(input('Pairing dialog port (not the connection port): ').strip())
        if port == connection_port:
            raise PairingError('The pairing dialog port must not be the connection port.')
        # Refuse instead of falling back to echoed input on an unsupported TTY.
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            code = getpass.getpass('Six-digit code (hidden): ')
        try:
            if re.fullmatch(r'[0-9]{6}', code) is None:
                raise PairingError('The pairing code must contain exactly six digits.')
            verify_transport(args, pinned=transport)
            rc, data = adb_command(args.adb, '-t', transport, 'shell', '-T',
                                   f'{TERMUX_COMMAND} pair {port}',
                                   secret=(code + '\n').encode('ascii'), timeout=28)
        finally:
            del code
        marker = rb'(?:^|\n|: )Successfully paired to 127\.0\.0\.1:' + str(port).encode('ascii')
        if rc or not re.search(marker + rb'(?: \[guid=[A-Za-z0-9._-]+\])?\n?\Z', data):
            raise PairingError('Pairing was not confirmed. Keep the dialog open and check its current code and port.')
        print('Pairing succeeded for the on-device Termux key.')
        if not verify_loopback(args, transport, connection_port):
            raise PairingError('Termux loopback TLS or managed service status was not verified; do not redo pairing blindly.')
        print('Termux authenticated over loopback and read the managed service status.')
        return 0
    except (EOFError, KeyboardInterrupt):
        print('Cancelled.', file=sys.stderr)
        return 130
    except subprocess.TimeoutExpired:
        print('Timed out. No pending operation is automatically replayed.', file=sys.stderr)
    except (PairingError, ValueError) as exc:
        print(exc, file=sys.stderr)
    except getpass.GetPassWarning:
        print('Hidden input is unavailable in this terminal.', file=sys.stderr)
    except OSError:
        print('Could not run the trusted host adb executable.', file=sys.stderr)
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
