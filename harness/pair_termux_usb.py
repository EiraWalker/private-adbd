#!/usr/bin/env python3
"""Re-pair the existing Termux ADB key with Android through authorized USB ADB."""
import argparse
import getpass
import ipaddress
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import NamedTuple
import warnings
from xml.etree import ElementTree

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'util'))
import pair_termux as pair

LEASE = 'shared_prefs/private_adb_native_lease.xml'
RECOVERED = b'Private ADB recovery confirmed on this device. Turn off Wireless debugging if you enabled it manually.\n'


class UsbBinding(NamedTuple):
    serial: str
    transport: str
    boot: str
    uid: str
    wrapper_sha256: str


def shell(adb, transport, command, *, data=None, timeout=9):
    rc, text = pair.adb_command(adb, '-t', transport, 'shell', '-T', command, secret=data, timeout=timeout)
    if rc:
        raise pair.PairingError('手机 USB 操作未通过；请确认已授权的 USB 连接和 Termux 安装。')
    return text


def select_usb(adb, expected=None):
    rc, reply = pair.adb_command(adb, '-d', 'get-serialno')
    if rc or not re.fullmatch(pair.SERIAL_RE.encode() + rb'\n', reply):
        raise pair.PairingError('请只连接一台已授权 USB 调试的 Android 设备。')
    serial = reply[:-1].decode('ascii')
    if expected is not None and serial != expected:
        raise pair.PairingError('USB 设备与指定 serial 不匹配。')
    rc, reply = pair.adb_command(adb, '-d', 'transport-id')
    if rc or not re.fullmatch(rb'[1-9][0-9]{0,17}\n', reply):
        raise pair.PairingError('无法锁定已授权的 USB transport。')
    transport = reply[:-1].decode('ascii')
    identity = shell(adb, transport, 'getprop ro.serialno; id -u; id -Z; getenforce; cat /proc/sys/kernel/random/boot_id')
    pattern = re.escape(serial.encode()) + rb'\n2000\nu:r:shell:s0\x00?\nEnforcing\n(' + pair.BOOT_RE + rb')\n'
    match = re.fullmatch(pattern, identity)
    if match is None:
        raise pair.PairingError('设备 serial、shell UID、SELinux 或 boot 身份不匹配。')
    metadata = shell(adb, transport, 'run-as com.termux /system/bin/sh -c '
                     f"'p={pair.WRAPPER}; u=$(id -u) || exit 2; "
                     '[ -f "$p" ] && [ ! -L "$p" ] && '
                     '[ "$(stat -c %u:%a:%h "$p")" = "$u:700:1" ] || exit 2; '
                     'printf "%s\\n" "$u"; sha256sum "$p" | cut -d " " -f1\'')
    entry = re.fullmatch(rb'([1-9][0-9]{4,8})\n([0-9a-f]{64})\n', metadata)
    if entry is None:
        raise pair.PairingError('无法验证已有 Termux 安装及其 private-adbd 命令。')
    return UsbBinding(serial, transport, match[1].decode(), entry[1].decode(), entry[2].decode())


def check_wrapper(args, bound):
    pair.verify_existing_key(args, bound.transport)
    help_text = shell(args.adb, bound.transport, f'{pair.TERMUX_COMMAND} help')
    if b'private-adbd reconnect <native TLS connection port>' not in help_text or b'offer re-pairing' not in help_text:
        raise pair.PairingError('现有 Termux wrapper 不支持新版 reconnect；此工具不会替换或安装它。')
    profile = shell(args.adb, bound.transport, f"run-as com.termux grep '^readonly build_profile=' {pair.WRAPPER}")
    expected = (f"readonly build_profile={args.profile} build_serial='" +
                (bound.serial if args.profile == 'tablet' else '') + "'\n").encode('ascii')
    if profile != expected:
        raise pair.PairingError('已装 wrapper 的 profile 或内建 serial 与所选设备不匹配。')
    if args.profile == 'phone':
        serial_file = pair.HOME + '/.config/tablet-daemon/device.serial'
        check_serial = (f"run-as com.termux sh -c 'p={serial_file}; u=$(id -u) && [ -f \"$p\" ] && "
                        '[ ! -L "$p" ] && [ "$(stat -c %u:%a:%h "$p")" = "$u:600:1" ] && '
                        'cat "$p"\'')
        if shell(args.adb, bound.transport, check_serial) != (bound.serial + '\n').encode('ascii'):
            raise pair.PairingError('已装 wrapper 的 serial 配置与 USB 设备不匹配。')


def guardian_owns_window(args, bound):
    data = shell(args.adb, bound.transport, f'run-as com.termux cat {LEASE}')
    root = ElementTree.fromstring(data)
    rows = root.findall("boolean[@name='ownedFlag']")
    if root.tag != 'map' or len(rows) != 1 or rows[0].get('value') not in ('true', 'false'):
        raise pair.PairingError('无法确认无线调试窗口归属。')
    return rows[0].get('value') == 'true'


def require_manual_window(args, bound):
    state = shell(args.adb, bound.transport, 'settings get global adb_wifi_enabled')
    if state != b'1\n' or guardian_owns_window(args, bound):
        raise pair.PairingError('请等自动看护窗口关闭，再由你手动打开手机的无线调试。未发送配对码。')


def mdns_ports(raw, serial, wifi_ips, pairing_port):
    pattern = (r'adb-' + re.escape(serial) + r'-[^\s]+\s+_adb-tls-connect\._tcp\.?\s+'
               r'([0-9.]+):([1-9][0-9]{0,4})[ \t]*')
    for line in raw.decode('ascii', errors='replace').splitlines():
        found = re.fullmatch(pattern, line)
        if found is not None and found[1] in wifi_ips:
            port = int(found[2])
            if port <= 65535 and port != pairing_port:
                yield port


def reconnect_at(args, bound, port, timeout=50):
    # No status <port> preflight: it can persist a candidate before checking
    # the service. Manual reconnect verifies native serial/UID first and never
    # saves the port. Only its exact pre-dispatch failures permit another try.
    if select_usb(args.adb, bound.serial) != bound:
        raise pair.PairingError('配对已确认，但设备状态变化，未调用重连。')
    require_manual_window(args, bound)
    rc, text = pair.adb_command(args.adb, '-t', bound.transport, 'shell', '-T',
                                f'{pair.TERMUX_COMMAND} reconnect {port}', timeout=timeout, include_stderr=True)
    if rc == 0 and text == RECOVERED:
        return True
    if rc == 1 and text in {
        b'private-adbd: no authenticated native connection; check the current Wireless debugging connection port and Termux pairing\n',
        b'Android rejected the existing Termux key for Wireless debugging.\n'
        b'Run private-adbd reconnect interactively in Termux to choose whether to pair again.\n',
    }:
        return False
    raise pair.PairingError('配对已确认，但未收到 private adbd 的重连确认；先检查状态，不会自动重复启动。')


def recover_current(args, bound, pairing_port):
    seen = set()
    end = time.monotonic() + 25
    def attempt(port):
        if port == pairing_port or port in seen or len(seen) >= 3 or time.monotonic() >= end:
            return False
        seen.add(port)
        return reconnect_at(args, bound, port)

    while time.monotonic() < end and len(seen) < 3:
        text = shell(args.adb, bound.transport, 'settings get global adb_wifi_enabled; getprop service.adb.tls.port; '
                     'ip -o -4 addr show dev wlan0 scope global 2>/dev/null; true', timeout=5)
        lines = text.decode('ascii').splitlines()
        if not lines or lines[0] != '1':
            return False
        if len(lines) > 1 and re.fullmatch(r'[1-9][0-9]{0,4}', lines[1]):
            port = int(lines[1])
            if port <= 65535 and attempt(port):
                return True
        ips = {str(ipaddress.IPv4Address(ip)) for ip in re.findall(r'\binet ([0-9.]+)/[0-9]+\b', '\n'.join(lines[2:]))}
        if ips:
            try:
                rc, mdns = pair.adb_command(args.adb, 'mdns', 'services', timeout=3)
            except subprocess.TimeoutExpired:
                return False  # optional discovery must not suppress manual fallback
            if not rc:
                for port in mdns_ports(mdns, bound.serial, ips, pairing_port):
                    if attempt(port):
                        return True
        time.sleep(min(1, max(0, end - time.monotonic())))
    return False


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--adb', default='adb', help='trusted Android platform-tools adb (default: adb on PATH)')
    parser.add_argument('--serial', help='optional exact serial of the sole authorized USB device')
    parser.add_argument('--profile', choices=pair.KEY_DIRS, default='phone', help='existing Termux profile (default: phone)')
    parser.add_argument('--check', action='store_true', help='verify authorized USB and installed wrapper without pairing')
    args = parser.parse_args(argv)
    if args.serial is not None and not re.fullmatch(pair.SERIAL_RE, args.serial):
        parser.error('invalid expected serial')
    try:
        if any(os.environ.get(var) for var in ('ADB_SERVER_SOCKET', 'ANDROID_ADB_SERVER_ADDRESS', 'ANDROID_ADB_SERVER_PORT')):
            raise pair.PairingError('请使用默认本机 ADB server（清除 ADB server 环境变量覆盖）。')
        bound = select_usb(args.adb, args.serial)
        check_wrapper(args, bound)
        if args.check:
            marker = b'private-adbd-usb-input-check\n'
            if shell(args.adb, bound.transport, 'run-as com.termux /system/bin/cat', data=marker) != marker:
                raise pair.PairingError('USB stdin 测试没有收到精确回读。')
            print('已验证授权 USB、Termux wrapper、现有密钥权限和 USB stdin。未配对。')
            return 0
        if not sys.stdin.isatty():
            raise pair.PairingError('请在电脑的交互式终端运行，不能用管道输入配对码。')
        if guardian_owns_window(args, bound):
            print('自动看护占用无线调试，正在等待它结束。')
            end = time.monotonic() + 50
            while guardian_owns_window(args, bound):
                if time.monotonic() >= end:
                    raise pair.PairingError('自动看护尚未关闭无线调试，本次未配对。')
                time.sleep(1)
        print('手机保持 USB 连接，在「开发者选项 → 无线调试」中手动打开无线调试。')
        print('不用记主页面的 IP 或连接端口。手机只停在设置，不要为了输入切回 Termux。')
        input('打开后，在电脑按 Enter：')
        require_manual_window(args, bound)
        print('现在在手机点「使用配对码配对设备」，保持弹窗在前台。')
        pairing_port = pair.port_number(input('电脑输入弹窗中的配对端口：').strip())
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            code = getpass.getpass('电脑输入弹窗中的六位配对码（隐藏输入）：')
        try:
            if not re.fullmatch(r'[0-9]{6}', code):
                raise pair.PairingError('配对码必须是六位数字；未发送。')
            if select_usb(args.adb, bound.serial) != bound:
                raise pair.PairingError('USB transport、设备 boot 或 Termux wrapper 已变化；未发送。')
            pair.verify_existing_key(args, bound.transport)
            require_manual_window(args, bound)
            rc, text = pair.adb_command(args.adb, '-t', bound.transport, 'shell', '-T',
                                        f'{pair.TERMUX_COMMAND} pair-existing {pairing_port}',
                                        secret=(code+'\n').encode('ascii'), timeout=28)
        finally:
            del code
        marker = rb'(?:^|\n|: )Successfully paired to 127\.0\.0\.1:' + str(pairing_port).encode('ascii')
        if rc or not re.search(marker + rb'(?: \[guid=[A-Za-z0-9._-]+\])?\n?\Z', text):
            raise pair.PairingError('未收到配对确认。先在手机检查配对状态，不会自动重试。')
        print('Android 已重新授权现有 Termux 密钥。正在查找当前连接端口。')
        if not recover_current(args, bound, pairing_port):
            print('未能自动发现。手机留在无线调试设置，查看当前主页面的「IP 地址和端口」。')
            connection = pair.port_number(input('只在电脑输入当前连接端口：').strip())
            if connection == pairing_port or not reconnect_at(args, bound, connection):
                raise pair.PairingError('配对已确认，但当前连接端口未验证；不要盲目重做配对。')
        print('手机内的 Termux 已确认 private adbd 本机恢复。')
        return 0
    except (EOFError, KeyboardInterrupt):
        print('已取消。', file=sys.stderr)
        return 130
    except (pair.PairingError, ValueError, ElementTree.ParseError) as exc:
        print(exc, file=sys.stderr)
    except getpass.GetPassWarning:
        print('终端不能隐藏输入，未发送配对码。', file=sys.stderr)
    except (OSError, subprocess.SubprocessError):
        print('ADB 不可用、连接中断或操作超时；不会自动重试配对。', file=sys.stderr)
    finally:
        if not args.check:
            print('若是你手动打开的无线调试，结束后请在手机设置中关闭。')
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
