import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('pair_termux_usb', Path(__file__).resolve().parents[1] / 'pair_termux_usb.py')
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)
SERIAL = 'FIXTURE-SERIAL-001'
ADB = 'fixture-adb'


class UsbPairing(unittest.TestCase):
    def test_usb_selection_refuses_a_mismatch(self):
        with patch.object(tool.pair, 'adb_command', return_value=(0, b'FIXTURE-OTHER\n')) as adb:
            with self.assertRaises(tool.pair.PairingError):
                tool.select_usb(ADB, SERIAL)
        adb.assert_called_once_with(ADB, '-d', 'get-serialno')

    def test_uses_only_authorized_usb_transport_when_wifi_is_off(self):
        replies = [(0, (SERIAL+'\n').encode()), (0, b'17\n'),
                   (0, (SERIAL+'\n2000\nu:r:shell:s0\nEnforcing\n00000000-0000-4000-8000-000000000001\n').encode()),
                   (0, b'10109\n'+b'a'*64+b'\n')]
        with patch.object(tool.pair, 'adb_command', side_effect=replies) as adb:
            bound = tool.select_usb(ADB, SERIAL)
        self.assertEqual((bound.serial, bound.transport, bound.uid), (SERIAL, '17', '10109'))
        self.assertEqual(adb.call_args_list[1].args, (ADB, '-d', 'transport-id'))
        self.assertTrue(all(call.args[1:5] == ('-t', '17', 'shell', '-T') for call in adb.call_args_list[2:]))

    def test_current_connection_ignores_foreign_records_and_tries_fresh_after_stale(self):
        mdns = (f'adb-FOREIGN-tag _adb-tls-connect._tcp 192.0.2.2:38101\n'
                f'adb-{SERIAL}-tag _adb-tls-pairing._tcp 192.0.2.2:38102\n'
                f'adb-{SERIAL}-tag _adb-tls-connect._tcp 192.0.2.3:38103\n'
                f'adb-{SERIAL}-tag _adb-tls-connect._tcp 192.0.2.2:38104\n'
                f'adb-{SERIAL}-tag _adb-tls-connect._tcp. 192.0.2.2:38105\n').encode()
        args = SimpleNamespace(adb=ADB)
        bound = SimpleNamespace(serial=SERIAL, transport='17')
        with (patch.object(tool, 'shell', return_value=b'1\n\n2: wlan0 inet 192.0.2.2/24 scope global wlan0\n'),
              patch.object(tool.pair, 'adb_command', return_value=(0, mdns)),
              patch.object(tool, 'reconnect_at', side_effect=[False, True]) as verify):
            self.assertTrue(tool.recover_current(args, bound, 38102))
        self.assertEqual([call.args[2] for call in verify.call_args_list], [38104, 38105])

    def test_usb_port_precedes_mdns_and_mdns_timeout_allows_fallback(self):
        args = SimpleNamespace(adb=ADB)
        bound = SimpleNamespace(serial=SERIAL, transport='17')
        with (patch.object(tool, 'shell', return_value=b'1\n38105\n2: wlan0 inet 192.0.2.2/24 scope global wlan0\n'),
              patch.object(tool.pair, 'adb_command', side_effect=subprocess.TimeoutExpired('fixture', 1)) as mdns,
              patch.object(tool, 'reconnect_at', side_effect=[True, False]) as verify):
            self.assertTrue(tool.recover_current(args, bound, 38102))
            mdns.assert_not_called()
            self.assertFalse(tool.recover_current(args, bound, 38102))
            mdns.assert_called_once()
        self.assertEqual([call.args[2] for call in verify.call_args_list], [38105, 38105])

    def test_hidden_input_pair_once_and_uses_postpair_port_for_reconnect(self):
        bound = SimpleNamespace(serial=SERIAL, transport='17')
        out = io.StringIO()
        replies = [(0, b'Enter pairing code: Successfully paired to 127.0.0.1:38102 [guid=FIXTURE]\n'),
                   (0, b'Private ADB recovery confirmed on this device. Turn off Wireless debugging if you enabled it manually.\n')]
        with (patch.object(tool, 'select_usb', return_value=bound),
              patch.object(tool, 'check_wrapper'), patch.object(tool.pair, 'verify_existing_key'),
              patch.object(tool, 'guardian_owns_window', return_value=False),
              patch.object(tool, 'require_manual_window'),
              patch.object(tool, 'recover_current', side_effect=lambda args, device, _: tool.reconnect_at(args, device, 38105)),
              patch.object(tool.sys.stdin, 'isatty', return_value=True),
              patch('builtins.input', side_effect=['', '38102']) as prompt,
              patch.object(tool.getpass, 'getpass', return_value='123456'),
              patch.object(tool.pair, 'adb_command', side_effect=replies) as adb,
              contextlib.redirect_stdout(out), contextlib.redirect_stderr(out)):
            self.assertEqual(tool.main(['--adb', ADB]), 0, out.getvalue())
        self.assertEqual(prompt.call_count, 2)
        before, after = adb.call_args_list
        self.assertTrue(before.args[-1].endswith(' pair-existing 38102'))
        self.assertEqual(before.kwargs['secret'], b'123456\n')
        self.assertTrue(after.args[-1].endswith(' reconnect 38105'))
        self.assertNotIn('123456', ' '.join(before.args) + out.getvalue())

    def test_owner_change_during_input_never_dispatches_pair(self):
        before, after = SimpleNamespace(serial=SERIAL, transport='17'), SimpleNamespace(serial=SERIAL, transport='18')
        out = io.StringIO()
        with (patch.object(tool, 'select_usb', side_effect=[before, after]),
              patch.object(tool, 'check_wrapper'), patch.object(tool.pair, 'verify_existing_key'),
              patch.object(tool, 'guardian_owns_window', return_value=False),
              patch.object(tool, 'require_manual_window'), patch.object(tool.sys.stdin, 'isatty', return_value=True),
              patch('builtins.input', side_effect=['', '38102']),
              patch.object(tool.getpass, 'getpass', return_value='123456'),
              patch.object(tool.pair, 'adb_command') as adb,
              contextlib.redirect_stdout(out), contextlib.redirect_stderr(out)):
            self.assertEqual(tool.main(['--adb', ADB]), 1)
        adb.assert_not_called()
        self.assertNotIn('123456', out.getvalue())
