import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('pair_termux', Path(__file__).resolve().parents[1] / 'pair_termux.py')
assert SPEC is not None and SPEC.loader is not None
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)

ENDPOINT = '192.0.2.10:37123'
SERIAL = 'FIXTURE-SERIAL-001'
IDENTITY = b'FIXTURE-SERIAL-001\r\n2000\r\nu:r:shell:s0\r\nEnforcing\r\n1\r\n'
READY = b'existing-termux-key-ready\n'
PAIRED = b'Enter pairing code: Successfully paired to 127.0.0.1:38123 [guid=FIXTURE]\r\n'
STATUS = (b'watch=exact watch_pid=321 watch_start=241 child=exact child_pid=322 child_start=242 '
          b'lock=yes failure=no boot=00000000-0000-4000-8000-000000000000 uid=2000 context=u:r:shell:s0\n')
OPTS = ['--endpoint', ENDPOINT, '--serial', SERIAL, '--profile', 'tablet']


class PairTermux(unittest.TestCase):
    def run_tool(self, replies, mode=(), *, pairing_port='38123', code='123456', tty=True):
        out, err = io.StringIO(), io.StringIO()
        proc_replies = [subprocess.CompletedProcess([], rc, stdout) for rc, stdout in replies]
        with (patch.object(tool.subprocess, 'run', side_effect=proc_replies) as adb,
              patch.object(tool.sys.stdin, 'isatty', return_value=tty),
              patch('builtins.input', return_value=pairing_port) as port_input,
              patch.object(tool.getpass, 'getpass', return_value=code) as secret_input,
              contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
            rc = tool.main(OPTS + list(mode))
        return rc, out.getvalue() + err.getvalue(), adb.call_args_list, port_input, secret_input

    def test_read_only_check_before_opening_popup_does_not_prompt_or_pair(self):
        rc, text, calls, port, secret = self.run_tool([(0, b'7\r\n'), (0, IDENTITY), (0, READY)], ['--check'], tty=False)
        self.assertEqual(rc, 0, text)
        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[0].args[0], ['adb', '-s', ENDPOINT, 'transport-id'])
        self.assertIn('run-as com.termux', calls[2].args[0][-1])
        self.assertIn('/home/.android', calls[2].args[0][-1])
        port.assert_not_called()
        secret.assert_not_called()

    def test_pair_only_under_original_on_device_uid_and_pin_then_verify(self):
        replies = [(0, b'7\n'), (0, IDENTITY), (0, READY),
                   (0, b'7\n'), (0, IDENTITY), (0, READY), (0, PAIRED), (0, STATUS)]
        rc, text, calls, _, _ = self.run_tool(replies)
        self.assertEqual(rc, 0, text)
        self.assertEqual(len(calls), 8)
        cmd = calls[6].args[0]
        self.assertEqual(cmd[:5], ['adb', '-t', '7', 'shell', '-T'])
        self.assertIn('run-as com.termux /system/bin/env -i', cmd[-1])
        self.assertTrue(cmd[-1].endswith('/bin/private-adbd pair 38123'))
        self.assertEqual(calls[6].kwargs['input'], b'123456\n')
        self.assertNotIn('123456', ' '.join(cmd) + text)
        self.assertTrue(calls[7].args[0][-1].endswith('/bin/private-adbd status 37123'))

    def test_wrong_device_and_missing_existing_key_fail_before_prompts(self):
        for replies in ([(0, b'7\n'), (0, IDENTITY.replace(b'FIXTURE-SERIAL-001', b'WRONG'))],
                        [(0, b'7\n'), (0, IDENTITY), (2, b'')]):
            with self.subTest(replies=replies):
                rc, _, calls, port, secret = self.run_tool(replies)
                self.assertEqual(rc, 1)
                self.assertEqual(len(calls), len(replies))
                port.assert_not_called()
                secret.assert_not_called()

    def test_shell_selinux_context_accepts_only_its_optional_terminal_nul(self):
        for suffix, expected in [(b'\x00', 0), (b'\x00\x00', 1), (b'\x00junk', 1)]:
            with self.subTest(suffix=suffix):
                identity = IDENTITY.replace(b'u:r:shell:s0', b'u:r:shell:s0' + suffix)
                rc, text, _, _, _ = self.run_tool([(0, b'7\n'), (0, identity), (0, READY)], ['--check'])
                self.assertEqual(rc, expected, text)

    def test_connection_port_or_noninteractive_input_never_requests_secret(self):
        for port, tty in [('37123', True), ('38123;bad', True), ('38123', False)]:
            with self.subTest(port=port, tty=tty):
                rc, _, calls, _, secret = self.run_tool([(0, b'7\n'), (0, IDENTITY), (0, READY)], pairing_port=port, tty=tty)
                self.assertEqual(rc, 1)
                self.assertEqual(len(calls), 3)
                secret.assert_not_called()

    def test_transport_change_after_prompt_never_dispatches(self):
        rc, _, calls, _, _ = self.run_tool([(0, b'7\n'), (0, IDENTITY), (0, READY), (0, b'8\n')])
        self.assertEqual(rc, 1)
        self.assertEqual(len(calls), 4)
        self.assertTrue(all(call.kwargs.get('input') is None for call in calls))

    def test_false_success_does_not_print_raw_reply_or_retry(self):
        for pair in [(0, b'Failed pairing 123456\n'), (1, PAIRED), (0, PAIRED.replace(b'38123', b'38124'))]:
            with self.subTest(pair=pair):
                r, text, calls, _, _ = self.run_tool([(0, b'7\n'), (0, IDENTITY), (0, READY),
                                                     (0, b'7\n'), (0, IDENTITY), (0, READY), pair])
                self.assertEqual(r, 1)
                self.assertEqual(len(calls), 7)
                self.assertNotIn('123456', text)
                self.assertNotIn('guid=', text)

    def test_successful_pair_with_unverified_loopback_is_distinct(self):
        r, text, calls, _, _ = self.run_tool([(0, b'7\n'), (0, IDENTITY), (0, READY),
                                              (0, b'7\n'), (0, IDENTITY), (0, READY),
                                              (0, PAIRED), (1, b'')])
        self.assertEqual(r, 1)
        self.assertIn('Pairing succeeded', text)
        self.assertIn('not verified', text)
        self.assertEqual(len(calls), 8)

    def test_verify_only_accepts_canonical_stopped_state_and_does_not_pair(self):
        stopped = (b'watch=absent watch_pid=- watch_start=- child=absent child_pid=- child_start=- '
                   b'lock=no failure=no boot=00000000-0000-4000-8000-000000000000 uid=2000 context=u:r:shell:s0\n')
        r, text, calls, port, secret = self.run_tool([(0, b'7\n'), (0, IDENTITY), (0, READY), (3, stopped)],
                                                     ['--verify'], tty=False)
        self.assertEqual(r, 0, text)
        self.assertEqual(len(calls), 4)
        port.assert_not_called()
        secret.assert_not_called()


if __name__ == '__main__':
    unittest.main()
