#!/usr/bin/env python3
"""Public command-name contract against the real checkout, not fixture copies."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1]


class CommandName(unittest.TestCase):
    def test_builder_preserves_phone_source_and_rejects_untrusted_serial_bytes(self):
        command = [sys.executable, str(SOURCE / 'build-wrapper.py')]
        with tempfile.TemporaryDirectory() as work:
            serial = Path(work) / 'serial'
            target = Path(work) / 'private-adbd'
            for malformed in (b'abc', b'abc\r\n', b'abc\nextra', b'abc\0\n', b"bad'code\n", b'x'*129+b'\n'):
                with self.subTest(malformed=malformed):
                    serial.write_bytes(malformed)
                    result = subprocess.run(command+['tablet', str(target), '--serial-file', str(serial)],
                                            capture_output=True, timeout=5)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertFalse(target.exists())
            result = subprocess.run(command+['phone', str(target)], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            expected = (SOURCE/'private-adbd').read_bytes()
            self.assertEqual(target.read_bytes(), expected)
            serial.write_bytes(b'test-serial\n')
            result = subprocess.run(command+['tablet', str(target), '--serial-file', str(serial)],
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(target.read_bytes(), expected)

    def test_tablet_build_has_the_same_public_commands_and_no_default_action(self):
        helper = SOURCE / 'build-wrapper.py'
        self.assertTrue(helper.is_file(), 'no build-time tablet profile for the shared wrapper')
        shell = shutil.which('bash')
        if not shell or (os.name == 'nt' and Path(shell).resolve() == Path(os.environ['SystemRoot'], 'System32', 'bash.exe')):
            self.skipTest('a native Bash executable is required')
        with tempfile.TemporaryDirectory() as work:
            tablet = Path(work) / 'private-adbd'
            serial = Path(work) / 'device.serial'
            serial.write_bytes(b'test-serial\n')
            build = subprocess.run([sys.executable, str(helper), 'tablet', str(tablet), '--serial-file', str(serial)],
                                   capture_output=True, text=True, timeout=5)
            self.assertEqual(build.returncode, 0, build.stderr)
            help_outputs = []
            for wrapper in (SOURCE / 'private-adbd', tablet):
                result = subprocess.run([shell, wrapper.as_posix(), '--help'], capture_output=True, text=True, timeout=5)
                self.assertEqual((result.returncode, result.stderr), (0, ''))
                default = subprocess.run([shell, wrapper.as_posix()], capture_output=True, text=True, timeout=5)
                self.assertEqual((default.returncode, default.stdout, default.stderr), (0, result.stdout, ''))
                help_outputs.append([line.partition('#')[0].rstrip() for line in result.stdout.splitlines()])
            self.assertEqual(*help_outputs)

    def test_only_new_wrapper_is_published(self):
        self.assertTrue((SOURCE / 'private-adbd').is_file(), 'new Termux wrapper is missing')
        self.assertFalse((SOURCE / 'tablet-daemon').exists(), 'old wrapper must not remain as an alias')

    def test_help_and_errors_use_new_command_name(self):
        wrapper = SOURCE / 'private-adbd'
        self.assertTrue(wrapper.is_file(), 'new Termux wrapper is missing')
        shell = shutil.which('bash')
        if not shell or (os.name == 'nt' and Path(shell).resolve() == Path(os.environ['SystemRoot'], 'System32', 'bash.exe')):
            self.skipTest('a native Bash executable is required')
        result = subprocess.run([shell, wrapper.as_posix(), '--help'], capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('private-adbd start|ensure ', result.stdout)
        self.assertIn('private-adbd status ', result.stdout)
        self.assertIn('private-adbd status --raw ', result.stdout)
        self.assertIn('private-adbd status <native TLS connection port>', result.stdout)
        self.assertIn('private-adbd reconnect ', result.stdout)
        self.assertIn('private-adbd enable ', result.stdout)
        self.assertIn('private-adbd disable ', result.stdout)
        self.assertIn('private-adbd reconcile ', result.stdout)
        self.assertIn('private-adbd pair ', result.stdout)
        self.assertNotIn('tablet-daemon', result.stdout + result.stderr)
        self.assertNotIn('tablet-guardian', wrapper.read_text())
        default = subprocess.run([shell, wrapper.as_posix()], capture_output=True, text=True, timeout=5)
        self.assertEqual((default.returncode, default.stdout, default.stderr), (0, result.stdout, ''))
        result = subprocess.run([shell, wrapper.as_posix(), 'start', '37001', 'extra'], capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(result.stderr, 'private-adbd: too many arguments\n')

    def test_current_docs_match_apk_manager_and_preserved_state(self):
        readme = (SOURCE / 'README.md').read_text()
        config = json.loads(readme.split('```json\n', 1)[1].split('```', 1)[0])
        manager = '/data/data/com.termux/files/usr/bin/private-adbd'
        self.assertEqual(config['managerPath'], manager)
        self.assertEqual(config['heartbeatPath'], '/data/data/com.termux/files/home/.config/tablet-daemon/health.json')
        self.assertIn('updated fork APK', readme)
        self.assertIn('private-adbd enable', readme)
        self.assertIn('private-adbd disable', readme)
        for text in (readme, (SOURCE.parents[1] / 'README.md').read_text()):
            self.assertIn(manager, text)
            self.assertNotIn('/data/data/com.termux/files/usr/bin/tablet-daemon', text)
            self.assertNotIn('tablet-daemon start', text)
            self.assertNotIn('tablet-daemon pair', text)
            self.assertNotIn('tablet-daemon status', text)
            self.assertNotIn('tablet-daemon ensure', text)
            self.assertNotIn('tablet-daemon reconcile', text)


if __name__ == '__main__':
    unittest.main(verbosity=2)
