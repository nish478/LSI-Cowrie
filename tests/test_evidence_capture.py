"""Offline fixtures only: these tests never open an SSH connection."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lsi_cowrie.auditor import COMMANDS, CommandResult
from lsi_cowrie.comparison_report import import_evidence, assess_evidence
from lsi_cowrie.evidence_capture import capture, save_private, validate_endpoint


class FakeTransport:
    def __init__(self, status=0):
        self.commands = []
        self.status = status

    def execute(self, command, *, timeout):
        self.commands.append(command)
        return CommandResult('observed fixture output\n', '', self.status)


class EvidenceCaptureTests(unittest.TestCase):
    def test_two_complete_samples_import_and_assess(self):
        transport = FakeTransport()
        payload = capture('stock', transport, interval=15, sleep=lambda _: None)
        bundle = import_evidence(payload, expected_target='stock')
        self.assertEqual(transport.commands, list(COMMANDS) * 2)
        self.assertEqual(len(bundle['samples']), 2)
        self.assertEqual(bundle['provenance'], 'observed_ssh')
        self.assertEqual(bundle['samples'][0]['commands']['uptime']['exit_status'], 0)
        self.assertEqual(len(assess_evidence(bundle)), 7)  # seven comparison sections cover C1-C6
        self.assertNotIn('password', json.dumps(bundle).lower())

    def test_missing_exit_status_aborts_instead_of_inventing_zero(self):
        with self.assertRaisesRegex(ValueError, 'exit status unavailable'):
            capture('lsi', FakeTransport(status=None), sleep=lambda _: None)
        with self.assertRaisesRegex(ValueError, 'exit status unavailable'):
            capture('lsi', FakeTransport(status=-1), sleep=lambda _: None)

    def test_unsupported_status_is_retained(self):
        payload = capture('lsi', FakeTransport(status=127), sleep=lambda _: None)
        record = import_evidence(payload)['samples'][0]['commands']['hostname']
        self.assertEqual(record['exit_status'], 127)

    def test_authentication_secret_in_output_aborts_capture(self):
        class EchoTransport(FakeTransport):
            def execute(self, command, *, timeout):
                return CommandResult('accidentally-visible-auth-secret\n', '', 0)
        with self.assertRaisesRegex(ValueError, 'authentication secret'):
            capture('stock', EchoTransport(), forbidden_secrets=('auth-secret',), sleep=lambda _: None)

    def test_private_save_is_exclusive_and_outside_project(self):
        payload = capture('stock', FakeTransport(), sleep=lambda _: None)
        with tempfile.TemporaryDirectory() as tmp:
            location = Path(tmp) / 'private'
            destination = save_private(payload, location, 'stock')
            self.assertEqual(destination.name, 'private-stock.json')
            self.assertEqual(destination.read_bytes(), payload)
            if os.name != 'nt':
                self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                save_private(payload, location, 'stock')
            self.assertEqual(destination.read_bytes(), payload)

    def test_rejects_public_or_unpinned_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            keys = Path(tmp) / 'known_hosts'
            keys.write_text('placeholder')
            with self.assertRaisesRegex(ValueError, 'private or loopback'):
                validate_endpoint('8.8.8.8', 2222, 'rppt', keys)
            with self.assertRaisesRegex(ValueError, 'numeric lab IP'):
                validate_endpoint('example.com', 2222, 'rppt', keys)
            class EmptyHostKeys:
                def load(self, path): pass
                def lookup(self, name): return None
            with patch.dict('sys.modules', {'paramiko': type('P', (), {'HostKeys': EmptyHostKeys})()}):
                with self.assertRaisesRegex(ValueError, 'no pinned key'):
                    validate_endpoint('192.168.1.7', 2222, 'rppt', keys)


if __name__ == '__main__':
    unittest.main()
