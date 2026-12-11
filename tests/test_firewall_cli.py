# SPDX-License-Identifier: CPAL-1.0
# Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.

import contextlib
import io
import json
from pathlib import Path
import socket
import signal
import struct
import tempfile
import unittest
from unittest.mock import patch

from quantum_leap import firewall_cli


def udp_packet(port=53):
    source = socket.inet_aton('192.0.2.2')
    target = socket.inet_aton('198.51.100.1')
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 28, 1, 0, 64, 17, 0, source, target)
    words = struct.unpack('!10H', header)
    value = sum(words)
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    header = header[:10] + struct.pack('!H', (~value) & 65535) + header[12:]
    return header + struct.pack('!HHHH', 12345, port, 8, 0)


class FirewallCLI(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.path = self.root / 'policy.json'
        self.document = {'version': 1, 'default': 'drop', 'rules': [
            {'name': 'dns', 'action': 'accept', 'protocol': 'udp',
             'destination_ports': [53], 'hook': 'output'}]}
        self.path.write_text(json.dumps(self.document))

    def tearDown(self):
        self.temporary.cleanup()

    def invoke(self, arguments, entry=firewall_cli.main):
        output, error = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
            code = entry(arguments)
        return code, output.getvalue(), error.getvalue()

    def test_validate_and_both_ql_entry_points_need_no_identity_or_home(self):
        from quantum_leap import cli, ql_cli
        for entry, prefix in [(firewall_cli.main, []), (cli.main, ['firewall']),
                              (ql_cli.main, ['firewall'])]:
            with self.subTest(entry=entry.__module__):
                with patch.object(ql_cli, 'Home', side_effect=AssertionError('unexpected QL home access')):
                    code, output, error = self.invoke(prefix + ['validate', '--policy', str(self.path)], entry)
                self.assertEqual(code, 0, error)
                self.assertTrue(json.loads(output)['valid'])

    def test_invalid_policy_is_reported_without_a_traceback(self):
        self.path.write_text('{"version":1,"version":2,"default":"drop","rules":[]}')
        code, output, error = self.invoke(['validate', '--policy', str(self.path)])
        self.assertEqual(code, 1)
        self.assertEqual(output, '')
        self.assertFalse(json.loads(error)['ok'])
        self.assertNotIn('Traceback', error)

    def test_inspect_exercises_packet_policy_without_network_mutation(self):
        for port, accepted in [(53, True), (22, False)]:
            code, output, error = self.invoke(['inspect', '--policy', str(self.path),
                '--hex', udp_packet(port).hex(), '--hook', 'output'])
            self.assertEqual(code, 0, error)
            self.assertEqual(json.loads(output)['decision']['accepted'], accepted)

    def test_inspect_packet_file_is_bounded_and_not_a_fifo(self):
        packet = self.root / 'packet.bin'
        packet.write_bytes(b'X' * 65536)
        code, _, error = self.invoke(['inspect', '--policy', str(self.path), '--packet', str(packet)])
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(error)['ok'])

    def test_hook_rendering_only_routes_packets_to_ql(self):
        code, output, error = self.invoke(['hooks', 'show', '--queue', '4040', '--hook', 'forward'])
        self.assertEqual(code, 0, error)
        self.assertIn('queue num 4040', output)
        self.assertNotIn('bypass', output)
        self.assertNotIn('flush ruleset', output)

    def test_run_binds_before_explicit_install_and_retains_hooks_on_exit(self):
        from quantum_leap import firewall_queue
        events = []

        class Queue:
            def __init__(self, engine, **kwargs):
                self.engine = engine
            def __enter__(self):
                events.append('bind')
                return self
            def __exit__(self, *args):
                events.append('close')
            def run(self, stop=None):
                events.append('run')

        with patch.object(firewall_queue, 'NFQueue', Queue), \
             patch.object(firewall_queue, 'install_hooks', side_effect=lambda **kw: events.append('install')), \
             patch.object(firewall_queue, 'remove_hooks', side_effect=AssertionError('must retain hooks')):
            code, _, error = self.invoke(['run', '--policy', str(self.path), '--install-hooks'])
        self.assertEqual(code, 0, error)
        self.assertEqual(events, ['bind', 'install', 'run', 'close'])

    def test_run_without_explicit_install_never_attaches_hooks(self):
        from quantum_leap import firewall_queue
        class Queue:
            def __init__(self, *args, **kwargs):
                pass
            def __enter__(self):
                return self
            def __exit__(self, *args):
                pass
            def run(self, stop=None):
                pass
        with patch.object(firewall_queue, 'NFQueue', Queue), \
             patch.object(firewall_queue, 'install_hooks', side_effect=AssertionError('unexpected install')):
            code, _, error = self.invoke(['run', '--policy', str(self.path)])
        self.assertEqual(code, 0, error)

    def test_qlserve_exposes_firewall_policy_option(self):
        from quantum_leap import ql_cli
        args = ql_cli.parser().parse_args(['serve', '--peer', 'test', '--root', '.',
                                         '--firewall-policy', str(self.path)])
        self.assertEqual(args.firewall_policy, str(self.path))

    @unittest.skipUnless(hasattr(signal, 'SIGHUP'), 'POSIX reload signal')
    def test_reload_commits_valid_policy_and_retains_it_after_invalid_file(self):
        from quantum_leap import firewall_queue
        policy_path = self.path
        snapshots = []

        class Queue:
            def __init__(self, engine, **kwargs):
                self.engine = engine
            def __enter__(self):
                return self
            def __exit__(self, *args):
                pass
            def run(self, stop=None):
                policy_path.write_text(json.dumps({'version': 1, 'default': 'drop', 'rules': []}))
                signal.getsignal(signal.SIGHUP)(signal.SIGHUP, None)
                self_test.assertFalse(stop())
                snapshots.append(self.engine.snapshot())
                policy_path.write_text('{"bad":true}')
                signal.getsignal(signal.SIGHUP)(signal.SIGHUP, None)
                self_test.assertFalse(stop())
                snapshots.append(self.engine.snapshot())

        self_test = self
        previous = signal.getsignal(signal.SIGHUP)
        with patch.object(firewall_queue, 'NFQueue', Queue):
            code, output, error = self.invoke(['run', '--policy', str(self.path)])
        self.assertEqual(code, 0, error)
        self.assertEqual(snapshots[0]['generation'], 2)
        self.assertEqual(snapshots[1]['policy_sha256'], snapshots[0]['policy_sha256'])
        self.assertEqual(snapshots[1]['generation'], 2)
        self.assertTrue(json.loads(error)['active_policy_retained'])
        self.assertIs(signal.getsignal(signal.SIGHUP), previous)
        self.assertIsInstance(json.loads(output.splitlines()[0])['pid'], int)

    def test_gateway_example_does_not_trust_a_lan_source_from_the_wan(self):
        from quantum_leap.firewall import Firewall, Policy
        from quantum_leap.firewall_demo import _packet
        policy = Policy.load(Path(__file__).resolve().parents[1] / 'examples/firewall/gateway.json')
        raw = _packet(6, '192.168.10.9', '192.168.10.20', 45000, 443)
        engine = Firewall(policy)
        decision = engine.evaluate_ip(raw, hook='forward', in_interface='wan0', out_interface='lan0')
        self.assertFalse(decision.accepted)
        self.assertEqual(engine.snapshot()['flows'], 0)
        permitted = _packet(6, '192.168.10.9', '203.0.113.20', 45000, 443)
        self.assertTrue(engine.evaluate_ip(permitted, hook='forward',
            in_interface='lan0', out_interface='wan0').accepted)


if __name__ == '__main__':
    unittest.main()
