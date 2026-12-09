# SPDX-License-Identifier: CPAL-1.0
#
# The contents of this file are subject to the Common Public Attribution License Version 1.0
# (the “License”); you may not use this file except in compliance with the License. You may
# obtain a copy of the License at https://opensource.org/license/CPAL-1.0. The License is
# based on the Mozilla Public License Version 1.1 but Sections 14 and 15 have been added to
# cover use of software over a computer network and provide for limited attribution for the
# Original Developer. In addition, Exhibit A has been modified to be consistent with Exhibit
# B.
# Software distributed under the License is distributed on an “AS IS” basis, WITHOUT WARRANTY
# OF ANY KIND, either express or implied. See the License for the specific language governing
# rights and limitations under the License.
# The Original Code is Quantum Leap.
# The Original Developer is the Initial Developer.
# The Initial Developer of the Original Code is Blaine Bouvier. All portions of the code
# written by Blaine Bouvier are Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
# Contributor: none designated in this notice.

"""Evidence gates for the finite-queue network experiment."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import subprocess
import socket
import signal
import time
import threading
from tempfile import TemporaryDirectory
import unittest
from unittest import mock

path = Path(__file__).resolve().parents[1] / 'tools/network_benchmark.py'
spec = importlib.util.spec_from_file_location('qlp_network_experiment', path)
network = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = network
spec.loader.exec_module(network)


class LinkTests(unittest.TestCase):
    def test_queue_charges_serialization_not_propagation_and_is_shared(self):
        link = network.Link(network.Conditions(mbps=.008, rtt_ms=2000, queue_bytes=2000), 'c2s')
        self.assertEqual(link.enqueue(10., 1000), 12.)
        self.assertEqual(link.enqueue(10., 1000), 13.)
        self.assertIsNone(link.enqueue(10., 1))
        # First datagram is still propagating at t=11, but its serialization
        # charge has left the queue. A competing flow uses that same capacity.
        self.assertEqual(link.enqueue(11., 1000), 14.)
        self.assertEqual(link.queued, 2000)
        self.assertEqual(link.stats['peak_queue_bytes'], 2000)
        self.assertEqual(link.stats['queue_drop_packets'], 1)
        self.assertEqual(link.stats['serialized_ip_bytes'], 3000)

    def test_loss_consumes_bandwidth_and_bounded_queue(self):
        link = network.Link(network.Conditions(mbps=.008, loss=1., queue_bytes=1000), 'c2s')
        self.assertIsNone(link.enqueue(10., 1000))
        self.assertIsNone(link.enqueue(10., 1))
        self.assertEqual(link.last_departure, 11.)
        self.assertEqual(link.stats['random_drop_packets'], 1)
        self.assertEqual(link.stats['queue_drop_packets'], 1)
        self.assertEqual(link.stats['serialized_ip_bytes'], 1000)

    def test_process_monitor_preserves_exit_output_and_reports_actual_resources(self):
        with TemporaryDirectory() as tmp:
            record = Path(tmp) / 'resources.json'
            proc = subprocess.run(network.command([sys.executable, '-c',
                "import sys; print('endpoint output'); sys.exit(3)"], record),
                capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 3)
            self.assertEqual(proc.stdout, 'endpoint output\n')
            measured = network.metrics(record)
            self.assertEqual(measured['endpoint_exit'], 3)
            if sys.platform.startswith('linux'):
                self.assertGreater(measured['peak_rss_kib'], 0)
                self.assertGreaterEqual(measured['user_cpu_seconds'], 0)
            else:
                self.assertTrue(measured['resource_measurement_unavailable'])

    def test_bundle_observer_requires_complete_matching_ordered_children(self):
        def record(seq, sid=bytes(16)):
            return b'QLP5\x05\x01\x06' + sid + seq.to_bytes(8, 'big') + bytes(441)
        def bundle(first, second):
            return b'QLP5\x05\x01\x07' + bytes(16) + b'\x02' + len(first).to_bytes(2, 'big') + first + len(second).to_bytes(2, 'big') + second
        valid = bundle(record(5), record(6))
        self.assertEqual(len(valid), 972)
        self.assertEqual([item[1] for item in network.records(valid)], [5, 6])
        for invalid in (valid[:-1], valid + b'x', bundle(record(6), record(5)),
                        bundle(record(5), record(6, bytes([1]) * 16)), bundle(record(5), record(5))):
            self.assertEqual(network.records(invalid), [])


def record(seq):
    return b'QLP5\x05\x01\x06' + bytes(16) + seq.to_bytes(8, 'big') + bytes(441)


def bundle(a, b):
    return (b'QLP5\x05\x01\x07' + bytes(16) + b'\x02'
            + b''.join(len(child).to_bytes(2, 'big') + child for child in (record(a), record(b))))


class MeasurementTests(unittest.TestCase):
    def test_ciphertext_counts_include_repairs_and_mtu_matches_only_later_standalone_cells(self):
        cfg = network.Conditions(mbps=100, rtt_ms=0, mtu_after=1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            receiver.bind(('127.0.0.1', 0))
            sender.settimeout(2)
            receiver.settimeout(2)
            relay = network.Network([receiver.getsockname()], [5], cfg)
            with relay:
                for raw in (bundle(0, 1), bundle(2, 3), record(4), record(2)):
                    sender.sendto(raw, relay.addresses[0])
                # First bundle arrives intact. The downstream MTU filter drops
                # the second after serialization. Cell 4 is unrelated to it.
                for expected in (bundle(0, 1), record(4), record(2)):
                    forwarded, back = receiver.recvfrom(2048)
                    self.assertEqual(forwarded, expected)
                receiver.sendto(record(55), back)
                self.assertEqual(sender.recv(2048), record(55))
        summary = relay.summary()
        flow = summary['flows'][0]
        self.assertEqual(flow['c2s_record_ciphertext_tag_bytes'], 6 * 441)
        self.assertEqual(flow['s2c_record_ciphertext_tag_bytes'], 441)
        self.assertEqual(flow['c2s_ip_bytes'], 2 * (972 + 28) + 2 * (472 + 28))
        self.assertEqual(flow['mtu_dropped_bundle_cells'], 2)
        self.assertEqual(flow['subsequent_standalone_repair_cells'], 1)
        self.assertEqual(flow['matched_mtu_repair_examples'], [{'sequence': 2, 'session': bytes(16).hex()}])
        self.assertEqual(summary['links']['c2s']['serialized_packets'], 4)
        self.assertEqual(summary['links']['c2s']['mtu_drop_packets'], 1)

    @unittest.skipUnless(sys.platform.startswith('linux') and Path('/proc/self/net/udp').is_file(), 'requires Linux UDP accounting')
    def test_final_kernel_overflow_with_no_following_datagram(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as target:
            target.bind(('127.0.0.1', 0))
            relay = network.Network([target.getsockname()], [1], network.Conditions(queue_bytes=10_000_000))
            relay.front[0].setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
            # Fill this socket before its reader starts. The tail losses have no
            # subsequent successful receive to deliver an overflow notification.
            for _ in range(500):
                self.assertEqual(sender.sendto(bytes(972), relay.addresses[0]), 972)
            drops = network.kernel_ingress([(0, 'c2s', relay.front[0])])[0]['kernel_drop_packets']
            self.assertGreater(drops, 0)
            with relay:
                deadline = time.monotonic() + 2
                while relay.stats[0]['c2s_packets'] < 500 - drops and time.monotonic() < deadline:
                    time.sleep(.005)
        summary = relay.summary()
        self.assertFalse(summary['relay_link_accounting_eligible'])
        self.assertFalse(summary['modeled_loss_attribution_eligible'])
        front, back = summary['relay_kernel_ingress']
        self.assertEqual(front['kernel_drop_packets'], drops)
        self.assertEqual(back['kernel_drop_packets'], 0)
        self.assertEqual(front['unread_queue_memory_bytes'], 0)
        self.assertEqual(summary['links']['c2s']['offered_ip_bytes'], (500 - drops) * 1000)
        self.assertEqual(summary['observed_random_drops'], {'c2s': 0, 's2c': 0})

    def test_lateness_and_cell_bins_use_each_actual_send_timestamp(self):
        relay = network.Network([('127.0.0.1', 1)], [2], network.Conditions(rtt_ms=0))
        try:
            with mock.patch.object(network.time, 'monotonic', return_value=relay.started):
                relay.queue(0, 'c2s', record(0))
                relay.queue(0, 'c2s', record(1))
            last_due = relay.events[1][0]
            socket_mock = mock.Mock()
            socket_mock.sendto.side_effect = lambda raw, target: len(raw)
            with mock.patch.object(relay, 'back', [socket_mock]), mock.patch.object(network.time, 'monotonic',
                    side_effect=[relay.started + .09, relay.started + .21]):
                relay.forward_due(relay.started + .08)
            self.assertEqual(socket_mock.sendto.call_count, 2)
            self.assertEqual(relay.bins[0], {0: 1, 2: 1})
            self.assertEqual(relay.stats[0]['max_relay_lateness_us'], int((relay.started + .21 - last_due) * 1e6))
        finally:
            with relay:
                pass

    def test_common_interval_and_queue_observation_required_for_contention(self):
        def observe(arrivals):
            relay = network.Network([('127.0.0.1', 1)] * 2, [4] * 2,
                                    network.Conditions(mbps=.008, queue_bytes=8000))
            with relay:
                # Schedule physical departures in the future throughout the test.
                now = relay.started + 100
                for offset, flow in arrivals:
                    with mock.patch.object(network.time, 'monotonic', return_value=now + offset):
                        relay.queue(flow, 'c2s', record(0))
            return relay.summary()
        separate = observe([(0, 0), (.1, 0), (.2, 1), (.3, 1)])
        self.assertGreater(separate['links']['c2s']['mixed_flow_data_admissions'], 0)
        self.assertEqual(separate['common_data_active_overlap_seconds'], 0)
        self.assertFalse(separate['contention_exercised'])
        shared = observe([(0, 0), (.1, 1), (.2, 0), (.3, 1)])
        self.assertAlmostEqual(shared['common_data_active_overlap_seconds'], .1)
        self.assertTrue(shared['contention_exercised'])

    def test_partial_readiness_line_deadline_and_timeout_diagnostics(self):
        with TemporaryDirectory() as tmp:
            child = network.Endpoint([sys.executable, '-c',
                "import sys,time; print('Listening on 127.', end='', flush=True); print('detail', file=sys.stderr, flush=True); time.sleep(30)"],
                Path(tmp), os.environ, Path(tmp) / 'usage', .9)
            try:
                started = time.monotonic()
                with self.assertRaisesRegex(TimeoutError, 'readiness'):
                    network.ready(child.proc, .6, child.prefix)
                self.assertLess(time.monotonic() - started, 2)
                result = child.finish()
            finally:
                network.terminate(child.proc)
            self.assertEqual(result['stdout'], 'Listening on 127.')
            self.assertEqual(result['stderr'], 'detail\n')
            self.assertIsNone(result['exit'])
            self.assertLess(result['monitor_exit'], 0)
            self.assertTrue(result['resource_measurement_unavailable'])
            self.assertIn('deadline expired', result['resource_measurement_reason'])

    def test_reaped_monitor_group_still_stops_endpoint_and_drains_output(self):
        program = """import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', 0))
print('endpoint diagnostic', file=sys.stderr, flush=True)
print(f'Listening on 127.0.0.1:{s.getsockname()[1]}', flush=True)
time.sleep(3)
print('exited naturally', flush=True)
"""
        with TemporaryDirectory() as tmp:
            child = network.Endpoint([sys.executable, '-c', program], Path(tmp), os.environ, Path(tmp) / 'usage', 1.)
            try:
                addr = network.ready(child.proc, 1., child.prefix)
                child.proc.terminate()  # Only the monitor dies. The endpoint owns the port and both pipes.
                self.assertEqual(child.proc.wait(timeout=1), -signal.SIGTERM)
                child.deadline = time.monotonic() + .35
                started = time.monotonic()
                result = child.finish()
                self.assertLess(time.monotonic() - started, 1.25)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as verifier:
                    verifier.bind(addr)
            finally:
                network.terminate(child.proc)
        self.assertEqual(result['stdout'], f'Listening on 127.0.0.1:{addr[1]}\n')
        self.assertEqual(result['stderr'], 'endpoint diagnostic\n')
        self.assertEqual(result['monitor_exit'], -signal.SIGTERM)
        self.assertIsNone(result['exit'])
        self.assertTrue(result['termination_reason'])
        self.assertEqual(result['resource_measurement_reason'], result['termination_reason'])

    @unittest.skipUnless(sys.platform.startswith('linux') and Path('/proc/self/fd').is_dir(), 'requires Linux procfs')
    def test_final_drain_returns_partial_streams_if_an_external_writer_holds_the_pipes(self):
        program = """import sys, time
print('partial stderr', file=sys.stderr, flush=True)
print('Listening on 127.0.0.1:12345', flush=True)
print('partial stdout', flush=True)
time.sleep(5)
"""
        with TemporaryDirectory() as tmp:
            child = network.Endpoint([sys.executable, '-c', program], Path(tmp), os.environ, Path(tmp) / 'usage', 2.)
            try:
                network.ready(child.proc, 1., child.prefix)
                fds = Path('/proc') / str(child.proc.pid) / 'fd'
                with (fds / '1').open('wb') as writer, (fds / '2').open('wb') as err_writer:
                    # Keep copies of our own monitor's writers open. The timer
                    # also bounds this regression test on a broken collector.
                    release = threading.Timer(3., lambda: (writer.close(), err_writer.close()))
                    release.start()
                    try:
                        child.deadline = time.monotonic() + .1
                        started = time.monotonic()
                        result = child.finish()
                        self.assertLess(time.monotonic() - started, 2.)
                    finally:
                        release.cancel()
                        release.join()
            finally:
                network.terminate(child.proc)
        self.assertEqual(result['stdout'], 'Listening on 127.0.0.1:12345\npartial stdout\n')
        self.assertEqual(result['stderr'], 'partial stderr\n')
        self.assertIn('pipe drain deadline expired', result['termination_reason'])

    def test_real_provenance_timeout_stderr_bytes_survive_matrix_checkpoints(self):
        with self.assertRaises(subprocess.TimeoutExpired) as raised:
            subprocess.run([sys.executable, '-c',
                "import os,time; os.write(2, b'git diagnostic: ' + bytes([255])); time.sleep(5)"],
                timeout=.3, text=True, capture_output=True)
        self.assertEqual(raised.exception.stderr, b'git diagnostic: \xff')
        real_run = subprocess.run
        def timeout_only_git(args, **kwargs):
            if args[0] == 'git':
                raise raised.exception
            return real_run(args, **kwargs)
        with TemporaryDirectory() as tmp:
            output = Path(tmp) / 'run.json'
            def run(*args):
                current = json.loads(output.read_text())['trials'][-1]
                self.assertEqual(current['state'], 'running')
                self.assertIn('git diagnostic: \ufffd', current['git_unavailable_reason'])
                return {'passed': True}
            with mock.patch.object(sys, 'argv', ['benchmark', '--repeat', '2', '--directions', 'python-to-rust',
                    '--binary', sys.executable, '--json', str(output)]), \
                 mock.patch.object(network.subprocess, 'run', side_effect=timeout_only_git), \
                 mock.patch.object(network, 'run_trial', side_effect=run):
                self.assertEqual(network.main(), 0)
            trials = json.loads(output.read_text())['trials']
            self.assertEqual([trial['state'] for trial in trials], ['finished', 'finished'])
            self.assertTrue(all(trial['passed'] for trial in trials))

    def test_failed_child_setup_preserves_real_exit_and_outputs(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'quantum_leap.py').write_text("import sys; print('partial setup'); print('key error', file=sys.stderr); sys.exit(23)")
            result = network.run_trial(root, root / 'missing', 'v4', 'python-to-rust', network.Conditions(), 1, 1, 1, 0)
        self.assertFalse(result['passed'])
        self.assertEqual(result['setup'][0]['exit'], 23)
        self.assertEqual(result['setup'][0]['stdout'], 'partial setup\n')
        self.assertEqual(result['setup'][0]['stderr'], 'key error\n')
        self.assertIn('keygen server', result['error'])
        self.assertIsNone(result['goodput_mbps'][0])
        self.assertEqual(result['flows'][0]['verified_logical_bytes'], 0)

    def test_relay_exception_keeps_cause_and_partial_measurements(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            relay = network.Network([('127.0.0.1', 1)], [2], network.Conditions())
            with self.assertRaisesRegex(RuntimeError, 'retransmitted ciphertext changed'):
                with relay:
                    sender.sendto(record(0), relay.addresses[0])
                    sender.sendto(record(0)[:-1] + b'X', relay.addresses[0])
                    self.assertTrue(relay.stop.wait(2))
        summary = relay.summary()
        self.assertEqual(summary['flows'][0]['c2s_packets'], 2)
        self.assertEqual(summary['flows'][0]['unique_data'], 1)
        self.assertFalse(summary['relay_link_accounting_eligible'])

    def test_goodput_requires_verified_flow_and_intended_wire_version(self):
        def trial():
            result = network.trial_record('v4', 'python-to-rust', network.Conditions(loss=.001), 1, 2, 0)
            result.update(sha256='abc', modeled_loss_attribution_eligible=True, contention_exercised=True)
            for tx, rx, flow in zip(result['senders'], result['receivers'], result['flows']):
                tx.update(exit=0, stdout='Received authenticated receipt. SHA-256 abc\n', endpoint_elapsed_seconds=1.)
                rx.update(exit=0, stdout='Accepted message. SHA-256 abc\n', sha256='abc', published_bytes=1)
                flow.update(unique_data=1, forwarded_unique_data=1, protocol_datagrams={'s2c': {'v4': 1}, 'c2s': {'v4': 1}})
            return result
        failed = trial()
        failed['receivers'][0].update(exit=1, sha256=None)
        network.assess(failed, [1, 1])
        self.assertFalse(failed['passed'])
        self.assertFalse(failed['flows'][0]['completed'])
        self.assertEqual(failed['flows'][0]['verified_logical_bytes'], 0)
        self.assertIsNone(failed['goodput_mbps'][0])
        self.assertGreater(failed['goodput_mbps'][1], 0)
        self.assertIsNone(failed['completion_goodput_jain_index'])
        mislabeled = trial()
        mislabeled['version'] = 'v3'
        network.assess(mislabeled, [1, 1])
        self.assertFalse(mislabeled['passed'])
        self.assertFalse(mislabeled['flows'][0]['expected_protocol_observed'])
        self.assertEqual(mislabeled['goodput_mbps'], [None, None])
        verified = trial()
        network.assess(verified, [1, 1])
        self.assertTrue(verified['passed'])
        self.assertEqual(verified['completion_goodput_jain_index'], 1.)

    def test_sdist_provenance_hashes_and_missing_git_fallback(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'quantum_leap').mkdir()
            endpoint = root / 'quantum_leap/cli.py'
            endpoint.write_bytes(b'first')
            binary = root / 'binary'
            binary.write_bytes(b'measured executable')
            state = network.provenance(root, binary)
            self.assertIsNone(state['source_commit'])
            self.assertTrue(state['git_unavailable_reason'])
            self.assertIsNone(state['dirty_source'])
            self.assertEqual(state['binary_sha256'], hashlib.sha256(binary.read_bytes()).hexdigest())
            first = state['source_files_sha256']['quantum_leap/cli.py']
            endpoint.write_bytes(b'second')
            self.assertNotEqual(network.provenance(root, binary)['source_files_sha256']['quantum_leap/cli.py'], first)

    def test_checkpoints_keep_running_attempt_and_previous_finished_trials(self):
        with TemporaryDirectory() as tmp:
            output = Path(tmp) / 'run.json'
            seen = []
            def run(*args):
                trials = json.loads(output.read_text())['trials']
                seen.append([trial['state'] for trial in trials])
                if len(trials) == 1:
                    raise RuntimeError('simulated trial error')
                return {'passed': True}
            with mock.patch.object(sys, 'argv', ['benchmark', '--repeat', '2', '--directions', 'python-to-rust',
                    '--binary', sys.executable, '--json', str(output)]), mock.patch.object(network, 'run_trial', side_effect=run):
                self.assertEqual(network.main(), 1)
            self.assertEqual(seen, [['running'], ['finished', 'running']])
            previous = output.read_bytes()
            trials = json.loads(previous)['trials']
            self.assertIn('simulated trial error', trials[0]['error'])
            self.assertTrue(trials[1]['passed'])
            with self.assertRaises(TypeError):
                network.checkpoint(output, {'unserializable': object()})
            self.assertEqual(previous, output.read_bytes())


if __name__ == '__main__':
    unittest.main()
