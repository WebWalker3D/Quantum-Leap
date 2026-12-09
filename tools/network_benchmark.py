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

"""Finite-FIFO UDP experiment for QLP3/QLP4/QLP5, preserving physical datagrams.

This user-space relay is an experiment, not a router or WAN performance claim.
Queues account for serialization independently of propagation. Multiple flows
share each directional queue. All trials, including failures, are recorded.
"""
from __future__ import annotations

import argparse
from collections import Counter, deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, asdict
import hashlib
import heapq
import json
import math
import os
from pathlib import Path
import platform
import random
import selectors
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time


@dataclass(frozen=True)
class Conditions:
    mbps: float = 10.0
    rtt_ms: float = 100.0
    queue_bytes: int = 125000
    jitter_ms: float = 0.0
    loss: float = 0.0
    reverse_loss: float = 0.0
    mtu_after: int = 0
    mtu_payload: int = 600
    seed: int = 20261209


class Link:
    """One shared FIFO measured in bytes through serialization completion."""
    def __init__(self, conditions, direction):
        self.config, self.direction = conditions, direction
        self.pending = deque()
        self.queued = 0
        self.queued_data = Counter()
        self.first_mixed_admission = None
        self.last_departure = 0.0
        self.rng = random.Random(conditions.seed + (0 if direction == 'c2s' else 1))
        self.stats = Counter()

    def enqueue(self, now, cost, data_flow=None):
        while self.pending and self.pending[0][0] <= now:
            _, expired, owner = self.pending.popleft()
            self.queued -= expired
            if owner is not None:
                self.queued_data[owner] -= expired
        self.stats['offered_packets'] += 1
        self.stats['offered_ip_bytes'] += cost
        competing_bytes = 0
        if data_flow is not None:
            competing_bytes = sum(self.queued_data.values()) - self.queued_data[data_flow]
            if competing_bytes:
                self.stats['arrivals_with_other_flow_data_queued'] += 1
        if self.queued + cost > self.config.queue_bytes:
            self.stats['queue_drop_packets'] += 1
            self.stats['queue_drop_ip_bytes'] += cost
            return None
        departure = max(now, self.last_departure) + 8 * cost / (self.config.mbps * 1e6)
        self.last_departure = departure
        self.pending.append((departure, cost, data_flow))
        if data_flow is not None:
            self.queued_data[data_flow] += cost
            if competing_bytes:
                self.stats['mixed_flow_data_admissions'] += 1
                if self.first_mixed_admission is None:
                    self.first_mixed_admission = now
        self.queued += cost
        self.stats['peak_queue_bytes'] = max(self.stats['peak_queue_bytes'], self.queued)
        self.stats['serialized_packets'] += 1
        self.stats['serialized_ip_bytes'] += cost
        probability = self.config.loss if self.direction == 'c2s' else self.config.reverse_loss
        if self.rng.random() < probability:
            self.stats['random_drop_packets'] += 1
            self.stats['random_drop_ip_bytes'] += cost
            return None
        jitter = self.rng.uniform(-self.config.jitter_ms, self.config.jitter_ms) / 1000
        propagation = max(0., self.config.rtt_ms / 2000 + jitter)
        return departure + propagation


def records(raw):
    if len(raw) < 23 or raw[:6] not in (b'QLP3\x03\x01', b'QLP4\x04\x01', b'QLP5\x05\x01'):
        return []
    if raw[6] == 6 and len(raw) >= 47:
        return [(raw[7:23], int.from_bytes(raw[23:31], 'big'), raw)]
    if raw[:7] not in (b'QLP4\x04\x01\x07', b'QLP5\x05\x01\x07') or len(raw) < 24 or raw[23] != 2:
        return []
    result, cursor = [], 24
    for _ in range(2):
        if cursor + 2 > len(raw):
            return []
        size = int.from_bytes(raw[cursor:cursor + 2], 'big')
        cursor += 2
        child = raw[cursor:cursor + size]
        cursor += size
        if not 47 <= size <= 472 or len(child) != size or child[:7] != raw[:6] + b'\x06' or child[7:23] != raw[7:23]:
            return []
        result.extend(records(child))
    if cursor != len(raw) or len(result) != 2 or result[0][1] >= result[1][1]:
        return []
    return result


def kernel_ingress(owned):
    """Look up only the owned, still-open IPv4 UDP socket inodes at shutdown."""
    result = []
    by_inode = {}
    for index, direction, sock in owned:
        row = {'flow': index, 'direction': direction,
               'receive_buffer_bytes': sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
               'kernel_drop_packets': None, 'unread_queue_memory_bytes': None,
               'observation': 'owned inode absent from final /proc/self/net/udp snapshot'}
        result.append(row)
        by_inode[str(os.fstat(sock.fileno()).st_ino).encode()] = row
    try:
        with open('/proc/self/net/udp', 'rb') as table:
            next(table)
            for line in table:
                fields = line.split()
                if len(fields) < 10 or fields[9] not in by_inode:
                    continue
                row = by_inode[fields[9]]
                row['kernel_drop_packets'] = int(fields[12])
                row['unread_queue_memory_bytes'] = int(fields[4].split(b':')[1], 16)
                row['observation'] = 'final owned socket inode before close'
    except (OSError, ValueError, IndexError, StopIteration) as exc:
        for row in result:
            row.update(kernel_drop_packets=None, unread_queue_memory_bytes=None,
                       observation=f'kernel counters unavailable: {exc}')
    return result


class Network:
    def __init__(self, destinations, counts, conditions):
        self.links = {direction: Link(conditions, direction) for direction in ('c2s', 's2c')}
        self.config, self.destinations, self.counts = conditions, destinations, counts
        self.front, self.back, self.clients = [], [], [None] * len(destinations)
        self.ingress = []
        try:
            for _ in destinations:
                for sockets in (self.front, self.back):
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    sockets.append(sock)
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
                    sock.bind(('127.0.0.1', 0))
                    sock.setblocking(False)
        except BaseException:
            for sock in self.front + self.back:
                sock.close()
            raise
        self.addresses = [sock.getsockname() for sock in self.front]
        self.events, self.serial, self.error = [], 0, None
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.stats = [Counter() for _ in destinations]
        self.protocol = [{d: Counter() for d in self.links} for _ in destinations]
        self.images = [dict() for _ in destinations]
        self.transmissions = [Counter() for _ in destinations]
        self.forwarded = [set() for _ in destinations]
        self.dropped_cells = [set() for _ in destinations]
        self.standalone_repairs = [set() for _ in destinations]
        self.forwarded_repairs = [set() for _ in destinations]
        self.activity = [[None, None] for _ in destinations]
        self.bins = [Counter() for _ in destinations]
        self.started = time.monotonic()
        self.cpu_start = time.process_time()
        self.cpu_end = None

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join(2)
        owned = [(i, direction, sock) for direction, sockets in (('c2s', self.front), ('s2c', self.back))
                 for i, sock in enumerate(sockets)]
        try:
            self.ingress = kernel_ingress(owned)
        finally:
            for _, _, sock in owned:
                sock.close()
            self.cpu_end = time.process_time()
        if self.thread.is_alive():
            raise RuntimeError('relay thread did not stop')
        if self.error:
            raise RuntimeError(f'relay failed: {type(self.error).__name__}: {self.error}') from self.error

    def queue(self, index, direction, raw):
        now = time.monotonic()
        self.stats[index][direction + '_packets'] += 1
        self.stats[index][direction + '_qlp_bytes'] += len(raw)
        self.stats[index][direction + '_ip_bytes'] += len(raw) + 28
        prefix = raw[:6]
        version = {b'QLP3\x03\x01': 'v3', b'QLP4\x04\x01': 'v4', b'QLP5\x05\x01': 'v5'}.get(prefix, 'unknown')
        self.protocol[index][direction][version if len(raw) >= 23 else 'unknown'] += 1
        images = records(raw)
        self.stats[index][direction + '_record_ciphertext_tag_bytes'] += sum(len(image) - 31 for _, _, image in images)
        data = [(sid, seq, image) for sid, seq, image in images if direction == 'c2s' and seq < self.counts[index]]
        if data:
            interval = self.activity[index]
            if interval[0] is None:
                interval[0] = now
            interval[1] = now
            self.stats[index]['data_datagrams'] += 1
            if raw[6] == 7:
                self.stats[index]['bundle_datagrams'] += 1
            for sid, seq, image in data:
                key = (sid, seq)
                digest = hashlib.sha256(image).digest()
                if key in self.images[index] and self.images[index][key] != digest:
                    raise RuntimeError('retransmitted ciphertext changed at the same sequence')
                self.images[index][key] = digest
                self.transmissions[index][key] += 1
                if raw[6] == 6 and key in self.dropped_cells[index]:
                    self.standalone_repairs[index].add(key)
        deliver = self.links[direction].enqueue(now, len(raw) + 28, index if data else None)
        if deliver is None:
            return
        if (data and self.config.mtu_after and self.stats[index]['data_datagrams'] > self.config.mtu_after
                and len(raw) > self.config.mtu_payload):
            self.stats[index]['large_payload_drops'] += 1
            self.links[direction].stats['mtu_drop_packets'] += 1
            self.links[direction].stats['mtu_drop_ip_bytes'] += len(raw) + 28
            if raw[6] == 7:
                self.dropped_cells[index].update((sid, seq) for sid, seq, _ in data)
            return
        self.serial += 1
        repair = bool(data and raw[6] == 6 and (data[0][0], data[0][1]) in self.dropped_cells[index])
        heapq.heappush(self.events, (deliver, self.serial, index, direction, raw, repair))

    def forward_due(self, now):
        # Bounded forwarding work leaves opportunities to read fresh input.
        for _ in range(64):
            if not self.events or self.events[0][0] > now:
                break
            due, _, index, direction, raw, repair = heapq.heappop(self.events)
            target = self.destinations[index] if direction == 'c2s' else self.clients[index]
            sock = self.back[index] if direction == 'c2s' else self.front[index]
            if target is None:
                self.stats[index]['unknown_target_drops'] += 1
                continue
            try:
                sent = sock.sendto(raw, target)
                if sent != len(raw):
                    raise RuntimeError('short relay send')
            except (ConnectionRefusedError, ConnectionResetError):
                self.stats[index]['closed_peer_drops'] += 1
                continue
            sent_at = time.monotonic()
            self.stats[index]['forwarded_' + direction + '_packets'] += 1
            self.stats[index]['forwarded_' + direction + '_ip_bytes'] += len(raw) + 28
            late_us = max(0, int((sent_at - due) * 1e6))
            self.stats[index]['max_relay_lateness_us'] = max(self.stats[index]['max_relay_lateness_us'], late_us)
            if direction == 'c2s':
                for sid, seq, _ in records(raw):
                    if repair:
                        self.forwarded_repairs[index].add((sid, seq))
                    if seq < self.counts[index] and (sid, seq) not in self.forwarded[index]:
                        self.forwarded[index].add((sid, seq))
                        self.bins[index][int((sent_at - self.started) * 10)] += 1

    def run(self):
        try:
            with selectors.DefaultSelector() as selector:
                for index, sock in enumerate(self.front):
                    selector.register(sock, selectors.EVENT_READ, (index, 'c2s'))
                for index, sock in enumerate(self.back):
                    selector.register(sock, selectors.EVENT_READ, (index, 's2c'))
                while not self.stop.is_set():
                    now = time.monotonic()
                    self.forward_due(now)
                    delay = min(.01, max(0., self.events[0][0] - time.monotonic())) if self.events else .01
                    for key, _ in selector.select(delay):
                        index, direction = key.data
                        for _ in range(16):
                            try:
                                raw, source = key.fileobj.recvfrom(65536)
                            except (BlockingIOError, ConnectionRefusedError, ConnectionResetError):
                                break
                            if direction == 'c2s':
                                if self.clients[index] is None:
                                    self.clients[index] = source
                                if source != self.clients[index]:
                                    continue
                            elif source != self.destinations[index]:
                                continue
                            self.queue(index, direction, raw)
        except BaseException as exc:
            self.error = exc
            self.stop.set()

    def summary(self):
        flows = []
        for i, tx in enumerate(self.transmissions):
            start, end = self.activity[i]
            matched = self.forwarded_repairs[i]
            byte_counts = {direction + '_' + field: self.stats[i][direction + '_' + field]
                           for direction in self.links
                           for field in ('packets', 'qlp_bytes', 'ip_bytes', 'record_ciphertext_tag_bytes')}
            flows.append({
                **self.stats[i], **byte_counts,
                'protocol_datagrams': {key: dict(value) for key, value in self.protocol[i].items()},
                'data_active_interval_seconds': [t - self.started if t is not None else None for t in (start, end)],
                'unique_data': len(tx), 'data_transmissions': sum(tx.values()),
                'data_retransmissions': sum(tx.values()) - len(tx),
                'forwarded_unique_data': len(self.forwarded[i]),
                'unique_cells_per_100ms': dict(sorted(self.bins[i].items())),
                'mtu_dropped_bundle_cells': len(self.dropped_cells[i]),
                'subsequent_standalone_repair_cells': len(self.standalone_repairs[i]),
                'forwarded_standalone_repair_cells': len(matched),
                'matched_mtu_repair_examples': [{'session': sid.hex(), 'sequence': seq}
                                                for sid, seq in sorted(matched)[:16]],
            })
        overlap = None
        mixed_in_overlap = False
        if len(flows) > 1 and all(start is not None for start, _ in self.activity):
            start = max(interval[0] for interval in self.activity)
            end = min(interval[1] for interval in self.activity)
            overlap = max(0., end - start)
            first_mixed = self.links['c2s'].first_mixed_admission
            mixed_in_overlap = bool(overlap and first_mixed is not None and start <= first_mixed <= end)
        links = {}
        for name, link in self.links.items():
            pending = [len(event[4]) + 28 for event in self.events if event[3] == name]
            links[name] = {**link.stats, 'scheduled_at_stop_packets': len(pending),
                           'scheduled_at_stop_ip_bytes': sum(pending)}
        ingress_complete = bool(self.ingress) and all(row['kernel_drop_packets'] == 0
            and row['unread_queue_memory_bytes'] == 0 for row in self.ingress)
        accounted = ingress_complete and self.error is None and not self.thread.is_alive()
        explained = accounted and all(not stats['closed_peer_drops'] and not stats['unknown_target_drops']
                                      for stats in self.stats)
        return {
            'links': links, 'flows': flows, 'relay_kernel_ingress': self.ingress,
            'relay_link_accounting_eligible': accounted, 'modeled_loss_attribution_eligible': explained,
            'harness_process_cpu_seconds': round((self.cpu_end or time.process_time()) - self.cpu_start, 6),
            'common_data_active_overlap_seconds': overlap,
            'mixed_queue_admission_in_common_interval': mixed_in_overlap,
            'contention_exercised': mixed_in_overlap,
            'observed_random_drops': {key: link.stats['random_drop_packets'] for key, link in self.links.items()},
            'random_loss_exercised': any(link.stats['random_drop_packets'] for link in self.links.values()),
        }


def ready(proc, timeout=15., prefix=None):
    deadline = time.monotonic() + timeout
    if prefix is None:
        prefix = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ)
        while b'\n' not in prefix:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise TimeoutError('receiver readiness timeout')
            chunk = os.read(proc.stdout.fileno(), 4096)
            if not chunk:
                raise RuntimeError('receiver exited before complete readiness line')
            prefix.extend(chunk)
            if len(prefix.split(b'\n', 1)[0]) > 4096:
                raise ValueError('receiver readiness line exceeds 4096 bytes')
    line = prefix.split(b'\n', 1)[0].decode(errors='replace').strip()
    if not line.startswith('Listening on '):
        raise RuntimeError('receiver failed readiness: ' + repr(line))
    port = int(line.rsplit(':', 1)[1])
    if not 0 < port <= 65535:
        raise ValueError('invalid receiver port')
    return ('127.0.0.1', port)


def metrics(path, why=None):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        return {'resource_measurement_unavailable': True,
                'resource_measurement_reason': why or f'monitor report unavailable: {exc}'}


def command(cmd, path):
    return [sys.executable, str(Path(__file__).resolve()), '--_measure-child', str(path), *cmd]


def measure_child(path, cmd):
    started = time.monotonic()
    try:
        proc = subprocess.Popen(cmd)
    except OSError as exc:
        Path(path).write_text(json.dumps({'endpoint_exit': None, 'resource_measurement_unavailable': True,
                                          'resource_measurement_reason': f'endpoint launch failed: {exc}'}))
        print(f'endpoint launch failed: {exc}', file=sys.stderr)
        return 127
    if sys.platform.startswith('linux') and hasattr(os, 'wait4'):
        while True:
            try:
                _, status, usage = os.wait4(proc.pid, 0)
                break
            except InterruptedError:
                continue
        code = os.waitstatus_to_exitcode(status)
        proc.returncode = code
        result = {'user_cpu_seconds': usage.ru_utime, 'system_cpu_seconds': usage.ru_stime,
                  'peak_rss_kib': usage.ru_maxrss}
    else:
        code = proc.wait()
        result = {'resource_measurement_unavailable': True,
                  'resource_measurement_reason': 'wait4 resource units measured on Linux only'}
    result.update(endpoint_exit=code, endpoint_elapsed_seconds=time.monotonic() - started)
    Path(path).write_text(json.dumps(result) + '\n')
    return code if code >= 0 else 128 - code


CLEANUP_SECONDS = .5


def terminate(proc):
    # start_new_session makes the monitor PID the owned process group ID.
    # Descendants can retain pipes after the group leader has been reaped.
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=CLEANUP_SECONDS)
    except subprocess.TimeoutExpired:
        pass


class Endpoint:
    def __init__(self, cmd, root, env, path, deadline_seconds):
        self.path = path
        self.prefix = bytearray()
        self.started = time.monotonic()
        self.deadline = self.started + deadline_seconds
        self.proc = subprocess.Popen(command(cmd, path), cwd=root, env=env, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, start_new_session=True)
        self.result = None
        self.abort_reason = None
        self.drain_deadline = None

    def stop(self, reason):
        if self.result is None and self.drain_deadline is None:
            self.abort_reason = reason
            self.drain_deadline = time.monotonic() + CLEANUP_SECONDS
            terminate(self.proc)

    def finish(self, abort=None):
        if self.result is not None:
            return self.result
        if abort:
            self.stop(abort)
        out, err = b'', b''
        while True:
            deadline = self.drain_deadline if self.drain_deadline is not None else self.deadline
            # Observe cancellation from the relay thread even if some other
            # pipe writer outlives the process group.
            remaining = max(0., deadline - time.monotonic())
            try:
                out, err = self.proc.communicate(timeout=min(.25, remaining))
                break
            except subprocess.TimeoutExpired as exc:
                # communicate() supplies cumulative bytes across retries.
                if exc.stdout is not None:
                    out = exc.stdout
                if exc.stderr is not None:
                    err = exc.stderr
                now = time.monotonic()
                if self.drain_deadline is not None:
                    if now < self.drain_deadline:
                        continue
                    self.proc.stdout.close()
                    self.proc.stderr.close()
                    self.proc.poll()
                    self.abort_reason += '; pipe drain deadline expired, output may be partial'
                    break
                if now >= self.deadline:
                    self.stop('harness deadline expired; process group signaled')
                elif self.proc.poll() is not None and self.proc.returncode < 0:
                    self.stop('monitor died while endpoint pipes remained open; process group signaled')
        if self.proc.returncode is not None and self.proc.returncode < 0 and self.abort_reason is None:
            self.stop('monitor died; process group signaled')
        elapsed = time.monotonic() - self.started
        usage = metrics(self.path, self.abort_reason)
        self.result = {
            'exit': usage.pop('endpoint_exit', None), 'monitor_exit': self.proc.returncode,
            'elapsed_seconds': elapsed, 'stdout': (self.prefix + out).decode(errors='replace'),
            'stderr': err.decode(errors='replace'), 'termination_reason': self.abort_reason, **usage,
        }
        return self.result


def empty_endpoint():
    return {'exit': None, 'monitor_exit': None, 'elapsed_seconds': None, 'stdout': '', 'stderr': '',
            'resource_measurement_unavailable': True, 'resource_measurement_reason': 'endpoint not started'}


def trial_record(version, direction, conditions, size, count, repeat):
    return {
        'version': version, 'direction': direction, 'repeat': repeat, 'size': size, 'flow_count': count,
        'conditions': asdict(conditions), 'passed': False, 'errors': [], 'setup': [],
        'senders': [empty_endpoint() for _ in range(count)], 'receivers': [empty_endpoint() for _ in range(count)],
        'flows': [{'completed': False, 'verified_logical_bytes': 0, 'goodput_mbps': None} for _ in range(count)],
        'goodput_mbps': [None] * count, 'completion_goodput_jain_index': None,
        'elapsed_seconds': None, 'links': {}, 'relay_kernel_ingress': [], 'relay_link_accounting_eligible': False,
        'modeled_loss_attribution_eligible': False, 'random_loss_exercised': None,
        'observed_random_drops': None, 'contention_exercised': None,
    }


def assess(result, counts):
    expected_hash = result.get('sha256')
    failures = []
    for i, (tx, rx, flow, count) in enumerate(zip(result['senders'], result['receivers'], result['flows'], counts)):
        receipts = [line for line in tx['stdout'].splitlines() if line.startswith('Received authenticated receipt.')]
        accepts = [line for line in rx['stdout'].splitlines() if line.startswith('Accepted message.')]
        complete = bool(expected_hash and tx['exit'] == rx['exit'] == 0
                        and rx.get('sha256') == expected_hash and rx.get('published_bytes') == result['size']
                        and receipts == [f'Received authenticated receipt. SHA-256 {expected_hash}']
                        and accepts == [f'Accepted message. SHA-256 {expected_hash}'])
        versions = flow.get('protocol_datagrams', {})
        version_ok = all(set(versions.get(direction, {})) == {result['version']} for direction in ('c2s', 's2c'))
        elapsed = tx.get('endpoint_elapsed_seconds')
        rate = 8 * result['size'] / elapsed / 1e6 if complete and version_ok and elapsed else None
        flow.update(completed=complete, verified_logical_bytes=result['size'] if complete else 0,
                    expected_protocol_observed=version_ok, goodput_mbps=rate, goodput_elapsed_seconds=elapsed)
        result['goodput_mbps'][i] = rate
        checks = {'verified_delivery': complete, 'expected_protocol': version_ok,
                  'unique_data_observed_and_forwarded': flow.get('unique_data') == flow.get('forwarded_unique_data') == count}
        if result['conditions']['mtu_after']:
            checks['mtu_dropped_cells_repaired_standalone'] = (flow.get('mtu_dropped_bundle_cells', 0) > 0
                and flow['mtu_dropped_bundle_cells'] == flow['forwarded_standalone_repair_cells'])
        failures.extend(f'flow {i}: {key}' for key, status in checks.items() if not status)
    values = result['goodput_mbps']
    result['completion_goodput_jain_index'] = None
    if len(values) > 1 and all(value is not None for value in values):
        result['completion_goodput_jain_index'] = sum(values)**2 / (len(values) * sum(x*x for x in values))
    if not result['modeled_loss_attribution_eligible']:
        failures.append('relay link accounting or loss attribution incomplete')
    if len(values) > 1 and not result['contention_exercised']:
        failures.append('no mixed queue admission during common DATA activity')
    result['failed_evidence_checks'] = failures
    result['passed'] = not failures and not result['errors']


def run_trial(root, binary, version, direction, conditions, size, flows, timeout, repeat):
    python, rust = [sys.executable, '-m', 'quantum_leap'], [str(binary)]
    rx_cmd, tx_cmd = (rust, python) if direction == 'python-to-rust' else (python, rust)
    env = os.environ.copy()
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    env['PYTHONPATH'] = str(root) + os.pathsep + env.get('PYTHONPATH', '')
    result = trial_record(version, direction, conditions, size, flows, repeat)
    counts = [max(1, math.ceil(size / (1100 if version == 'v3' else 400)))] * flows
    trial_start = time.monotonic()
    relay, transfer_start = None, None
    endpoints = []
    phase = 'fixture'
    with tempfile.TemporaryDirectory(prefix='ql-network-') as tmp:
        directory = Path(tmp)
        try:
            data = hashlib.shake_256(b'QLP benchmark public high entropy fixture').digest(size)
            result['sha256'] = hashlib.sha256(data).hexdigest()
            source = directory / 'input'
            source.write_bytes(data)
            del data
            keys = []
            for name in ('server', 'client'):
                phase = 'keygen ' + name
                seed, public = directory / (name + '.seed'), directory / (name + '.pub')
                keygen = Endpoint([*python, 'keygen', '--private', str(seed), '--public', str(public)],
                                  root, env, directory / (name + '.time'), 15)
                try:
                    setup = keygen.finish()
                finally:
                    if keygen.result is None:
                        terminate(keygen.proc)
                result['setup'].append({'phase': phase, **setup})
                if setup['exit'] != 0:
                    raise RuntimeError(f"keygen failed with exit {setup['exit']}")
                keys.append((str(seed), str(public)))
            destinations = []
            for i in range(flows):
                phase = f'receiver {i} launch'
                cmd = [*rx_cmd, 'receive', '--port', '0', '--identity', keys[0][0], '--peer', keys[1][1],
                       '--output', str(directory / f'output-{i}'), '--timeout', str(timeout)]
                rx = Endpoint(cmd, root, env, directory / f'rx-{i}.time', timeout + 8)
                endpoints.append(('receivers', i, rx))
                phase = f'receiver {i} readiness'
                destinations.append(ready(rx.proc, min(15., timeout + 8), rx.prefix))
            phase = 'relay'
            relay = Network(destinations, counts, conditions)
            with relay:
                transfer_start = time.monotonic()
                for i, address in enumerate(relay.addresses):
                    phase = f'sender {i} launch'
                    cmd = [*tx_cmd, 'send', '--host', address[0], '--port', str(address[1]),
                           '--identity', keys[1][0], '--peer', keys[0][1], '--input', str(source),
                           '--timeout', str(timeout)]
                    tx = Endpoint(cmd, root, env, directory / f'tx-{i}.time', timeout + 8)
                    endpoints.append(('senders', i, tx))
                phase = 'endpoint collection'
                with ThreadPoolExecutor(max_workers=len(endpoints)) as pool:
                    pending = {pool.submit(child.finish) for _, _, child in endpoints}
                    while pending:
                        done, pending = wait(pending, timeout=.1, return_when=FIRST_COMPLETED)
                        if relay.error:
                            for _, _, child in endpoints:
                                child.stop('relay failed; process group terminated')
                        for future in done:
                            future.result()
                phase = 'relay shutdown'
        except Exception as exc:
            result['errors'].append(f'{phase}: {type(exc).__name__}: {exc}')
        finally:
            for role, i, child in endpoints:
                result[role][i] = child.finish(abort='trial aborted during ' + phase)
                if child.result['termination_reason']:
                    result['errors'].append(f"{role}[{i}]: {child.result['termination_reason']}")
            for i, rx in enumerate(result['receivers']):
                try:
                    published = (directory / f'output-{i}').read_bytes()
                except FileNotFoundError:
                    rx.update(sha256=None, published_bytes=None)
                except OSError as exc:
                    result['errors'].append(f'receiver {i} output: {exc}')
                else:
                    rx.update(sha256=hashlib.sha256(published).hexdigest(), published_bytes=len(published))
            if relay is not None:
                result.update(relay.summary())
            if transfer_start is not None:
                result['elapsed_seconds'] = time.monotonic() - transfer_start
    assess(result, counts)
    result['trial_elapsed_seconds'] = time.monotonic() - trial_start
    if not result['passed']:
        result['error'] = ' | '.join([*result['errors'], *result['failed_evidence_checks']])
    return result



def file_digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def provenance(root, binary):
    state = {'source_commit': None, 'source_tree': None, 'dirty_source': None,
             'git_unavailable_reason': None, 'binary_sha256': None, 'source_files_sha256': {},
             'binary_build_source': 'unverified; executable and current source hashed independently'}
    try:
        def git(*args):
            return subprocess.run(['git', *args], cwd=root, text=True, capture_output=True, check=True,
                                  timeout=10).stdout.strip()
        if Path(git('rev-parse', '--show-toplevel')).resolve() != root.resolve():
            raise ValueError('source directory is not the root of its own Git checkout')
        state.update(source_commit=git('rev-parse', 'HEAD'), source_tree=git('rev-parse', 'HEAD^{tree}'),
                     dirty_source=bool(git('status', '--porcelain', '--untracked-files=normal')))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        diagnostic = getattr(exc, 'stderr', None) or str(exc)
        if isinstance(diagnostic, bytes):
            diagnostic = diagnostic.decode('utf-8', errors='replace')
        state['git_unavailable_reason'] = diagnostic.strip() or str(exc)
    try:
        files = [root / name for name in ('Cargo.toml', 'Cargo.lock', 'build.rs', 'pyproject.toml',
                                          'rust-toolchain.toml') if (root / name).is_file()]
        files.extend((root / 'quantum_leap').rglob('*.py'))
        files.extend((root / 'src').rglob('*.rs'))
        state['source_files_sha256'] = {str(path.relative_to(root)): file_digest(path) for path in sorted(files)}
        if not state['source_files_sha256']:
            state['source_hash_error'] = 'no matching endpoint sources found'
    except OSError as exc:
        state['source_hash_error'] = str(exc)
    try:
        state['binary_sha256'] = file_digest(binary)
    except OSError as exc:
        state['binary_hash_error'] = str(exc)
    return state


def checkpoint(path, results):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            json.dump(results, out, indent=2, allow_nan=False)
            out.write('\n')
            out.flush()
            os.fsync(out.fileno())
            out.close()
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=Path('target/release/quantum-leap'))
    parser.add_argument('--baseline-root', type=Path)
    parser.add_argument('--baseline-binary', type=Path)
    parser.add_argument('--baseline-version', choices=('v3', 'v4'), default='v4')
    parser.add_argument('--versions', nargs='+', choices=('v3', 'v4', 'v5'), default=['v5'])
    parser.add_argument('--directions', nargs='+', choices=('python-to-rust', 'rust-to-python'),
                        default=['python-to-rust', 'rust-to-python'])
    parser.add_argument('--scenarios', nargs='+', choices=('clean', 'loss', 'jitter', 'mtu', 'contention'), default=['clean'])
    parser.add_argument('--repeat', type=int, default=3)
    parser.add_argument('--size', type=int, default=8388608)
    parser.add_argument('--timeout', type=float, default=180.)
    parser.add_argument('--mbps', type=float, default=10.)
    parser.add_argument('--rtt-ms', type=float, default=100.)
    parser.add_argument('--queue-bytes', type=int, default=125000)
    parser.add_argument('--json', type=Path, required=True)
    args = parser.parse_args()
    if not 1 <= args.repeat <= 20 or not 0 < args.size <= 8388608:
        parser.error('repeat must be 1..20; size must be 1..8388608 for a comparable run')
    if not 0 < args.timeout <= 3600 or not math.isfinite(args.timeout):
        parser.error('timeout must be finite and 0..3600 seconds')
    if not 0 < args.mbps <= 10000 or not math.isfinite(args.mbps) or not 0 <= args.rtt_ms <= 10000 or not math.isfinite(args.rtt_ms):
        parser.error('invalid finite bandwidth or RTT')
    if not 1500 <= args.queue_bytes <= 64 * 1024 * 1024:
        parser.error('queue bytes must be 1500..67108864')
    if set(args.versions) - {'v5', args.baseline_version}:
        parser.error('select only v5 and the selected baseline-version')
    if args.baseline_version in args.versions and (args.baseline_root is None or args.baseline_binary is None):
        parser.error('baseline comparison requires baseline root and binary')
    if 'v3' in args.versions and 'mtu' in args.scenarios:
        parser.error('mtu recovery gate is V4-only; run separately')
    root = Path(__file__).resolve().parents[1]
    roots = {'v5': root, args.baseline_version: args.baseline_root.resolve() if args.baseline_root else None}
    binaries = {'v5': args.binary.resolve(), args.baseline_version: args.baseline_binary.resolve() if args.baseline_binary else None}
    results = {'schema_version': 2, 'environment': {
        'python': sys.version, 'platform': platform.platform(), 'machine': platform.machine(),
        'cpu_count': os.cpu_count(), 'harness_sha256': file_digest(Path(__file__).resolve()),
        'byte_accounting': 'observed physical UDP payload and IPv4/UDP bytes (28 bytes per datagram)',
        'cipher_accounting': 'each observed inner RECORD after its 31-byte clear header, including tag and repairs; encrypted handshake subfields excluded',
        'queue': 'per-direction shared FIFO; occupancy until serialization departure',
        'kernel_scope': 'final Linux owned relay socket drops and unread queue; endpoint socket loss unobserved',
        'timing': 'flow goodput uses sender process launch to exit in its monitor; includes startup and receipt',
        'cpu_scope': 'harness process CPU during relay lifetime includes all harness threads; endpoint wait4 is separate',
        'contention_scope': 'two in-protocol flows; first to last observed DATA intervals; completion Jain includes startup',
        'mtu_scope': 'after 20 observed physical DATA writes per flow, drop serialized DATA payloads over 600 bytes',
        'scope': 'userspace IPv4 loopback emulation; no WAN, security, or TCP/QUIC fairness measurement'},
        'trials': []}
    for repeat in range(args.repeat):
        for scenario in args.scenarios:
            conditions = Conditions(mbps=args.mbps, rtt_ms=args.rtt_ms, queue_bytes=args.queue_bytes,
                                    jitter_ms=5. if scenario == 'jitter' else 0.,
                                    loss=.001 if scenario == 'loss' else 0.,
                                    reverse_loss=.001 if scenario == 'loss' else 0.,
                                    mtu_after=20 if scenario == 'mtu' else 0, seed=20261209 + repeat * 100)
            # Alternate version order to reduce a fixed warmup/order advantage.
            versions = args.versions if repeat % 2 == 0 else list(reversed(args.versions))
            for direction in args.directions:
                for version in versions:
                    flows = 2 if scenario == 'contention' else 1
                    result = trial_record(version, direction, conditions, args.size, flows, repeat)
                    result.update(scenario=scenario, state='running', **provenance(roots[version], binaries[version]))
                    results['trials'].append(result)
                    checkpoint(args.json, results)
                    try:
                        result.update(run_trial(roots[version], binaries[version], version, direction, conditions,
                                                args.size, flows, args.timeout, repeat))
                    except Exception as exc:
                        result['error'] = f'trial: {type(exc).__name__}: {exc}'
                        result['errors'].append(result['error'])
                    result['state'] = 'finished'
                    checkpoint(args.json, results)
                    print(json.dumps({key: result.get(key) for key in ('version', 'direction', 'scenario', 'repeat', 'passed',
                          'elapsed_seconds', 'goodput_mbps', 'error')}), flush=True)
    return 0 if all(trial['passed'] for trial in results['trials']) else 1


if __name__ == '__main__':
    if len(sys.argv) > 3 and sys.argv[1] == '--_measure-child':
        raise SystemExit(measure_child(sys.argv[2], sys.argv[3:]))
    raise SystemExit(main())
