# SPDX-License-Identifier: CPAL-1.0
"""Linux queue boundary tests, without changing the running host's firewall."""
from collections import deque
import json
import socket
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from quantum_leap import firewall_queue as q


def attr(kind, value):
    length = 4 + len(value)
    return struct.pack("=HH", length, kind) + value + b"\0" * (-length % 4)


def message(kind, payload, seq=0, flags=0):
    return struct.pack("=IHHII", 16 + len(payload), kind, flags, seq, 0) + payload


def packet(raw=b"\x45" + b"\0" * 19, *, hook=2, family=socket.AF_INET,
           cap_len=None, packet_id=123, extra=b"", queue=4040):
    attributes = attr(1, struct.pack("!IHB", packet_id, 0x0800 if family == 2 else 0x86dd, hook))
    attributes += attr(10, raw)
    if cap_len is not None:
        attributes += attr(13, struct.pack("!I", cap_len))
    return message(3 << 8, struct.pack("!BBH", family, 0, queue) + attributes + extra)


class FakeSocket:
    def __init__(self):
        self.sent = []
        self.incoming = deque()
        self.closed = False
        self.error = None

    def bind(self, addr):
        self.bound = addr

    def setsockopt(self, *args):
        pass

    def settimeout(self, value):
        self.timeout = value

    def getsockname(self):
        return (12345, 0)

    def sendto(self, value, destination):
        self.sent.append(value)
        length, kind, flags, seq, _ = struct.unpack_from("=IHHII", value)
        if flags & 4:
            self.incoming.append((message(2, struct.pack("=i", 0) + value[:16], seq), [], 0, (0, 0)))
        return len(value)

    def recvmsg(self, size):
        if self.error is not None:
            raise self.error
        if self.incoming:
            return self.incoming.popleft()
        raise socket.timeout

    def close(self):
        self.closed = True


class Engine:
    def __init__(self, accepted=True):
        self.accepted = accepted
        self.calls = []
        self.error = None

    def evaluate_ip(self, raw, **kwargs):
        self.calls.append((raw, kwargs))
        if self.error:
            raise self.error
        return SimpleNamespace(accepted=self.accepted, reason="test-rule", rule="test")


class QueueAdapter(unittest.TestCase):
    def open_queue(self, engine=None):
        sock = FakeSocket()
        owner = q.NFQueue(engine or Engine())
        with patch.object(q.socket, "socket", return_value=sock):
            owner.open()
        self.addCleanup(owner.close)
        return owner, sock

    def verdicts(self, sock):
        verdicts = []
        for raw in sock.sent:
            if struct.unpack_from("=H", raw, 4)[0] == (3 << 8) | 1:
                attributes = q._attributes(raw[20:])
                verdicts.append(struct.unpack("!II", attributes[2]))
        return verdicts

    def test_kernel_configuration_explicitly_disables_fail_open_and_gso(self):
        owner, sock = self.open_queue()
        self.assertEqual(sock.bound, (0, 0))
        config = q._attributes(sock.sent[1][20:])
        self.assertEqual(struct.unpack("!IB", config[2]), (65535, 2))
        self.assertEqual(struct.unpack("!I", config[3]), (1024,))
        self.assertEqual(struct.unpack("!I", config[4]), (5,))
        self.assertEqual(struct.unpack("!I", config[5]), (0,))

    def test_ql_engine_controls_accept_and_drop_and_gets_hook(self):
        for accepted, verdict in ((True, 1), (False, 0)):
            engine = Engine(accepted)
            owner, sock = self.open_queue(engine)
            sock.incoming.append((packet(hook=1), [], 0, (0, 0)))
            owner.run(stop=lambda: bool(engine.calls))
            self.assertEqual(self.verdicts(sock), [(verdict, 123)])
            self.assertEqual(engine.calls[0][1]["hook"], "input")
            self.assertTrue(sock.closed)

    def test_kernel_final_payload_and_message_need_no_trailing_padding(self):
        # nfqnl_build_packet_message appends the final NFQA_PAYLOAD through
        # skb_zerocopy, without NLA_ALIGN/NLMSG_ALIGN padding after its bytes.
        for remainder in range(4):
            with self.subTest(remainder=remainder):
                raw = b"\x45" + b"\0" * (19 + remainder)
                attributes = attr(1, struct.pack("!IHB", 123, 0x0800, 1))
                attributes += struct.pack("=HH", 4 + len(raw), 10) + raw
                incoming = message(q.NFQ_PACKET, struct.pack("!BBH", socket.AF_INET, 0, 4040) + attributes)
                engine = Engine()
                owner, sock = self.open_queue(engine)
                sock.incoming.append((incoming, [], 0, (0, 0)))
                owner.run(stop=lambda: bool(engine.calls))
                self.assertEqual(engine.calls[0][0], raw)
                self.assertEqual(self.verdicts(sock), [(1, 123)])

    def test_batched_messages_keep_alignment_between_entries(self):
        first = message(q.NL_ERROR, b"abc")
        final = message(q.NFQ_PACKET, b"final")
        records = tuple(q._messages(first + b"\0" * (-len(first) % 4) + final))
        self.assertEqual([record[3] for record in records], [b"abc", b"final"])
        with self.assertRaises(ValueError):
            tuple(q._messages(first + final))

    def test_final_unpadded_attribute_preserves_prior_alignment(self):
        final = struct.pack("=HH", 7, 10) + b"abc"
        self.assertEqual(q._attributes(attr(1, b"first") + final), {1: b"first", 10: b"abc"})
        with self.assertRaises(ValueError):
            q._attributes(struct.pack("=HH", 9, 1) + b"first" + final)

    def test_missing_payload_and_partial_trailing_padding_remain_invalid(self):
        record = message(q.NFQ_PACKET, b"a")
        attribute = struct.pack("=HH", 5, 10) + b"a"
        for raw in (record[:-1], record + b"\0", record + b"\0\0"):
            with self.assertRaises(ValueError):
                tuple(q._messages(raw))
        for raw in (attribute[:-1], attribute + b"\0", attribute + b"\0\0"):
            with self.assertRaises(ValueError):
                q._attributes(raw)

    def test_engine_exception_cannot_turn_into_accept(self):
        engine = Engine()
        engine.error = RuntimeError("engine bug")
        owner, sock = self.open_queue(engine)
        sock.incoming.append((packet(), [], 0, (0, 0)))
        owner.run(stop=lambda: bool(engine.calls))
        self.assertEqual(self.verdicts(sock), [(0, 123)])
        self.assertEqual(owner.snapshot()["adapter_errors"], 1)

    def test_truncated_copy_and_gso_never_reach_policy(self):
        for bad in (packet(cap_len=80), packet(extra=attr(14, struct.pack("!I", 2)))):
            engine = Engine()
            owner, sock = self.open_queue(engine)
            sock.incoming.append((bad, [], 0, (0, 0)))
            owner.run(stop=lambda: bool(self.verdicts(sock)))
            self.assertFalse(engine.calls)
            self.assertEqual(self.verdicts(sock), [(0, 123)])

    def test_unsupported_hook_and_wrong_family_are_dropped(self):
        for bad in (packet(hook=0), packet(family=socket.AF_INET6)):
            engine = Engine()
            owner, sock = self.open_queue(engine)
            sock.incoming.append((bad, [], 0, (0, 0)))
            owner.run(stop=lambda: bool(self.verdicts(sock)))
            self.assertFalse(engine.calls)
            self.assertEqual(self.verdicts(sock), [(0, 123)])

    def test_interface_indices_resolve_to_engine_names(self):
        engine = Engine()
        owner, sock = self.open_queue(engine)
        body = packet(extra=attr(5, struct.pack("!I", 8)) + attr(6, struct.pack("!I", 9)))
        sock.incoming.append((body, [], 0, (0, 0)))
        with patch.object(q.socket, "if_indextoname", side_effect=lambda n: f"eth{n}"):
            owner.run(stop=lambda: bool(engine.calls))
        self.assertEqual(engine.calls[0][1], {"hook": "forward", "in_interface": "eth8", "out_interface": "eth9", "checksum_offload": False})

    def test_only_kernel_checksum_not_ready_flag_can_defer_checksum_validation(self):
        for flags, offload in ((0, False), (1, True), (4, False)):
            engine = Engine()
            owner, sock = self.open_queue(engine)
            sock.incoming.append((packet(extra=attr(14, struct.pack("!I", flags))), [], 0, (0, 0)))
            owner.run(stop=lambda: bool(engine.calls))
            self.assertIs(engine.calls[0][1]["checksum_offload"], offload)

    def test_netlink_truncation_untrusted_sender_and_corrupt_metadata_stop_closed(self):
        bad_inputs = [(packet(), [], socket.MSG_TRUNC, (0, 0)),
                      (packet(), [], 0, (123, 0)),
                      (packet(extra=b"\x01\0\x03\0"), [], 0, (0, 0)),
                      (packet(queue=4444), [], 0, (0, 0))]
        for incoming in bad_inputs:
            owner, sock = self.open_queue()
            sock.incoming.append(incoming)
            with self.assertRaises((OSError, ValueError)):
                owner.run()
            self.assertTrue(sock.closed)
            self.assertFalse(self.verdicts(sock))

    def test_duplicate_attribute_is_rejected(self):
        with self.assertRaises(ValueError):
            q._attributes(attr(1, b"a") + attr(1, b"b"))

    def test_report_callback_receives_no_payload_and_cannot_change_verdict(self):
        reports = []
        owner, sock = self.open_queue()
        owner.on_verdict = lambda decision, info: reports.append((decision, info))
        sock.incoming.append((packet(), [], 0, (0, 0)))
        owner.run(stop=lambda: bool(reports))
        self.assertEqual(reports[0][0], {"accepted": True, "reason": "test-rule", "rule": "test"})
        self.assertNotIn("payload", reports[0][1])
        self.assertEqual(reports[0][1]["bytes"], 20)

    def test_failed_configuration_closes_socket(self):
        sock = FakeSocket()
        sock.error = PermissionError("not permitted")
        owner = q.NFQueue(Engine())
        with patch.object(q.socket, "socket", return_value=sock):
            with self.assertRaises(PermissionError):
                owner.open()
        self.assertTrue(sock.closed)


class QueueHooks(unittest.TestCase):
    def test_hooks_only_deliver_packets_to_ql(self):
        script = q.render_hooks(4040, ("input", "forward", "output"))
        self.assertTrue(script.startswith("create table inet qlfw"))
        self.assertEqual(script.count("queue num 4040"), 3)
        self.assertNotIn("bypass", script)
        self.assertNotIn("flush", script)
        self.assertNotIn("ct state", script)
        self.assertIn(q.OWNER_COMMENT, script)

    def test_hook_validation_rejects_command_injection_and_ambiguous_values(self):
        for args in ((True,), (-1,), (65536,), (4040, ("prerouting",)),
                     (4040, ("input", "input")), (4040, ())):
            with self.assertRaises(ValueError):
                q.render_hooks(*args)
        with self.assertRaises(ValueError):
            q.render_hooks(4040, ("input",), ("eth0\"; flush ruleset; #",))

    def test_install_checks_then_applies_exact_atomic_program_without_shell(self):
        calls = []
        def runner(argv, **kwargs):
            calls.append((argv, kwargs))
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        with patch.object(q.subprocess, "run", side_effect=runner):
            q.install_hooks(4041, ("forward",), nft="/test/nft")
        self.assertEqual([c[0] for c in calls], [["/test/nft", "--check", "-f", "-"], ["/test/nft", "-f", "-"]])
        self.assertEqual(calls[0][1]["input"], calls[1][1]["input"])
        self.assertNotIn("shell", calls[0][1])

    def test_install_failure_never_runs_apply(self):
        with patch.object(q.subprocess, "run", return_value=SimpleNamespace(returncode=1, stdout="", stderr="table exists")) as run:
            with self.assertRaises(OSError):
                q.install_hooks()
        self.assertEqual(run.call_count, 1)

    def test_remove_verifies_exact_owned_table(self):
        for comment, allowed in ((q.OWNER_COMMENT, True), ("another application", False), (None, False)):
            value = {"nftables": [{"table": {"family": "inet", "name": "qlfw", "comment": comment}}]}
            results = [SimpleNamespace(returncode=0, stdout=json.dumps(value), stderr=""),
                       SimpleNamespace(returncode=0, stdout="", stderr="")]
            with patch.object(q.subprocess, "run", side_effect=results) as run:
                if allowed:
                    q.remove_hooks()
                    self.assertEqual(run.call_args_list[-1].args[0], ["nft", "delete", "table", "inet", "qlfw"])
                else:
                    with self.assertRaises(PermissionError):
                        q.remove_hooks()
                    self.assertEqual(run.call_count, 1)


if __name__ == "__main__":
    unittest.main()
