# SPDX-License-Identifier: CPAL-1.0
# Copyright (c) 2026 Blaine Bouvier. See LICENSE and NOTICE.
"""QLF7 lifecycle, durability, direction, and allocation boundary regressions."""
import os
import struct
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from quantum_leap import file_transfer as ft, file_v7 as f, session
if __package__:
    from . import test_file_v7 as fixtures
else:
    import test_file_v7 as fixtures


class FileV7AdversarialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.FileV7Tests.setUpClass()

    def setUp(self):
        self.fixture = fixtures.FileV7Tests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def sender(self, source):
        controls, outgoing = [], []
        connection = SimpleNamespace(stats={"queued_bytes": 0}, write_stream=lambda *args: outgoing.append(args))
        link = SimpleNamespace(connection=connection, control=lambda *args: controls.append(args))
        state = f._SourceState(source.manifest)
        return f._Sender(link, source, state), controls, outgoing

    def demand(self, request, index, have=0, digest=bytes(32)):
        return 1, f.DEMAND, struct.pack(">QQB7s32s", request, index, have, bytes(7), digest)

    def mutate_source(self, source, data):
        with self.fixture.input.open("r+b") as output:
            output.write(data)
        # A rapid same-size write need not advance filesystem timestamps.
        # These fixtures specifically exercise an observable metadata change.
        info = self.fixture.input.stat()
        os.utime(self.fixture.input, ns=(info.st_atime_ns, source.stamp[3] + 2_000_000_000))
        self.assertNotEqual(ft._stamp(self.fixture.input.stat()), source.stamp)

    def test_prepared_source_and_seal_reject_mutation(self):
        source = self.fixture.source(b"unchanged" * 10000)
        source.block(0)
        self.mutate_source(source, b"changed")
        with self.assertRaisesRegex(OSError, "changed"):
            source.block(0)
        with self.assertRaisesRegex(OSError, "changed"):
            source.seal()

    def test_mutation_during_demand_cannot_authorize_retained_bytes(self):
        source = self.fixture.source(b"original" * 10000)
        original, changed = os.pread, []
        def read(fd, length, offset):
            result = original(fd, length, offset)
            if fd == source.fd and not changed:
                changed.append(True)
                self.mutate_source(source, b"mutated")
            return result
        with patch.object(os, "pread", read), self.assertRaisesRegex(OSError, "changed"):
            source.block(0)
        self.assertFalse(f._has(source._seen, 0))

    def test_final_seal_rejects_mutation_hidden_by_unchanged_metadata(self):
        payload = b"original" * 10000
        source = self.fixture.source(payload)
        original_read, original_stat = os.pread, os.fstat
        snapshot, changed = original_stat(source.fd), []
        def read(fd, length, offset):
            result = original_read(fd, length, offset)
            if fd == source.fd and not changed:
                changed.append(True)
                self.mutate_source(source, b"mutated")
            return result
        def stat(fd):
            return snapshot if fd == source.fd else original_stat(fd)
        # Model unchanged/coalesced metadata while mutating the real payload.
        # The returned block is exactly the buffer that was read and hashed;
        # it cannot authorize sealing the subsequently changed source.
        with patch.object(os, "pread", read), patch.object(os, "fstat", stat):
            data, digest = source.block(0)
            self.assertTrue(changed)
            self.assertEqual(data, payload[:source.manifest.block_size])
            self.assertEqual(digest, f.chunk_hash(data))
            self.assertTrue(f._has(source._seen, 0))
            self.assertNotEqual(self.fixture.input.read_bytes(), payload)
            with self.assertRaisesRegex(ValueError, "descriptor changed"):
                source.seal()

    def test_sealing_rechecks_previously_emitted_descriptors(self):
        source = self.fixture.source(b"stable payload")
        source.block(0)
        source._descriptors[0] ^= 1
        with self.assertRaisesRegex(ValueError, "descriptor changed"):
            source.seal()

    def test_source_requires_exact_live_demand_and_durable_completion(self):
        source = self.fixture.source(bytes(range(251)) * 1400)
        sender, controls, outgoing = self.sender(source)
        end = source.budget.phase()
        sender.handle(self.demand(1, 4), end)
        with self.assertRaisesRegex(ValueError, "premature"):
            sender.handle((1, f.VERIFIED, struct.pack(">QQ", 1, 4)), end)
        sender.produce()
        sender.handle((1, f.VERIFIED, struct.pack(">QQ", 1, 4)), end)
        self.assertEqual(sender.state.offset, 0)
        with self.assertRaises(ValueError):
            sender.handle((1, f.VERIFIED, struct.pack(">QQ", 1, 4)), end)
        with self.assertRaises(ValueError):
            sender.handle(self.demand(2, 4), end)
        with self.assertRaisesRegex(ValueError, "complete coverage"):
            sender.handle((1, f.SEAL_REQUEST, b""), end)

    def test_four_demand_limit_and_duplicate_request_ids_are_terminal(self):
        source = self.fixture.source(b"A" * (6 * f.MIN_BLOCK))
        sender, _, _ = self.sender(source)
        end = source.budget.phase()
        for index in range(4):
            sender.handle(self.demand(index + 1, index), end)
        with self.assertRaisesRegex(ValueError, "window exceeded"):
            sender.handle(self.demand(5, 4), end)
        with self.assertRaises(ValueError):
            sender.handle(self.demand(4, 5), end)
        with self.assertRaises(ValueError):
            sender.handle((1, f.ROTATE, b""), end)
        with self.assertRaises(ValueError):
            sender.handle((1, f.CLOSE_READER, b""), end)

    def test_false_have_requires_zero_digest_and_literal_disables_elision(self):
        source = self.fixture.source(b"exact retained literal", literal_only=True)
        sender, _, _ = self.sender(source)
        end = source.budget.phase()
        digest = f.chunk_hash(b"exact retained literal")
        with self.assertRaises(ValueError):
            sender.handle(self.demand(1, 0, 0, digest), end)
        sender.handle(self.demand(1, 0, 1, digest), end)
        self.assertFalse(sender.pending[1].reused)
        sender.produce()
        sender.handle((1, f.VERIFIED, struct.pack(">QQ", 1, 0)), end)
        self.assertEqual(sender.state.encoded, source.manifest.size)
        self.assertEqual(sender.state.resumed, 0)

    def test_wrong_direction_rejects_before_allocating_data_body(self):
        events = iter([SimpleNamespace(kind="StreamData", stream=3, data=struct.pack(">I", f.MAX_BLOCK + 65))])
        connection = SimpleNamespace(open_stream=iter((1, 3)).__next__, poll=lambda end: next(events))
        # open_stream receives the explicit priority.
        opened = iter((1, 3))
        connection.open_stream = lambda priority: next(opened)
        link = f._Link(connection, sending=True)
        with self.assertRaisesRegex(ValueError, "stream data"):
            link.poll(time.monotonic() + 1)
        self.assertEqual(link.framers[3].buffer, b"")
        self.assertIsNone(link.framers[3].length)

    def test_bounded_framing_rejects_large_and_unsolicited_before_payload(self):
        for maximum, length in ((1024, 1025), (f.MAX_BLOCK + 65, f.MAX_BLOCK + 66), (1024, 0)):
            framer = f._Framer(maximum)
            with self.assertRaises(ValueError):
                framer.feed(struct.pack(">I", length))
            self.assertEqual(len(framer.buffer), 0)
        manifest = f.Manifest(bytes(16), 3, bytes(32))
        reader = object.__new__(f.VerifiedReader)
        reader.store = SimpleNamespace(manifest=manifest)
        reader._pending = {1: (0, None)}
        framer = f._Framer(f.MAX_BLOCK + 65, minimum=65, header_size=65, validate=reader._validate_data_header)
        descriptor = f._BLOCK.pack(1, 0, 0, 3, 0, bytes(3), f.chunk_hash(b"abc"))
        with self.assertRaisesRegex(ValueError, "descriptor"):
            framer.feed(struct.pack(">I", f.MAX_BLOCK + 65) + bytes([f.BLOCK]) + descriptor + b"x" * 1000)
        self.assertEqual(len(framer.buffer), 65)
        reader._pending.clear()
        framer = f._Framer(68, minimum=65, header_size=65, validate=reader._validate_data_header)
        with self.assertRaisesRegex(ValueError, "unsolicited"):
            framer.feed(f._frame(f.BLOCK, descriptor + b"abc"))
        self.assertEqual(len(framer.buffer), 65)

    def test_reused_reply_needs_exact_retained_buffer_and_reserved_zeroes(self):
        manifest = f.Manifest(bytes(16), 3, bytes(32))
        reader = object.__new__(f.VerifiedReader)
        reader.store = SimpleNamespace(manifest=manifest)
        digest = f.chunk_hash(b"abc")
        reader._pending = {1: (0, None)}
        header = bytes([f.BLOCK]) + f._BLOCK.pack(1, 0, 0, 3, 1, bytes(3), digest)
        with self.assertRaisesRegex(ValueError, "retained"):
            reader._validate_data_header(header, 65)
        reader._pending[1] = (0, (digest, b"abc"))
        reader._validate_data_header(header, 65)
        bad = bytes([f.BLOCK]) + f._BLOCK.pack(1, 0, 0, 3, 1, b"\0\1\0", digest)
        with self.assertRaises(ValueError):
            reader._validate_data_header(bad, 65)

    def test_hint_durability_failure_taints_without_verified_progress(self):
        source = self.fixture.source(b"durability barriers")
        store = self.fixture.store(source.manifest)
        store.bind(source.manifest)
        data, digest = source.block(0)
        original, syncs = os.fsync, []
        def fsync(fd):
            syncs.append(fd)
            if fd == store._hints_fd:
                raise OSError("injected hint fsync failure")
            return original(fd)
        with patch.object(os, "fsync", fsync), self.assertRaisesRegex(OSError, "injected"):
            store.accept_block(0, data, digest, len(data))
        self.assertEqual(syncs[:2], [store._stage_fd, store._hints_fd])
        self.assertEqual(store.offset, 0)
        self.assertEqual(store.verified_blocks, 0)
        with self.assertRaisesRegex(OSError, "reopen"):
            store.hint(0)
        store.close()
        reopened = self.fixture.store(source.manifest)
        self.assertEqual(reopened.verified_blocks, 0)
        self.assertEqual(reopened.resumed_bytes, 0)

    def test_direct_store_ingestion_accounts_for_the_exact_literal_length(self):
        source = self.fixture.source(b"all literal bytes count")
        store = self.fixture.store(source.manifest)
        store.bind(source.manifest)
        data, digest = source.block(0)
        for encoded in (0, 1, len(data) - 1):
            with self.subTest(encoded=encoded), self.assertRaisesRegex(ValueError, "payload count"):
                store.accept_block(0, data, digest, encoded)
        store.accept_block(0, data, digest)
        store.seal(*source.seal())
        receipt = store.publish()
        self.assertEqual(receipt.encoded_size, len(data))
        self.assertEqual(receipt.resumed_bytes, 0)

    def test_store_rechecks_named_lock_identity(self):
        source = self.fixture.source(b"lock binding")
        store = self.fixture.store(source.manifest)
        store.bind(source.manifest)
        lock = self.fixture.state / "lock"
        lock.unlink()
        lock.touch(mode=0o600)
        with self.assertRaisesRegex(ValueError, "lock inode"):
            store.hint(0)

    def test_extra_stage_hardlink_is_rejected_before_use(self):
        source = self.fixture.source(b"only exact publication link is allowed")
        store = self.fixture.store(source.manifest)
        store.bind(source.manifest)
        os.link(self.fixture.state / "qlf7.stage", self.fixture.root / "unrelated-link")
        with self.assertRaisesRegex((ValueError, OSError), "link count|changed outside"):
            store.hint(0)

    def test_hashing_and_durable_accept_respect_the_original_phase_deadline(self):
        source = self.fixture.source(b"deadline belongs to the whole phase")
        expired = time.monotonic() - 1
        with patch.object(os, "pread", side_effect=AssertionError("read after deadline")):
            with self.assertRaises(TimeoutError):
                source.block(0, end=expired)
        data, digest = source.block(0)
        store = self.fixture.store(source.manifest)
        store.bind(source.manifest)
        with patch.object(os, "pwrite", side_effect=AssertionError("write after deadline")):
            with self.assertRaises(TimeoutError):
                store.accept_block(0, data, digest, end=expired)
        self.assertEqual(store.offset, 0)

    def test_postpublication_network_failure_reports_uncertainty_and_keeps_bytes(self):
        data = b"durable publication survives acknowledgement failure"
        source = self.fixture.source(data)
        original = f._finish_link
        def fail_receiver_close(link, end, *, initiate=False, linger=False):
            result = original(link, end, initiate=initiate, linger=linger)
            if not initiate and self.fixture.output.exists():
                raise OSError("injected receiver close failure")
            return result
        with patch.object(f, "_finish_link", fail_receiver_close):
            with self.assertRaisesRegex(ft.FileReceiveError, "publication durable; remote confirmation uncertain"):
                self.fixture.exchange(source)
        self.assertEqual(self.fixture.output.read_bytes(), data)
        self.assertEqual(f.decode_seal((self.fixture.state / "qlf7.seal").read_bytes()).phase, f.COMMITTED)

    def test_unmarked_recovery_accepts_only_private_empty_stage_and_hints(self):
        state = self.fixture.state
        state.mkdir(mode=0o700)
        for name in ("qlf7.stage", "qlf7.hints"):
            (state / name).touch(mode=0o600)
        source = self.fixture.source(b"recovered initial private state")
        store = self.fixture.store(source.manifest)
        store.bind(source.manifest)
        self.assertTrue((state / "qlf7.marker").exists())
        store.close()
        # A different unmarked directory cannot adopt a nonempty abandoned file.
        other = self.fixture.root / "unsafe-state"
        other.mkdir(mode=0o700)
        (other / "qlf7.stage").write_bytes(b"unexpected")
        (other / "qlf7.stage").chmod(0o600)
        with self.assertRaisesRegex(ValueError, "empty"):
            f.Store(self.fixture.root / "other-output", other,
                    self.fixture.receiver, self.fixture.sender.public_key())

    @unittest.skipUnless(hasattr(os, "fork"), "interrupted-rename regression requires POSIX fork")
    def test_process_death_before_committed_rename_recovers_visible_sealed_file(self):
        data = b"process death must not strand a correctly sealed publication"
        source = self.fixture.source(data)
        store = self.fixture.store(source.manifest)
        self.fixture.fill(store, source)
        store.seal(*source.seal())
        store.close()
        child = os.fork()
        if child == 0:
            try:
                original = os.replace
                def interrupt_commit(src, dst, *args, **kwargs):
                    if dst == b"qlf7.seal":
                        # Real process death deliberately skips _replace's
                        # finally cleanup, after writing+fsyncing its temp.
                        os._exit(73)
                    return original(src, dst, *args, **kwargs)
                with f.Store(self.fixture.output, self.fixture.state, self.fixture.receiver,
                             self.fixture.sender.public_key(), expected_manifest=source.manifest) as reopened:
                    with patch.object(os, "replace", interrupt_commit):
                        reopened.publish()
            except BaseException:
                os._exit(74)
            os._exit(75)
        _, status = os.waitpid(child, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 73)
        self.assertEqual(self.fixture.output.read_bytes(), data)
        canonical = (self.fixture.state / "qlf7.seal").read_bytes()
        self.assertEqual(f.decode_seal(canonical).phase, f.SEALED)
        orphans = [path for path in self.fixture.state.iterdir() if path.name.startswith("qlf7.seal.new-")]
        self.assertEqual(len(orphans), 1, "process death did not leave the intended orphan metadata")
        reopened = self.fixture.store(source.manifest)
        self.assertFalse(orphans[0].exists())
        self.assertEqual((self.fixture.state / "qlf7.seal").read_bytes(), canonical)
        receipt = reopened.publish()
        self.assertTrue(reopened.committed)
        self.assertEqual(receipt.resumed_bytes, len(data))
        self.assertEqual(receipt.encoded_size, 0)

    def test_both_languages_orphan_temp_shapes_are_removed_without_adoption(self):
        source = self.fixture.source(b"canonical marker remains authoritative")
        store = self.fixture.store(source.manifest)
        store.bind(source.manifest)
        store.close()
        marker = (self.fixture.state / "qlf7.marker").read_bytes()
        names = ("qlf7.marker.new-" + "1" * 32, "qlf7.seal.new-" + "2" * 32, "qlf7.new-" + "3" * 32)
        for name, size in zip(names, (512, 160, 512)):
            path = self.fixture.state / name
            path.write_bytes(b"x" * size)
            path.chmod(0o600)
        original, synced = os.fsync, []
        def fsync(fd):
            info = os.fstat(fd)
            synced.append((info.st_dev, info.st_ino))
            return original(fd)
        with patch.object(os, "fsync", fsync):
            reopened = self.fixture.store(source.manifest)
        self.assertEqual(reopened.manifest, source.manifest)
        self.assertFalse(reopened.committed)
        self.assertIsNone(reopened._seal)
        self.assertEqual((self.fixture.state / "qlf7.marker").read_bytes(), marker)
        self.assertTrue(all(not (self.fixture.state / name).exists() for name in names))
        info = self.fixture.state.stat()
        self.assertIn((info.st_dev, info.st_ino), synced, "orphan cleanup was not directory-synced")

    def test_rust_initial_marker_temp_hardlink_recovers_exact_canonical_inode(self):
        source = self.fixture.source(b"initial marker link window")
        store = self.fixture.store(source.manifest)
        store.bind(source.manifest)
        store.close()
        marker = self.fixture.state / "qlf7.marker"
        before = marker.stat()
        orphan = self.fixture.state / ("qlf7.new-" + "4" * 32)
        os.link(marker, orphan)
        self.assertEqual(marker.stat().st_nlink, 2)
        reopened = self.fixture.store(source.manifest)
        self.assertEqual(reopened.manifest, source.manifest)
        self.assertFalse(orphan.exists())
        self.assertEqual((marker.stat().st_dev, marker.stat().st_ino), (before.st_dev, before.st_ino))
        self.assertEqual(marker.stat().st_nlink, 1)

    def test_invalid_orphan_metadata_fails_before_removing_any_candidate(self):
        source = self.fixture.source(b"orphan security boundary")
        cases = ("short-suffix", "uppercase-suffix", "foreign-prefix", "oversize-marker", "oversize-seal",
                 "oversize-rust", "symlink", "foreign-hardlink", "public-mode", "directory", "fifo",
                 "python-marker-hardlink", "progressed-marker-hardlink", "sealed-marker-hardlink")
        for case in cases:
            with self.subTest(case=case):
                state, output = self.fixture.root / (case + "-state"), self.fixture.root / (case + "-output")
                with f.Store(output, state, self.fixture.receiver, self.fixture.sender.public_key(),
                             expected_manifest=source.manifest) as store:
                    store.bind(source.manifest)
                    if case in ("progressed-marker-hardlink", "sealed-marker-hardlink"):
                        data, digest = source.block(0)
                        store.accept_block(0, data, digest)
                    if case == "sealed-marker-hardlink":
                        store.seal(*source.seal())
                marker = (state / "qlf7.marker").read_bytes()
                valid = state / ("qlf7.marker.new-" + "a" * 32)
                valid.touch(mode=0o600)
                name = "qlf7.new-" + "b" * 32
                if case == "short-suffix":
                    name = "qlf7.new-" + "b" * 31
                elif case == "uppercase-suffix":
                    name = "qlf7.new-" + "B" * 32
                elif case == "foreign-prefix":
                    name = "qlf7.stage.new-" + "b" * 32
                elif case in ("oversize-marker", "python-marker-hardlink"):
                    name = "qlf7.marker.new-" + "b" * 32
                elif case == "oversize-seal":
                    name = "qlf7.seal.new-" + "b" * 32
                invalid = state / name
                if case == "symlink":
                    invalid.symlink_to(self.fixture.input)
                elif case == "foreign-hardlink":
                    outside = self.fixture.root / "foreign-temp-inode"
                    outside.write_bytes(bytes(512))
                    outside.chmod(0o600)
                    os.link(outside, invalid)
                elif case in ("python-marker-hardlink", "progressed-marker-hardlink", "sealed-marker-hardlink"):
                    os.link(state / "qlf7.marker", invalid)
                elif case == "directory":
                    invalid.mkdir(mode=0o700)
                elif case == "fifo":
                    os.mkfifo(invalid, 0o600)
                else:
                    size = 161 if case == "oversize-seal" else 513 if case.startswith("oversize-") else 0
                    invalid.write_bytes(bytes(size))
                    invalid.chmod(0o644 if case == "public-mode" else 0o600)
                with self.assertRaises((ValueError, OSError)):
                    f.Store(output, state, self.fixture.receiver, self.fixture.sender.public_key(),
                            expected_manifest=source.manifest)
                self.assertTrue(valid.exists(), "validation failure removed an earlier candidate")
                self.assertTrue(os.path.lexists(invalid))
                self.assertEqual((state / "qlf7.marker").read_bytes(), marker)

    def test_orphan_metadata_count_is_bounded_before_cleanup(self):
        source = self.fixture.source(b"bounded orphan namespace")
        for count in (64, 65):
            with self.subTest(count=count):
                state, output = self.fixture.root / f"temps-{count}", self.fixture.root / f"output-{count}"
                with f.Store(output, state, self.fixture.receiver, self.fixture.sender.public_key(),
                             expected_manifest=source.manifest) as store:
                    store.bind(source.manifest)
                paths = [state / f"qlf7.new-{index:032x}" for index in range(count)]
                for path in paths:
                    path.touch(mode=0o600)
                if count == 65:
                    with self.assertRaisesRegex(ValueError, "count exceeds"):
                        f.Store(output, state, self.fixture.receiver, self.fixture.sender.public_key(),
                                expected_manifest=source.manifest)
                    self.assertTrue(all(path.exists() for path in paths))
                else:
                    with f.Store(output, state, self.fixture.receiver, self.fixture.sender.public_key(),
                                 expected_manifest=source.manifest) as reopened:
                        self.assertEqual(reopened.manifest, source.manifest)
                    self.assertTrue(all(not path.exists() for path in paths))

    def test_symlink_hardlink_and_foreign_destination_cannot_be_adopted(self):
        source = self.fixture.source(b"no replacement")
        store = self.fixture.store(source.manifest)
        self.fixture.fill(store, source)
        store.seal(*source.seal())
        self.fixture.output.write_bytes(b"existing foreign data")
        with self.assertRaises(FileExistsError):
            store.publish()
        self.assertEqual(self.fixture.output.read_bytes(), b"existing foreign data")
        store.close()
        self.fixture.output.unlink()
        stage = self.fixture.state / "qlf7.stage"
        stage.rename(self.fixture.state / "real-stage")
        stage.symlink_to("real-stage")
        # Unrelated name or symlink both fail closed, without reading its target.
        with self.assertRaises((ValueError, OSError)):
            self.fixture.store(source.manifest)

    def test_wrong_manifest_and_receiver_pin_fail_before_cache_use(self):
        source = self.fixture.source(b"authorized generation")
        store = self.fixture.store(source.manifest)
        store.bind(source.manifest)
        with self.assertRaisesRegex(ValueError, "authorized"):
            store.bind(f.Manifest(source.manifest.operation_id, source.manifest.size, b"x" * 32))
        store.close()
        with self.assertRaises(ValueError):
            f.Store(self.fixture.output, self.fixture.state, self.fixture.sender,
                    self.fixture.receiver.public_key(), expected_manifest=source.manifest)

    def test_complete_does_not_return_a_stale_cached_seal(self):
        source = self.fixture.source(b"checked again after complete")
        def read(reader):
            reader.complete()
            with (self.fixture.state / "qlf7.stage").open("r+b") as output:
                output.write(b"changed")
            with self.assertRaises(ft.FileReceiveError):
                reader.complete()
            return b"rejected"
        with self.assertRaises(ft.FileTransferError):
            self.fixture.exchange(source, read)
        self.assertFalse(self.fixture.output.exists())

    def test_literal_mode_counts_retransmitted_cached_payload(self):
        source = self.fixture.source(b"cached literal" * 1000, literal_only=True)
        self.fixture.exchange(source)
        sent, received = self.fixture.exchange(source)
        self.assertEqual(sent, received)
        self.assertEqual(sent.encoded_size, source.manifest.size)
        self.assertEqual(sent.resumed_bytes, 0)

    def test_bulk_sender_cannot_treat_partial_close_as_a_receipt(self):
        source = self.fixture.source(b"tail" * 10000)
        with self.assertRaisesRegex(ft.FileTransferError, "without-publication"):
            self.fixture.exchange(source, lambda reader: reader.read_at(39999, 1), bulk_source=True)
        self.assertFalse(self.fixture.output.exists())

    def test_validated_partial_close_survives_final_transport_ack_failure(self):
        source = self.fixture.source(b"prefix" * 16384 + b"tail")
        offset = source.manifest.size - 4
        original_handle, original_poll = f._Sender.handle, session.Connection.poll
        original_phase = source.budget.phase
        validated, failures, accepted, phase_attempts = [], [], [], []
        inject_transport = inject_phase = False
        def handle(sender, event, end):
            result = original_handle(sender, event, end)
            if isinstance(result, (f.FileReceipt, f.PartialOutcome)):
                if isinstance(result, f.PartialOutcome):
                    self.assertEqual(event, (1, f.CLOSE_READER, b""))
                else:
                    self.assertEqual(event[0:2], (1, f.RECEIPT))
                self.assertFalse(sender.pending)
                validated.append(sender.link.connection)
                accepted.append(type(result))
            return result
        def poll(connection, end):
            event = original_poll(connection, end)
            if inject_transport and any(connection is known for known in validated) and event is not None and event.kind == "Closed":
                # Fail only the source's final transport retirement after an
                # actual UDP exchange and the authenticated drained close.
                failures.append(connection)
                raise TimeoutError("injected final QLS6 close acknowledgement failure")
            return event
        def phase():
            if inject_phase and accepted:
                phase_attempts.append(True)
                raise TimeoutError("overall deadline expired after authenticated application outcome")
            return original_phase()
        for fault in ("transport-ack", "phase-refresh"):
            inject_transport, inject_phase = fault == "transport-ack", fault == "phase-refresh"
            for bulk in (False, True):
                accepted.clear()
                with self.subTest(bulk=bulk, fault=fault), patch.object(f._Sender, "handle", handle), \
                        patch.object(session.Connection, "poll", poll), patch.object(source.budget, "phase", phase):
                    if bulk:
                        with self.assertRaisesRegex(ft.FileTransferError, "reader-closed-without-publication"):
                            self.fixture.exchange(source, lambda reader: reader.read_at(offset, 4), bulk_source=True)
                    else:
                        outcome, data = self.fixture.exchange(source, lambda reader: reader.read_at(offset, 4))
                        self.assertIsInstance(outcome, f.PartialOutcome)
                        self.assertEqual(data, b"tail")
                        self.assertEqual(outcome.verified_blocks, 1)
                        self.assertFalse(outcome.completed)
                    self.assertEqual(accepted, [f.PartialOutcome])
                    self.assertEqual(phase_attempts, [], "terminal outcome refreshed a phase after acceptance")
        self.assertEqual(len(failures), 2, "final transport acknowledgement failure was not exercised")
        self.assertFalse(self.fixture.output.exists())
        reopened = self.fixture.store(source.manifest)
        start = (offset // f.MIN_BLOCK) * f.MIN_BLOCK
        expected = self.fixture.input.read_bytes()[start:]
        self.assertEqual(reopened.hint(offset // f.MIN_BLOCK), (f.chunk_hash(expected), expected))
        self.assertEqual(reopened.offset, 0)
        reopened.close()
        # The same ordering boundary must also preserve a complete durable
        # receipt when the overall budget expires immediately after receipt.
        self.fixture.output = self.fixture.root / "receipt-output"
        self.fixture.state = self.fixture.root / "receipt-state"
        inject_transport, inject_phase = False, True
        accepted.clear()
        with self.subTest(receipt=True, fault="phase-refresh"), patch.object(f._Sender, "handle", handle), \
                patch.object(source.budget, "phase", phase):
            sent, received = self.fixture.exchange(source, bulk_source=True)
            self.assertIsInstance(sent, f.FileReceipt)
            self.assertEqual(sent, received)
            self.assertEqual(accepted, [f.FileReceipt])
            self.assertEqual(phase_attempts, [], "durable receipt refreshed a phase after acceptance")

    def test_source_receipt_must_match_observed_literal_and_reused_counters(self):
        source = self.fixture.source(b"receipt")
        sender, _, _ = self.sender(source)
        end = source.budget.phase()
        sender.handle(self.demand(1, 0), end)
        sender.produce()
        sender.handle((1, f.VERIFIED, struct.pack(">QQ", 1, 0)), end)
        sender.handle((1, f.SEAL_REQUEST, b""), end)
        digest, seal = sender.state.final
        forged = f._RECEIPT.pack(source.manifest.operation_id, digest, seal, source.manifest.size,
                                 source.manifest.count, source.manifest.size, 0)
        with self.assertRaisesRegex(ValueError, "source facts"):
            sender.handle((1, f.RECEIPT, forged), end)


if __name__ == "__main__":
    unittest.main()
