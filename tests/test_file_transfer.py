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


"""File durability, bounded parsing, resume and sender reconciliation tests."""
import copy
from hashlib import sha256
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from quantum_leap import file_transfer as f, objects, transport


class FileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sender = MLDSA65PrivateKey.from_seed_bytes(bytes(range(32)))
        cls.receiver = MLDSA65PrivateKey.from_seed_bytes(bytes(range(32, 64)))

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / "source"
        self.output = self.root / "output"
        self.state = self.root / "state"

    def prepared(self, data=b"model-file-payload", **options):
        self.source.write_bytes(data)
        result = f.prepare_source(self.source, self.sender, self.receiver.public_key(), **options)
        self.addCleanup(result.close)
        return result

    def store(self, **options):
        result = f.Store(self.output, self.state, self.receiver, self.sender.public_key(), **options)
        self.addCleanup(result.close)
        return result

    def apply(self, store, request):
        plan = store.prepare(request.encode())
        response = f.Response.decode(plan.response)
        self.assertIsNone(plan.commit())
        return response

    def begin(self, source, store):
        return self.apply(store, f.Request(source.manifest, f.BEGIN))

    def complete(self, source, store):
        self.begin(source, store)
        for offset in range(0, source.manifest.size, f.SEGMENT_SIZE):
            self.apply(store, source.segment(offset))
        return self.apply(store, f.Request(source.manifest, f.COMMIT, source.manifest.size))

    def test_independent_vectors_and_above_4gib_offsets(self):
        vector = Path(__file__).resolve().parents[1] / "docs/vectors/file5.txt"
        values = {k: bytes.fromhex(v) for k, v in (line.split("=", 1) for line in vector.read_text().splitlines()
                                                   if line and not line.startswith("#"))}
        for suffix in ("plain", "basis"):
            for name in ("status", "begin", "data", "commit"):
                raw = values[name + "_" + suffix]
                decoded = f.Request.decode(raw)
                self.assertGreater(decoded.manifest.size, 1 << 32)
                self.assertEqual(decoded.encode(), raw)
            for name in ("absent", "receiving", "committed", "conflict", "rejected"):
                raw = values[name + "_" + suffix]
                self.assertEqual(f.Response.decode(raw).encode(), raw)
        for phase in ("preparing", "receiving", "committed"):
            raw = values["checkpoint_" + phase]
            self.assertEqual(f._Checkpoint.decode(raw).encode(), raw)

    def test_plan_does_not_create_checkpoint_until_commit(self):
        src, store = self.prepared(), self.store()
        plan = store.prepare(f.Request(src.manifest, f.BEGIN).encode())
        self.assertFalse((self.state / "checkpoint").exists())
        self.assertFalse(self.output.exists())
        self.assertEqual(f.Response.decode(plan.response).offset, 0)
        plan.commit()
        self.assertEqual(len((self.state / "checkpoint").read_bytes()), 768)
        with self.assertRaises(RuntimeError):
            plan.commit()

    def test_configured_basis_cannot_be_silently_ignored(self):
        src = self.prepared()
        basis = self.root / "basis"
        basis.write_bytes(b"configured local basis")
        store = self.store(basis=basis)
        response = self.apply(store, f.Request(src.manifest, f.STATUS))
        self.assertEqual(response.state, f.REJECTED)
        self.assertFalse((self.state / "checkpoint").exists())
        self.assertFalse(self.output.exists())

    def test_complete_file_has_durable_committed_checkpoint(self):
        src, store = self.prepared(), self.store()
        result = self.complete(src, store)
        self.assertEqual(result.state, f.COMMITTED)
        self.assertEqual(self.output.read_bytes(), self.source.read_bytes())
        cp = f._Checkpoint.decode((self.state / "checkpoint").read_bytes())
        self.assertEqual((cp.phase, cp.offset, cp.prefix_digest), (f.COMMITTED, src.manifest.size, src.manifest.digest))
        self.assertEqual(os.stat(self.output).st_ino, os.stat(self.state / os.fsdecode(cp.stage_name)).st_ino)

    def test_empty_file(self):
        src, store = self.prepared(b""), self.store()
        result = self.complete(src, store)
        self.assertEqual(result.state, f.COMMITTED)
        self.assertEqual(self.output.read_bytes(), b"")

    def test_first_status_is_absent_and_quota_rejects(self):
        src = self.prepared()
        store = self.store(maximum=0)
        self.assertEqual(self.apply(store, f.Request(src.manifest, f.STATUS)).state, f.REJECTED)
        self.assertFalse((self.state / "checkpoint").exists())

    def test_existing_output_is_not_overwritten(self):
        src = self.prepared()
        self.output.write_bytes(b"unrelated")
        store = self.store()
        self.assertEqual(self.apply(store, f.Request(src.manifest, f.BEGIN)).state, f.CONFLICT)
        self.assertEqual(self.output.read_bytes(), b"unrelated")

    def test_committed_response_accepts_duplicate_request_of_any_kind(self):
        src, store = self.prepared(), self.store()
        self.complete(src, store)
        for req in (f.Request(src.manifest, f.STATUS), f.Request(src.manifest, f.BEGIN), src.segment(0)):
            self.assertEqual(self.apply(store, req).state, f.COMMITTED)

    def test_resume_requires_status_and_truncates_only_on_commit(self):
        src = self.prepared(bytes(f.SEGMENT_SIZE) + b"tail")
        store = self.store()
        self.begin(src, store)
        self.apply(store, src.segment(0))
        stage = self.state / os.fsdecode(store._cp.stage_name)
        store.close()
        with stage.open("ab") as handle:
            handle.write(b"junk")
        resumed = self.store()
        self.assertEqual(self.apply(resumed, src.segment(f.SEGMENT_SIZE)).state, f.REJECTED)
        plan = resumed.prepare(f.Request(src.manifest, f.STATUS).encode())
        self.assertEqual(stage.stat().st_size, f.SEGMENT_SIZE + 4)
        self.assertEqual(f.Response.decode(plan.response).offset, f.SEGMENT_SIZE)
        plan.commit()
        self.assertEqual(stage.stat().st_size, f.SEGMENT_SIZE)
        self.apply(resumed, src.segment(f.SEGMENT_SIZE))
        self.apply(resumed, f.Request(src.manifest, f.COMMIT, src.manifest.size))
        self.assertEqual(self.output.read_bytes(), self.source.read_bytes())
        self.assertEqual(resumed.receipt().resumed_from, f.SEGMENT_SIZE)

    def test_preparing_checkpoint_recovers_missing_stage(self):
        src, store = self.prepared(), self.store()
        cp = store._new_checkpoint(src.manifest, f.PREPARING, b"part-" + b"1" * 32)
        store._replace_checkpoint(cp)
        store.close()
        resumed = self.store()
        result = self.apply(resumed, f.Request(src.manifest, f.STATUS))
        self.assertEqual((result.state, result.offset), (f.RECEIVING, 0))
        self.assertTrue((self.state / os.fsdecode(cp.stage_name)).exists())
        self.apply(resumed, src.segment(0))
        self.apply(resumed, f.Request(src.manifest, f.COMMIT, src.manifest.size))

    def test_committed_content_is_rehashed_after_restart(self):
        src, store = self.prepared(), self.store()
        self.complete(src, store)
        store.close()
        self.output.write_bytes(b"x" * src.manifest.size)
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            self.store()

    def test_stage_mutation_during_reopen_hash_is_rejected(self):
        src, store = self.prepared(), self.store()
        self.begin(src, store)
        self.apply(store, src.segment(0))
        stage = self.state / os.fsdecode(store._cp.stage_name)
        store.close()
        original_hash = f._hash_at

        def change_after_hash(fd, length, *args, **kwargs):
            result = original_hash(fd, length, *args, **kwargs)
            if length == src.manifest.size:
                before = stage.stat()
                with stage.open("r+b") as handle:
                    handle.write(b"x")
                    handle.flush()
                    os.fsync(handle.fileno())
                # Metadata checks need an observable change even on a
                # filesystem whose timestamps share a coarse clock tick.
                os.utime(stage, ns=(before.st_atime_ns, before.st_mtime_ns + 2_000_000_000))
                self.assertNotEqual(stage.stat().st_mtime_ns, before.st_mtime_ns)
            return result

        with patch.object(f, "_hash_at", side_effect=change_after_hash):
            with self.assertRaisesRegex(OSError, "changed"):
                self.store()

    def test_same_size_source_mutation_rejected(self):
        src = self.prepared()
        before = self.source.stat()
        self.source.write_bytes(b"x" * src.manifest.size)
        os.utime(self.source, ns=(before.st_atime_ns, before.st_mtime_ns + 2_000_000_000))
        self.assertNotEqual(self.source.stat().st_mtime_ns, before.st_mtime_ns)
        with self.assertRaisesRegex(OSError, "changed"):
            src.segment(0)

    def test_same_stamp_source_mutation_cannot_publish_wrong_content(self):
        # Model an unchanged metadata stamp, as can occur for a same-size
        # write within one filesystem timestamp tick. Hashes still bind the
        # actual payload to the prehashed manifest before final DATA applies.
        def same_tick(info):
            return (info.st_dev, info.st_ino, info.st_size, 0, 0)

        with patch.object(f, "_stamp", side_effect=same_tick):
            src, store = self.prepared(), self.store()
            self.begin(src, store)
            before = (self.state / "checkpoint").read_bytes()
            self.source.write_bytes(b"x" * src.manifest.size)
            request = src.segment(0)
            self.assertEqual(objects.decode(request.payload).data, b"x" * src.manifest.size)
            with self.assertRaisesRegex(ValueError, "complete file digest differs from manifest"):
                store.prepare(request.encode())
            self.assertEqual(store.offset, 0)
            self.assertEqual((self.state / "checkpoint").read_bytes(), before)
            self.assertEqual(os.fstat(store._stage_fd).st_size, 0)
            self.assertFalse(self.output.exists())

    def test_longer_basis_and_short_final_segment(self):
        data = b"b" * f.SEGMENT_SIZE + b"short final tail"
        basis = self.root / "basis"
        basis.write_bytes(data + b"longer" * 100)
        src = self.prepared(data, basis=basis)
        store = self.store(basis=basis)
        self.complete(src, store)
        self.assertEqual(self.output.read_bytes(), data)
        final = src.segment(f.SEGMENT_SIZE)
        self.assertLess(len(final.payload), final.length + 150)

    def test_object_decoded_size_bound_precedes_decode_allocation(self):
        src = self.prepared()
        request = src.segment(0)
        altered = bytearray(request.payload)
        altered[24:32] = (64 * 1024 * 1024).to_bytes(8, "big")
        with self.assertRaisesRegex(ValueError, "size differs"):
            f.Request(src.manifest, f.DATA, 0, src.manifest.size, bytes(altered)).encode()

    def test_operation_id_binds_peers_and_manifest(self):
        src = self.prepared()
        other = f.prepare_source(self.source, self.receiver, self.sender.public_key())
        self.addCleanup(other.close)
        self.assertNotEqual(src.manifest.operation_id, other.manifest.operation_id)
        again = f.prepare_source(self.source, self.sender, self.receiver.public_key())
        self.addCleanup(again.close)
        self.assertEqual(src.manifest.operation_id, again.manifest.operation_id)

    def test_checkpoint_corruption_and_noncanonical_padding_rejected(self):
        src, store = self.prepared(), self.store()
        self.begin(src, store)
        raw = bytearray((self.state / "checkpoint").read_bytes())
        raw[330] = 1
        raw[736:] = sha256(raw[:736]).digest()
        with self.assertRaises(ValueError):
            f._Checkpoint.decode(bytes(raw))

    def test_store_lock_and_state_permissions(self):
        src, store = self.prepared(), self.store()
        with self.assertRaises(BlockingIOError):
            self.store()
        store.close()
        os.chmod(self.state, 0o755)
        with self.assertRaises(PermissionError):
            self.store()

    def test_state_directory_cannot_alias_output_parent(self):
        self.prepared()
        with self.assertRaisesRegex(ValueError, "differ from output parent"):
            f.Store(self.output, self.root, self.receiver, self.sender.public_key())
        self.assertFalse((self.root / "lock").exists())

    def test_local_apply_failure_is_unconfirmed_and_requires_reopen(self):
        src, store = self.prepared(), self.store()
        self.begin(src, store)
        plan = store.prepare(src.segment(0).encode())
        with patch.object(store, "_replace_checkpoint", side_effect=OSError("injected checkpoint sync failure")):
            with self.assertRaisesRegex(OSError, "checkpoint sync failure"):
                plan.commit()
        self.assertFalse(self.output.exists())
        with self.assertRaisesRegex(OSError, "requires reopen"):
            store.prepare(f.Request(src.manifest, f.STATUS).encode())
        store.close()
        recovered = self.store()
        self.assertEqual(self.apply(recovered, f.Request(src.manifest, f.STATUS)).offset, 0)
        self.assertEqual(os.fstat(recovered._stage_fd).st_size, 0)

    def test_plan_is_invalidated_by_another_commit(self):
        src, store = self.prepared(), self.store()
        first = store.prepare(f.Request(src.manifest, f.STATUS).encode())
        second = store.prepare(f.Request(src.manifest, f.BEGIN).encode())
        second.commit()
        with self.assertRaises(RuntimeError):
            first.commit()

    def test_stage_replacement_after_plan_fails_before_writing(self):
        src, store = self.prepared(), self.store()
        self.begin(src, store)
        plan = store.prepare(src.segment(0).encode())
        stage = self.state / os.fsdecode(store._cp.stage_name)
        stage.rename(self.state / "old")
        stage.write_bytes(b"")
        with self.assertRaises((ValueError, OSError)):
            plan.commit()
        self.assertEqual(stage.read_bytes(), b"")
        with self.assertRaisesRegex(OSError, "requires reopen"):
            store.prepare(f.Request(src.manifest, f.STATUS).encode())

    def test_publication_crash_recovers_only_same_inode(self):
        src, store = self.prepared(), self.store()
        self.begin(src, store)
        self.apply(store, src.segment(0))
        stage = self.state / os.fsdecode(store._cp.stage_name)
        os.link(stage, self.output)
        store.close()
        reopened = self.store()
        response = self.apply(reopened, f.Request(src.manifest, f.STATUS))
        self.assertEqual(response.state, f.COMMITTED)
        self.assertTrue(reopened.committed)
        checkpoint = f._Checkpoint.decode((self.state / "checkpoint").read_bytes())
        self.assertEqual(checkpoint.phase, f.COMMITTED)

    def test_noncopyable_source_and_store(self):
        for owned in (self.prepared(), self.store()):
            with self.assertRaises(TypeError):
                copy.copy(owned)
            with self.assertRaises(TypeError):
                copy.deepcopy(owned)

    def test_sender_success_and_resume_through_real_store(self):
        src, store = self.prepared(), self.store()
        class Sender:
            def __init__(self, *args, suite=1):
                if suite != 1: raise AssertionError("unexpected fixture suite")
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def send_request(self, addr, raw, *, end):
                plan = store.prepare(raw)
                plan.commit()
                return plan.response
        with patch.object(transport, "FileSender", Sender):
            receipt = f.send_file_on(None, None, self.sender, self.receiver.public_key(), src)
            self.assertEqual(receipt.size, src.manifest.size)
            again = f.send_file_on(None, None, self.sender, self.receiver.public_key(), src)
            self.assertEqual(again.resumed_from, src.manifest.size)

    def test_invalid_status_receipt_is_conservatively_unconfirmed(self):
        src = self.prepared()
        class Sender:
            def __init__(self, *args, suite=1):
                if suite != 1: raise AssertionError("unexpected fixture suite")
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def send_request(self, addr, raw, *, end): return b"bad"
        with patch.object(transport, "FileSender", Sender), self.assertRaises(f.FileTransferError) as raised:
            f.send_file_on(None, None, self.sender, self.receiver.public_key(), src)
        self.assertEqual(raised.exception.outcome, "unconfirmed")
        self.assertEqual(raised.exception.offset, 0)

    def test_unrelated_close_does_not_accept_preexisting_committed_operation(self):
        src, store = self.prepared(), self.store()
        self.complete(src, store)
        store.close()
        reopened = self.store()
        unrelated = f.Manifest(b"z" * 16, 9, sha256(b"unrelated").digest())
        observed = []
        class Listener:
            def __init__(self, *args, suite=1):
                if suite != 1: raise AssertionError("unexpected fixture suite")
                self.calls = 0
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def receive_request(self, prepare, *args, **kwargs):
                observed.append(kwargs["stop_on_close"])
                self.calls += 1
                if self.calls == 1:
                    plan = prepare(f.Request(unrelated, f.STATUS).encode())
                    if f.Response.decode(plan.response).state != f.CONFLICT:
                        raise AssertionError("fixture must reach unrelated conflict")
                    plan.commit()
                    return bytes(32)
                return None
        with patch.object(transport, "FileReceiver", Listener), self.assertRaises(f.FileReceiveError):
            f.receive_file_on(None, self.receiver, self.sender.public_key(), reopened)
        self.assertEqual(observed, [False, False])
        self.assertEqual(self.output.read_bytes(), self.source.read_bytes())

    def test_missing_or_symlink_output_parent_fails_preflight(self):
        with self.assertRaises(FileNotFoundError):
            f.files.preflight_output(self.root / "missing" / "output")
        (self.root / "link").symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            f.files.preflight_output(self.root / "link" / "output")


if __name__ == "__main__":
    unittest.main()
