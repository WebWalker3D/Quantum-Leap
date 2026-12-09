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

"""Reopened committed state must not imply acceptance of an unrelated request."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from hashlib import sha256
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from quantum_leap import file_transfer as f

alice = MLDSA65PrivateKey.from_seed_bytes(bytes(range(32)))
bob = MLDSA65PrivateKey.from_seed_bytes(bytes(range(32, 64)))
with TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / 'source').write_bytes(b'committed model')
    with f.prepare_source(root / 'source', alice, bob.public_key()) as source:
        with f.Store(root / 'output', root / 'state', bob, alice.public_key()) as initial:
            for request in (f.Request(source.manifest, f.BEGIN), source.segment(0),
                            f.Request(source.manifest, f.COMMIT, source.manifest.size)):
                initial.prepare(request.encode()).commit()
        unrelated = f.Manifest(b'z' * 16, 9, sha256(b'unrelated').digest())
        class Listener:
            def __init__(self, *args): self.calls = 0
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def receive_request(self, prepare, *args, **kwargs):
                self.calls += 1
                if self.calls == 1:
                    plan = prepare(f.Request(unrelated, f.STATUS).encode())
                    state = f.Response.decode(plan.response).state
                    if state != f.CONFLICT: raise RuntimeError('expected conflict')
                    plan.commit()
                    return bytes(32)
                print({'stop_on_close_after_unrelated_conflict': kwargs['stop_on_close']})
                return None
        with f.Store(root / 'output', root / 'state', bob, alice.public_key()) as reopened:
            with patch.object(f.transport, 'FileReceiver', Listener):
                try:
                    receipt = f.receive_file_on(None, bob, alice.public_key(), reopened)
                except f.FileReceiveError:
                    print('FIX VERIFIED: unrelated exchange did not report accepted file')
                else:
                    print({'returned_existing_operation': receipt.operation_id.hex(),
                           'request_operation': unrelated.operation_id.hex()})
                    raise SystemExit('REPRODUCED: unrelated CONFLICT/CLOSE reported accepted file')
