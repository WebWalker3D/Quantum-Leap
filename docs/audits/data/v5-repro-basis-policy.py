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

"""Scoped V5 receiver-basis policy reproduction; no network activity."""
from pathlib import Path
from tempfile import TemporaryDirectory
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from quantum_leap import file_transfer as f

alice = MLDSA65PrivateKey.from_seed_bytes(bytes(range(32)))
bob = MLDSA65PrivateKey.from_seed_bytes(bytes(range(32, 64)))
with TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / 'source').write_bytes(b'file data')
    (root / 'basis').write_bytes(b'configured basis')
    with f.prepare_source(root / 'source', alice, bob.public_key()) as source:
        with f.Store(root / 'output', root / 'state', bob, alice.public_key(), basis=root / 'basis') as store:
            plan = store.prepare(f.Request(source.manifest, f.STATUS).encode())
            response = f.Response.decode(plan.response)
            print({'manifest_basis_flag': source.manifest.flags,
                   'receiver_has_basis': store.basis_fd is not None,
                   'response_state': response.state,
                   'expected_strict_state': f.REJECTED})
            if response.state != f.REJECTED:
                raise SystemExit('REPRODUCED: receiver silently ignored its configured basis')
