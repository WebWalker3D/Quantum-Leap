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

"""Internal single-owner handshake and traffic state for wire version 2."""
from functools import wraps
import hashlib
import hmac
import os
import threading

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import wire as w

LIMIT = 1 << 20
RECORDS_PER_EPOCH = 1024
FAILED_TAG_LIMIT = 1024
PREFIX = b"QLP2/"
SIGN_C = PREFIX + b"client signature\0"
SIGN_S = PREFIX + b"server signature\0"


class SecurityLimitError(RuntimeError):
    """A lifetime security limit closed this session."""


class ProtocolError(RuntimeError):
    """Authenticated traffic violated the state machine."""


class _Owned:
    __slots__ = ("__pid", "__thread", "_operation_lock")

    def __init__(self):
        self.__pid = os.getpid()
        self.__thread = threading.current_thread()
        self._operation_lock = threading.Lock()

    def _check_owner(self):
        if os.getpid() != self.__pid or threading.current_thread() is not self.__thread:
            raise RuntimeError("session belongs to a different process or thread")

    def __copy__(self):
        raise TypeError("session cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("session cannot be copied")

    def __reduce_ex__(self, protocol):
        raise TypeError("session cannot be pickled")


def _exclusive(method):
    @wraps(method)
    def call(owner, *args, **kwargs):
        owner._check_owner()
        if not owner._operation_lock.acquire(blocking=False):
            raise RuntimeError("session operation already in progress")
        try:
            return method(owner, *args, **kwargs)
        finally:
            owner._operation_lock.release()
    return call


def digest(data):
    return hashlib.sha384(data).digest()


def pin(key):
    return digest(key.public_bytes_raw())


def distinct_pins(identity, peer):
    if hmac.compare_digest(pin(identity.public_key()), pin(peer)):
        raise ValueError("local identity and peer pin must differ")


def derive(shared, salt, label, length):
    return HKDF(algorithm=hashes.SHA384(), length=length, salt=salt,
                info=PREFIX + label).derive(shared)


def _transcript(sid, offer, core):
    return digest(w.header(w.INIT, sid) + offer + w.header(w.SERVER, sid) + core)


def _sf(shared, th):
    key = derive(shared, th, b"server finished", 48)
    return hmac.digest(key, PREFIX + b"SF\0" + th, "sha384")


def _cf(shared, th, signature):
    key = derive(shared, th, b"client finished", 48)
    return hmac.digest(key, PREFIX + b"CF\0" + th + signature, "sha384")


def _auth_aead(shared, th):
    return AESGCM(derive(shared, th, b"client authentication", 32))


def _records(sid, shared, th, sf, auth, server):
    final = digest(th + sf + auth)
    client_root = derive(shared, final, b"client traffic secret", 48)
    server_root = derive(shared, final, b"server traffic secret", 48)
    if server:
        return _Records(sid, server_root, client_root)
    return _Records(sid, client_root, server_root)


class _ClientOffer(_Owned):
    __slots__ = ("__identity", "__peer", "__sid", "__ephemeral", "hello")

    def __init__(self, identity, peer, sid, cookie, carrier):
        super().__init__()
        distinct_pins(identity, peer)
        w.header(w.INIT, sid)
        if len(cookie) != 40 or carrier not in (1, 2, 3):
            raise ValueError("invalid cookie or carrier")
        self.__identity, self.__peer, self.__sid = identity, peer, sid
        self.__ephemeral = MLKEM768PrivateKey.generate()
        self.hello = cookie + bytes([carrier]) + os.urandom(32) + self.__ephemeral.public_key().public_bytes_raw()

    @_exclusive
    def authenticate(self, response):
        if self.__ephemeral is None:
            raise RuntimeError("client offer is spent")
        if type(response) is not bytes or len(response) != w.SERVER_SIZE:
            raise ValueError("invalid server hello length")
        core, signature, sf = response[:1120], response[1120:-48], response[-48:]
        t0 = _transcript(self.__sid, self.hello, core)
        server_pin = pin(self.__peer)
        self.__peer.verify(signature, SIGN_S + t0 + server_pin)
        shared = self.__ephemeral.decapsulate(core[32:])
        th = digest(t0 + signature)
        if not hmac.compare_digest(sf, _sf(shared, th)):
            raise ValueError("incorrect server Finished")
        # Reserve the sole AUTH nonce before signing/encrypting or exposing traffic state.
        self.__ephemeral = None
        csig = self.__identity.sign(SIGN_C + th + pin(self.__identity.public_key()) + server_pin)
        proof = csig + _cf(shared, th, csig)
        auth = _auth_aead(shared, th).encrypt(bytes(12), proof, w.header(w.AUTH, self.__sid) + th)
        records = _records(self.__sid, shared, th, sf, auth, False)
        return auth, _AwaitEstablished(records)


class _AwaitEstablished(_Owned):
    __slots__ = ("__records",)

    def __init__(self, records):
        super().__init__()
        self.__records = records

    @_exclusive
    def confirm(self, raw):
        if self.__records is None:
            raise RuntimeError("confirmation is spent")
        records = self.__records
        clear = records.open(raw)
        self.__records = None
        if clear != b"\x01" or raw[w.HEADER.size:w.HEADER.size + 8] != bytes(8):
            raise ProtocolError("invalid authenticated ESTABLISHED")
        return records


class _PendingAuth(_Owned):
    __slots__ = ("__sid", "__shared", "__th", "__sf", "__peer", "__server_pin",
                 "__failed", "__checked", "response")

    def __init__(self, identity, peer, sid, hello, cookie, carrier):
        super().__init__()
        distinct_pins(identity, peer)
        if (type(hello) is not bytes or len(hello) != w.INIT_SIZE or len(cookie) != 40
                or not hmac.compare_digest(hello[:40], cookie) or hello[40] != carrier
                or carrier not in (1, 2, 3)):
            raise ValueError("invalid client offer")
        self.__sid, self.__peer, self.__server_pin = sid, peer, pin(identity.public_key())
        ephemeral = MLKEM768PublicKey.from_public_bytes(hello[73:])
        self.__shared, ciphertext = ephemeral.encapsulate()
        core = os.urandom(32) + ciphertext
        t0 = _transcript(sid, hello, core)
        signature = identity.sign(SIGN_S + t0 + self.__server_pin)
        self.__th = digest(t0 + signature)
        self.__sf = _sf(self.__shared, self.__th)
        self.response = core + signature + self.__sf
        self.__failed, self.__checked = 0, None

    @_exclusive
    def activate(self, auth, allow_verify):
        if self.__shared is None:
            raise RuntimeError("server authentication context is spent")
        if type(auth) is not bytes or len(auth) != w.AUTH_SIZE:
            raise ValueError("invalid AUTH length")
        if self.__checked is None:
            try:
                proof = _auth_aead(self.__shared, self.__th).decrypt(
                    bytes(12), auth, w.header(w.AUTH, self.__sid) + self.__th)
            except InvalidTag:
                self.__failed += 1
                if self.__failed >= 4:
                    self.__shared = None
                    raise SecurityLimitError("AUTH tag check limit reached") from None
                raise
            csig = proof[:-48]
            if not hmac.compare_digest(proof[-48:], _cf(self.__shared, self.__th, csig)):
                self.__shared = None
                raise ProtocolError("invalid client Finished")
            self.__checked = auth, csig
        checked, csig = self.__checked
        if not hmac.compare_digest(checked, auth):
            raise ValueError("deferred AUTH changed")
        if not allow_verify():
            return None
        shared, self.__shared, self.__checked = self.__shared, None, None
        self.__peer.verify(csig, SIGN_C + self.__th + pin(self.__peer) + self.__server_pin)
        return _records(self.__sid, shared, self.__th, self.__sf, auth, True)


class _Epoch:
    __slots__ = ("number", "_root", "cipher", "prefix")

    def __init__(self, number, root):
        self.number, self._root = number, root
        material = derive(root, number.to_bytes(8, "big"), b"aead key and iv", 36)
        self.cipher, self.prefix = AESGCM(material[:32]), material[32:]

    def successor(self):
        n = self.number + 1
        return _Epoch(n, derive(self._root, n.to_bytes(8, "big"), b"traffic update", 48))


class _Records(_Owned):
    __slots__ = ("__sid", "__tx", "__rx", "__speculative", "__next", "__highest", "__failed")

    def __init__(self, sid, tx, rx):
        super().__init__()
        w.header(w.RECORD, sid)
        self.__sid = sid
        self.__tx, self.__rx = _Epoch(0, tx), _Epoch(0, rx)
        self.__next, self.__highest, self.__failed = 0, -1, 0
        self.__speculative = None

    @_exclusive
    def seal(self, plaintext):
        if self.__tx is None:
            raise SecurityLimitError("sending is closed")
        if type(plaintext) is not bytes:
            raise TypeError("plaintext must be immutable bytes")
        if len(plaintext) > w.MAX_UDP - w.HEADER.size - 8 - 16:
            raise ValueError("oversized plaintext")
        seq = self.__next
        if seq >= LIMIT:
            raise SecurityLimitError("record budget exhausted")
        number = seq.to_bytes(8, "big")
        aad = w.header(w.RECORD, self.__sid) + number
        self.__next += 1
        try:
            if seq // RECORDS_PER_EPOCH != self.__tx.number:
                self.__tx = self.__tx.successor()
            return aad + self.__tx.cipher.encrypt(self.__tx.prefix + number, plaintext, aad)
        except BaseException:
            self.__tx = None
            raise

    @_exclusive
    def open(self, data):
        if self.__rx is None:
            raise SecurityLimitError("receiving is closed")
        if type(data) is not bytes:
            raise TypeError("datagram must be immutable bytes")
        kind, sid, body = w.parse(data)
        if kind != w.RECORD or sid != self.__sid or len(body) < 24:
            raise ValueError("invalid record")
        number = body[:8]
        seq = int.from_bytes(number, "big")
        if not self.__highest < seq < LIMIT:
            raise ValueError("replayed or out-of-range record")
        epoch = seq // RECORDS_PER_EPOCH
        candidate = self.__rx
        if epoch != candidate.number:
            if epoch != candidate.number + 1:
                raise ValueError("invalid traffic epoch")
            if self.__speculative is None:
                self.__speculative = candidate.successor()
            candidate = self.__speculative
        try:
            clear = candidate.cipher.decrypt(candidate.prefix + number, body[8:], data[:w.HEADER.size + 8])
        except InvalidTag:
            self.__failed += 1
            if self.__failed >= FAILED_TAG_LIMIT:
                self.__rx = self.__tx = self.__speculative = None
                raise SecurityLimitError("record tag check limit reached") from None
            raise
        if candidate is self.__speculative:
            self.__speculative = None
        self.__rx, self.__highest = candidate, seq
        return clear
