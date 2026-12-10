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

"""Internal single-owner handshake and traffic state for wire version 5."""
from functools import wraps
import hashlib
import hmac
import os
import re
import threading

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import wire as w

LIMIT = 1 << 20
RECORDS_PER_EPOCH = 4096
REPLAY_WINDOW = 2048
FAILED_TAG_LIMIT = 1024
PREFIX = b"QLP5/"
SIGN_C = PREFIX + b"client signature\0"
SIGN_S = PREFIX + b"server signature\0"


DEFAULT_SERVICE = "quantum-leap/file/v5"
OBJECT_SERVICE = "quantum-leap/object/v5"
FILE_SERVICE = "quantum-leap/large-file/v5"
SESSION_SERVICE = "quantum-leap/session/v6"
SESSION_EPOCH = 32768
SESSION_REPLAY = 16384
SESSION_CONTEXT = (b"QLS6\x01" + SESSION_EPOCH.to_bytes(4, "big")
                   + SESSION_REPLAY.to_bytes(4, "big") + LIMIT.to_bytes(4, "big"))


def service_id(label):
    if type(label) is not str or not re.fullmatch(r"[a-z0-9][a-z0-9._/-]{0,63}", label):
        raise ValueError("invalid service label")
    return hashlib.sha256(PREFIX + b"service\0" + label.encode("ascii")).digest()


_DEFAULT_ID = service_id(DEFAULT_SERVICE)


class ProviderError(RuntimeError):
    """A local cryptographic provider failed. The original exception is the cause."""


class SecurityLimitError(RuntimeError):
    """A lifetime security limit closed this session."""


class ProtocolError(RuntimeError):
    """Authenticated traffic violated the state machine."""


class InvalidContribution(ValueError):
    """A verified peer supplied an unusable X25519 contribution."""


def suite_prefix(suite=1):
    return b"QLP5/suite2/" if w.validate_suite(suite) == 2 else PREFIX


def _fixed_bytes(value, length, label):
    if type(value) is not bytes or len(value) != length:
        raise ValueError(f"invalid {label} encoding")
    return value


def _encapsulation_pair(value):
    if type(value) is not tuple or len(value) != 2:
        raise ValueError("invalid ML-KEM encapsulation result")
    return (_fixed_bytes(value[0], 32, "ML-KEM secret"),
            _fixed_bytes(value[1], 1088, "ML-KEM ciphertext"))


class _Owned:
    __slots__ = ("__lineage", "__failed_provider", "_operation_lock")

    def __init__(self, parent=None):
        self.__lineage = ((os.getpid(), threading.current_thread()) if parent is None
                          else parent.__lineage)
        self.__failed_provider = False
        self._check_owner()
        self._operation_lock = threading.Lock()

    def _check_owner(self):
        pid, thread = self.__lineage
        if os.getpid() != pid or threading.current_thread() is not thread:
            raise RuntimeError("session belongs to a different process or thread")
        if self.__failed_provider:
            raise SecurityLimitError("session closed after local provider failure; owner spent")

    def _provider(self, operation, *args, invalid=()):
        self._check_owner()
        try:
            result = operation(*args)
        except invalid:
            self._check_owner()
            raise
        except Exception as exc:
            self.__failed_provider = True
            self._discard_secrets()
            raise ProviderError(f"local cryptographic provider failed: {exc}") from exc
        self._check_owner()
        return result

    def _discard_secrets(self):
        """Drop owned key references; Python/provider copies are not zeroization."""

    def _pin(self, key):
        raw = self._provider(key.public_bytes_raw)
        if type(raw) is not bytes or len(raw) != 1952:
            raise ValueError("ML-DSA-65 requires a 1952-byte public key")
        return self._provider(digest, raw)

    def _sign(self, identity, message):
        signature = self._provider(identity.sign, message)
        return self._provider(_fixed_bytes, signature, 3309, "ML-DSA-65 signature")

    def _bytes(self, value, length, label):
        return self._provider(_fixed_bytes, value, length, label)

    def _x_exchange(self, private, raw):
        if type(raw) is not bytes or len(raw) != 32:
            raise ValueError("invalid X25519 share length")
        peer = self._provider(X25519PublicKey.from_public_bytes, raw)
        try:
            shared = self._provider(private.exchange, peer, invalid=ValueError)
        except ValueError as exc:
            # The qualified provider rejects low-order inputs by reporting a
            # null shared key. It never authorizes omitting this component.
            raise InvalidContribution("invalid X25519 shared output") from exc
        shared = self._bytes(shared, 32, "X25519 exchange")
        if hmac.compare_digest(shared, bytes(32)):
            raise InvalidContribution("invalid X25519 shared output")
        return shared

    def _distinct(self, identity, peer):
        own_pin = self._pin(self._provider(identity.public_key))
        if hmac.compare_digest(own_pin, self._pin(peer)):
            raise ValueError("local identity and peer pin must differ")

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
            result = method(owner, *args, **kwargs)
            owner._check_owner()
            return result
        finally:
            owner._operation_lock.release()
    return call


def digest(data):
    return hashlib.sha384(data).digest()


def pin(key):
    return _Owned()._pin(key)


def distinct_pins(identity, peer):
    _Owned()._distinct(identity, peer)


def derive(shared, salt, label, length, suite=1):
    return HKDF(algorithm=hashes.SHA384(), length=length, salt=salt,
                info=suite_prefix(suite) + label).derive(shared)


def _check_kem_encoding(encoded):
    # FIPS 203 encapsulation-key check. The last 32 bytes are the public seed.
    # Each three-byte group encodes two little-endian 12-bit coefficients.
    # After this check, a provider import failure on these bytes is local.
    if type(encoded) is not bytes or len(encoded) != 1184:
        raise ValueError("invalid ML-KEM public key length")
    for i in range(0, 1152, 3):
        a, b, c = encoded[i:i + 3]
        if (a | (b & 15) << 8) >= 3329 or (b >> 4 | c << 4) >= 3329:
            raise ValueError("noncanonical ML-KEM public key")


def _transcript(sid, offer, core, suite=1):
    return digest(w.header(w.INIT, sid, suite) + offer + w.header(w.SERVER, sid, suite) + core)


def _sf(shared, th, suite=1):
    key = derive(shared, th, b"server finished", 48, suite)
    return hmac.digest(key, suite_prefix(suite) + b"SF\0" + th, "sha384")


def _cf(shared, th, signature, suite=1):
    key = derive(shared, th, b"client finished", 48, suite)
    return hmac.digest(key, suite_prefix(suite) + b"CF\0" + th + signature, "sha384")


def _auth_aead(shared, th, suite=1):
    return AESGCM(derive(shared, th, b"client authentication", 32, suite))


def _records(sid, shared, th, sf, auth, server, parent, suite=1):
    final = parent._provider(digest, th + sf + auth)
    client_root = parent._provider(derive, shared, final, b"client traffic secret", 48, suite)
    server_root = parent._provider(derive, shared, final, b"server traffic secret", 48, suite)
    if server:
        return _Records(sid, server_root, client_root, parent, suite=suite)
    return _Records(sid, client_root, server_root, parent, suite=suite)


class _ClientOffer(_Owned):
    __slots__ = ("__identity", "__peer", "__sid", "__ephemeral", "__x_ephemeral", "__suite", "hello")

    def __init__(self, identity, peer, sid, cookie, carrier, service_id=_DEFAULT_ID, *, suite=1):
        super().__init__()
        self.__suite = w.validate_suite(suite)
        if type(service_id) is not bytes or len(service_id) != 32:
            raise ValueError("service ID must be 32 bytes")
        w.header(w.INIT, sid, suite)
        if type(cookie) is not bytes or len(cookie) != 40 or type(carrier) is not int or not 1 <= carrier <= 6:
            raise ValueError("invalid cookie or carrier")
        self._distinct(identity, peer)
        self.__identity, self.__peer, self.__sid = identity, peer, sid
        self.__ephemeral = self._provider(MLKEM768PrivateKey.generate)
        public = self._provider(self.__ephemeral.public_key)
        encoded = self._bytes(self._provider(public.public_bytes_raw), 1184, "ML-KEM public key")
        nonce = self._bytes(self._provider(os.urandom, 32), 32, "random nonce")
        self.hello = cookie + bytes([carrier]) + service_id + nonce + encoded
        self.__x_ephemeral = None
        if suite == 2:
            self.__x_ephemeral = self._provider(X25519PrivateKey.generate)
            x_public = self._provider(self.__x_ephemeral.public_key)
            self.hello += self._bytes(self._provider(x_public.public_bytes_raw), 32, "X25519 share")
        self._check_owner()

    @property
    def suite(self):
        return self.__suite

    def _discard_secrets(self):
        self.__ephemeral = self.__x_ephemeral = None

    @_exclusive
    def authenticate(self, response, before_verify=None):
        if self.__ephemeral is None:
            raise RuntimeError("client offer is spent")
        suite = self.__suite
        if type(response) is not bytes or len(response) != w.server_size(suite):
            raise ValueError("invalid server hello length")
        core_size = 1152 if suite == 2 else 1120
        core, signature, sf = response[:core_size], response[core_size:-48], response[-48:]
        t0 = self._provider(_transcript, self.__sid, self.hello, core, suite)
        server_pin = self._pin(self.__peer)
        signed = suite_prefix(suite) + b"server signature\0" + t0 + server_pin
        if before_verify is not None:
            before_verify()
        self._provider(self.__peer.verify, signature, signed, invalid=InvalidSignature)
        shared = self._bytes(self._provider(self.__ephemeral.decapsulate, core[32:1120]), 32, "ML-KEM secret")
        if suite == 2:
            try:
                shared += self._x_exchange(self.__x_ephemeral, core[1120:1152])
            except InvalidContribution:
                self.__ephemeral = self.__x_ephemeral = None
                raise
        th = self._provider(digest, t0 + signature)
        if not hmac.compare_digest(sf, self._provider(_sf, shared, th, suite)):
            raise ValueError("incorrect server Finished")
        # Reserve the sole AUTH nonce before signing/encrypting or exposing traffic state.
        self.__ephemeral = self.__x_ephemeral = None
        own_pin = self._pin(self._provider(self.__identity.public_key))
        csig = self._sign(self.__identity, suite_prefix(suite) + b"client signature\0" + th + own_pin + server_pin)
        proof = csig + self._provider(_cf, shared, th, csig, suite)
        cipher = self._provider(_auth_aead, shared, th, suite)
        auth = self._provider(cipher.encrypt, bytes(12), proof, w.header(w.AUTH, self.__sid, suite) + th)
        auth = self._bytes(auth, w.AUTH_SIZE, "AUTH encryption")
        records = _records(self.__sid, shared, th, sf, auth, False, self, suite)
        return auth, _AwaitEstablished(records)


class _AwaitEstablished(_Owned):
    __slots__ = ("__records",)

    def __init__(self, records):
        super().__init__(records)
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
                 "__failed", "__checked", "__suite", "response")

    def __init__(self, identity, peer, sid, hello, cookie, carrier, service_id=_DEFAULT_ID, *, suite=1):
        super().__init__()
        self.__suite = w.validate_suite(suite)
        if type(service_id) is not bytes or len(service_id) != 32:
            raise ValueError("service ID must be 32 bytes")
        w.header(w.INIT, sid, suite)
        if (type(hello) is not bytes or len(hello) != w.init_size(suite)
                or type(cookie) is not bytes or len(cookie) != 40
                or not hmac.compare_digest(hello[:40], cookie) or hello[40] != carrier
                or type(carrier) is not int or not 1 <= carrier <= 6
                or not hmac.compare_digest(hello[41:73], service_id)):
            raise ValueError("invalid client offer")
        encoded = hello[105:1289]
        _check_kem_encoding(encoded)
        self._distinct(identity, peer)
        self.__sid, self.__peer = sid, peer
        self.__server_pin = self._pin(self._provider(identity.public_key))
        ephemeral = self._provider(MLKEM768PublicKey.from_public_bytes, encoded)
        shared, ciphertext = self._provider(_encapsulation_pair, self._provider(ephemeral.encapsulate))
        core = self._bytes(self._provider(os.urandom, 32), 32, "random nonce") + ciphertext
        if suite == 2:
            x_ephemeral = self._provider(X25519PrivateKey.generate)
            x_public = self._provider(x_ephemeral.public_key)
            core += self._bytes(self._provider(x_public.public_bytes_raw), 32, "X25519 share")
            shared += self._x_exchange(x_ephemeral, hello[1289:1321])
        self.__shared = shared
        t0 = self._provider(_transcript, sid, hello, core, suite)
        signature = self._sign(identity, suite_prefix(suite) + b"server signature\0" + t0 + self.__server_pin)
        self.__th = self._provider(digest, t0 + signature)
        self.__sf = self._provider(_sf, self.__shared, self.__th, suite)
        self.response = core + signature + self.__sf
        self.__failed, self.__checked = 0, None
        self._check_owner()

    @property
    def suite(self):
        return self.__suite

    def _discard_secrets(self):
        self.__shared = self.__checked = None

    @_exclusive
    def activate(self, auth, allow_verify):
        if self.__shared is None:
            raise RuntimeError("server authentication context is spent")
        if type(auth) is not bytes or len(auth) != w.AUTH_SIZE:
            raise ValueError("invalid AUTH length")
        if self.__checked is None:
            try:
                cipher = self._provider(_auth_aead, self.__shared, self.__th, self.__suite)
                proof = self._provider(cipher.decrypt, bytes(12), auth,
                                       w.header(w.AUTH, self.__sid, self.__suite) + self.__th, invalid=InvalidTag)
            except InvalidTag:
                self.__failed += 1
                if self.__failed >= 4:
                    self.__shared = None
                    raise SecurityLimitError("AUTH tag check limit reached") from None
                raise
            if type(proof) is not bytes or len(proof) != 3357:
                self.__shared = None
                raise ProtocolError("invalid AUTH plaintext length")
            csig = proof[:-48]
            if not hmac.compare_digest(proof[-48:], self._provider(_cf, self.__shared, self.__th, csig, self.__suite)):
                self.__shared = None
                raise ProtocolError("invalid client Finished")
            self.__checked = auth, csig
        checked, csig = self.__checked
        if not hmac.compare_digest(checked, auth):
            raise ValueError("deferred AUTH changed")
        if not allow_verify():
            return None
        shared, self.__shared, self.__checked = self.__shared, None, None
        peer_pin = self._pin(self.__peer)
        self._provider(self.__peer.verify, csig, suite_prefix(self.__suite) + b"client signature\0" + self.__th + peer_pin + self.__server_pin,
                       invalid=InvalidSignature)
        return _records(self.__sid, shared, self.__th, self.__sf, auth, True, self, self.__suite)


class _Material:
    __slots__ = ("cipher", "prefix")

    def __init__(self, raw):
        self.cipher, self.prefix = AESGCM(raw[:32]), raw[32:]


class _Epoch:
    __slots__ = ("number", "_root", "material", "suite")

    def __init__(self, number, root, suite=1):
        self.number, self._root = number, root
        self.suite = w.validate_suite(suite)
        material = derive(root, number.to_bytes(8, "big"), b"aead key and iv", 36, suite)
        self.material = _Material(material)

    def successor(self):
        n = self.number + 1
        return _Epoch(n, derive(self._root, n.to_bytes(8, "big"), b"traffic update", 48, self.suite), self.suite)


class _Records(_Owned):
    __slots__ = ("__sid", "__tx", "__rx", "__speculative", "__next", "__highest", "__failed",
                 "__previous", "__bitmap", "__epoch_size", "__replay_size", "__limit", "__suite")

    def __init__(self, sid, tx, rx, parent=None, *, epoch_size=RECORDS_PER_EPOCH,
                 replay_size=REPLAY_WINDOW, limit=LIMIT, suite=1):
        super().__init__(parent)
        self.__suite = w.validate_suite(suite)
        w.header(w.RECORD, sid, suite)
        if (type(epoch_size) is not int or type(replay_size) is not int or type(limit) is not int
                or not 1 <= replay_size <= epoch_size <= limit):
            raise ValueError("invalid record profile")
        self.__sid = sid
        self.__epoch_size, self.__replay_size, self.__limit = epoch_size, replay_size, limit
        self.__tx, self.__rx = self._provider(_Epoch, 0, tx, suite), self._provider(_Epoch, 0, rx, suite)
        self.__next, self.__highest, self.__failed = 0, -1, 0
        self.__speculative = self.__previous = None
        self.__bitmap = 0

    @property
    def suite(self):
        return self.__suite

    def _discard_secrets(self):
        self.__tx = self.__rx = self.__speculative = self.__previous = None

    @_exclusive
    def seal(self, plaintext):
        if self.__tx is None:
            raise SecurityLimitError("sending is closed")
        if type(plaintext) is not bytes:
            raise TypeError("plaintext must be immutable bytes")
        if len(plaintext) > w.MAX_UDP - w.HEADER.size - 8 - 16:
            raise ValueError("oversized plaintext")
        seq = self.__next
        if seq >= min(self.__limit, LIMIT):
            raise SecurityLimitError("record budget exhausted")
        number = seq.to_bytes(8, "big")
        aad = w.header(w.RECORD, self.__sid, self.__suite) + number
        self.__next += 1
        try:
            if seq // self.__epoch_size != self.__tx.number:
                self.__tx = self._provider(self.__tx.successor)
            material = self.__tx.material
            return aad + self._provider(material.cipher.encrypt, material.prefix + number, plaintext, aad)
        except BaseException:
            self.__tx = None
            raise

    @_exclusive
    def open(self, data, *, validate=None):
        if self.__rx is None:
            raise SecurityLimitError("receiving is closed")
        if type(data) is not bytes:
            raise TypeError("datagram must be immutable bytes")
        kind, sid, body = w.parse(data, self.__suite)
        if kind != w.RECORD or sid != self.__sid or len(body) < 24:
            raise ValueError("invalid record")
        number = body[:8]
        seq = int.from_bytes(number, "big")
        behind = self.__highest - seq
        slot = seq % self.__replay_size
        if (seq >= min(self.__limit, LIMIT) or behind >= self.__replay_size
                or (behind >= 0 and self.__bitmap & (1 << slot))):
            raise ValueError("replayed or out-of-range record")
        epoch = seq // self.__epoch_size
        if epoch == self.__rx.number:
            material = self.__rx.material
        elif epoch == self.__rx.number + 1:
            if self.__speculative is None:
                self.__speculative = self._provider(self.__rx.successor)
            material = self.__speculative.material
        elif epoch + 1 == self.__rx.number and self.__previous is not None:
            material = self.__previous
        else:
            raise ValueError("invalid traffic epoch")
        try:
            clear = self._provider(material.cipher.decrypt, material.prefix + number, body[8:],
                                   data[:w.HEADER.size + 8], invalid=InvalidTag)
        except InvalidTag:
            self.__failed += 1
            if self.__failed >= FAILED_TAG_LIMIT:
                self.__rx = self.__tx = self.__speculative = self.__previous = None
                raise SecurityLimitError("record tag check limit reached") from None
            raise
        if validate is not None:
            validate(clear, seq)
            self._check_owner()
        if epoch > self.__rx.number:
            self.__previous = self.__rx.material
            self.__rx, self.__speculative = self.__speculative, None
        if seq > self.__highest:
            advance = seq - self.__highest
            if advance >= self.__replay_size:
                self.__bitmap = 0
            else:
                # Recycle exactly the crossed circular slots, including wraps.
                start = (self.__highest + 1) % self.__replay_size
                run = min(advance, self.__replay_size - start)
                self.__bitmap &= ~(((1 << run) - 1) << start)
                self.__bitmap &= ~((1 << (advance - run)) - 1)
            self.__highest = seq
            if seq % self.__epoch_size >= self.__replay_size - 1:
                self.__previous = None
        self.__bitmap |= 1 << slot
        return clear

    @_exclusive
    def export_session(self, context=SESSION_CONTEXT):
        """Consume authenticated OPEN/READY traffic and return QLS6's two lanes."""
        if (context != SESSION_CONTEXT or type(context) is not bytes
                or self.__tx is None or self.__rx is None
                or self.__tx.number or self.__rx.number
                or self.__epoch_size != RECORDS_PER_EPOCH
                or (self.__next, self.__highest) not in ((1, 1), (2, 0))):
            raise SecurityLimitError("session exporter requires a fresh confirmed OPEN/READY owner")
        tx, rx = self.__tx._root, self.__rx._root
        # Consumption precedes provider calls: no failure can make the old owner
        # reusable or allow a second derivation with reset nonces.
        self.__tx = self.__rx = self.__speculative = self.__previous = None
        binding = (w.suite_tag(self.__suite) if self.__suite == 2 else b"") + self.__sid + context
        salt = self._provider(digest, b"QLS6/session lanes\0" + binding)
        lanes = []
        for label in (b"QLS6/data", b"QLS6/feedback"):
            sid = self._provider(lambda value: hashlib.sha256(value).digest()[:16],
                                 b"QLS6/lane sid\0" + binding + label)
            def expand(root):
                return HKDF(algorithm=hashes.SHA384(), length=48, salt=salt, info=label).derive(root)
            lanes.append(_Records(sid, self._provider(expand, tx), self._provider(expand, rx), self,
                                  epoch_size=SESSION_EPOCH, replay_size=SESSION_REPLAY, suite=self.__suite))
        return tuple(lanes)
