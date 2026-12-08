# QLP2 cryptographic design proposal for adversarial review

This replaces the v1 handshake, not the standardized primitives. Existing raw
32-byte ML-DSA-65 identity seeds and 1952-byte pins remain usable. Wire magic is
QLP2, version 2, suite 1. The 23-byte common header otherwise retains the v1
layout; all KDF/signature/HMAC labels begin QLP2, never QLP1. Neither version
fallback nor cross-version negotiation is allowed.

The aim is to protect the initiator's cryptographic identity against passive
observers and untrusted responders. Routing addresses, timing, sizes, and the
responder identity remain observable. This is not traffic anonymity.

## Three logical flights after return-path validation

PROBE and stateless RETRY remain 63 bytes. The source-bound cookie is the current
timestamp[8] + HMAC-SHA256[32], with a new QLP2 domain and the carrier profile in
its input: UDP=1, raw IPv4 protocol253=2, raw protocol254=3. Raw source port is0.
The cookie is checked before any assembly on every INIT fragment.

Client creates a fresh ML-KEM-768 keypair and sends an unsigned INIT:

    CI = cookie[40] || carrier[1] || nonce_c[32] || ephemeral_KEM_public[1184]
    total = 1257 bytes, two indexed fragments of at most1100 data bytes each

No stable pin fingerprint or client signature appears in CI. Server checks the
carrier equals its local mode. It does not authenticate the initiator yet.

Server encapsulates to the ephemeral public key and constructs:

    SC = nonce_s[32] || kem_ciphertext[1088]
    t0 = SHA384(H(INIT,sid) || CI || H(SERVER,sid) || SC)
    Ssig = MLDSA.Sign(server_identity,
                     "QLP2/server signature\0" || t0 || SHA384(server_public))
    th = SHA384(t0 || Ssig)
    K(label,n) = HKDF-SHA384(IKM=shared_secret, salt=th,
                           info="QLP2/" || label, length=n)
    SF = HMAC-SHA384(K("server finished",48), "QLP2/SF\0" || th)
    SH = SC || Ssig[3309] || SF[48]       # 4477 bytes, five fragments

There is intentionally no client-pin hash in the publicly verifiable server
signature. That would reintroduce an initiator identity-testing oracle.

Client verifies the pinned server signature before decapsulation; validates SF
and only then signs its own authentication, bound to both identities:

    Csig = MLDSA.Sign(client_identity,
              "QLP2/client signature\0" || th
              || SHA384(client_public) || SHA384(server_public))
    CF = HMAC-SHA384(K("client finished",48),
                    "QLP2/CF\0" || th || Csig)
    AUTH = AES256GCM(K("client authentication",32), nonce=zero[12],
             plaintext=Csig[3309] || CF[48], AAD=H(AUTH,sid) || th)
    AUTH total = 3373 bytes, four indexed fragments

The authentication key has exactly one encryption per handshake. Retransmissions
are cached byte-for-byte. Client handshake completion consumes its ephemeral
state and refuses a second completion or copy/serialization. Server has a
PendingAuth object, not usable application Records. Server validates the AUTH
tag, signature under the expected client pin, and CF before constructing traffic
state. Repeated AUTH can only resend cached ESTABLISHED.

    final = SHA384(th || SF || AUTH)
    root_c = HKDF(shared_secret, final, "QLP2/client traffic secret",48)
    root_s = HKDF(shared_secret, final, "QLP2/server traffic secret",48)

Application records remain unavailable until mutual confirmation. Client waits
for authenticated ESTABLISHED under server traffic keys before sending DATA.
No plaintext application mode, 0RTT, tickets or session resumption.

## Traffic keys and failure budget

Each direction has a separately owned48-byte root, not an AES key used as its
own update secret. For epoch e=floor(sequence/1024):

    material_e = HKDF(root_e, uint64_be(e), "QLP2/aead key and iv",36)
    root_(e+1) = HKDF(root_e, uint64_be(e+1), "QLP2/traffic update",48)

AES key=material[0:32], nonce=material[32:36]||global_seq[8]. Keep at most the
current and temporary immediate next receive root; commit only after valid tag.
Sequence numbers never reset, limit2^20 records across all epochs. V2 retains
stop-and-wait delivery; a sliding window is a separately analyzed future change.

Count only actual failed record-AEAD verification attempts, across the entire
session/direction and all epochs, maximum1024 failures. The1024th failure
permanently closes record processing. A terminal security-limit error must
escape ordinary malformed-packet filters. Successful application acceptance
remains accepted if any later close/receipt activity fails. No future-key
recovery is claimed after root compromise; Python erasure remains best effort.

## Unauthenticated work cost and transport constraints

Server now incurs encapsulation and signing before authenticating the client.
This is an explicit tradeoff for initiator identity privacy and server-first
authentication. Mitigate with at most16 admission candidates, at most2 per source
IPv4 address, hard2-second assembly lifetimes, authenticated-progress timers,
and explicit global/per-source token budgets for RETRY, KEM/signing and client
signature verification. Avoid an unauthenticated active session monopolizing
the receiver. Return-routable distributed sources can still exhaust budgets.

The sender can make at most3 fresh handshake attempts under its original overall
deadline, with a new CID/nonce/KEM state per attempt. Restart is permitted only
before DATA; never resend application side effects in a fresh session silently.

Questions for review: unknown-key-share/reflection/transcript agreement;
privacy claims and client authentication encryption; single-use ownership;
nonce/key separation; minimum resource controls before signing; any unjustified
security claim. This is a new unaudited composition requiring an external audit.
