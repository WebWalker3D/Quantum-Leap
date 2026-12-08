# Quantum Leap v0.1 wire specification

This experimental profile transfers one binary message between mutually pinned
endpoints over either IPv4 UDP or a directly selected experimental IPv4
protocol. Each session fixes one peer endpoint and one carrier. Every field below is mandatory. Multi-byte integers are unsigned,
big-endian. Sizes count octets. Concatenation is written `||`. Quoted strings
are exact ASCII, and `\0` represents one zero octet. There is no negotiation,
extension, compression, record padding, or implicit length prefix.

## Datagram envelope

Every datagram starts with this 23-byte header, denoted `H(type, sid)`.

| Offset | Size | Value |
| --- | --- | --- |
| 0 | 4 | ASCII `QLP1` |
| 4 | 1 | Version 1 |
| 5 | 1 | Suite 1 |
| 6 | 1 | Type in the table below |
| 7 | 16 | Random client-generated session ID, fixed for this exchange |

| Type | Name | Body following the header |
| --- | --- | --- |
| 1 | PROBE | Exactly 40 zero octets |
| 2 | RETRY | Cookie, 40 octets |
| 3 | CLIENT | Cookie, 40 octets, followed by an indexed ClientHello fragment |
| 4 | SERVER | Indexed ServerHello fragment |
| 5 | FINISH | Client Finished MAC, 48 octets |
| 6 | RECORD | Record number, 8 octets, followed by AES-GCM ciphertext and 16-byte tag |

Reject unknown format, version, suite, type, invalid fixed lengths, and any
QLP1 datagram over 1200 bytes, including the envelope. Both carriers require a
path that supports this payload size. An implementation may read the entire
datagram or use a buffer with a sentinel byte beyond the largest valid packet.
A truncated or oversized datagram must never be accepted as a shorter one.
The initial handshake fields, endpoint addresses, lengths and timing are visible.

In UDP mode, the UDP payload is the entire QLP1 datagram. Use the IPv4 source
address and UDP source port returned by the kernel. Discard UDP source port
zero because it has no return port.

In raw IPv4 mode, the selected Protocol field is experimental number 253 or
254. The IPv4 payload is exactly one QLP1 datagram and starts with `QLP1`.
There is no UDP header or port field. The sending socket lets the kernel write
the IPv4 header. On a delivered packet, require IPv4 version 4, IHL from 5
through 15, header length within the packet, total length exactly equal to
the received length, and Protocol equal to the selected value. The reserved
flag, More Fragments flag, and fragment offset must all be zero. Either value
of Don't Fragment is permitted. Skip the complete header including options
and validate the remaining QLP1 payload. A bounded native receive can use
60 + 1200 + 1 bytes. Linux can reassemble fragments before delivering a packet
to a raw socket. These header checks apply to the packet presented by the
kernel. Its source IPv4 address and logical port zero identify the endpoint.
Carrier selection is explicit and has no automatic fallback.

## Admission and fragmentation

The receiver creates a new cryptographically random 32-byte cookie key per
receive invocation. A valid 63-byte PROBE elicits one 63-byte RETRY. CLIENT
fragments with invalid cookies elicit no response. The cookie has this encoding.

```text
stamp  = uint64(unix_time_in_seconds)
cookie = stamp || HMAC-SHA256(key, "QLP1/cookie\0" || IPv4[4] || port[2] || sid || stamp)
```

The IPv4 field is the four source-address octets. The port field is the
nonzero UDP source port in network byte order for UDP, or the two octets
`00 00` for native IPv4. A per-destination error returning RETRY discards that
reply and leaves admission available until the original deadline.

Accept only if the MAC matches and the local integer Unix time minus `stamp`
is between 0 and 30 inclusive. The receiver checks the cookie on **each** CLIENT
fragment before allocating or mutating any handshake assembly. The same cookie
must appear inside the signed ClientHello. Cookies test return-path reachability.
The configured public keys authenticate identities.

Split each canonical Hello into consecutive 1100-byte pieces and one final
piece of the exact remaining size. Prepend a one-byte zero-based index to
each piece. Both messages have exactly five pieces. ClientHello contains 4661
bytes, so piece 4 contains 261. ServerHello contains 4477 bytes, so piece 4
contains 77. CLIENT additionally carries an unfragmented 40-byte cookie before
the index on every datagram. The longest CLIENT is 1164 bytes. The maximum
SERVER is 1124. A receiver collects by index, accepts identical duplicates,
and discards the partial assembly on an invalid length, index, or conflicting
overlap. It keeps at most one candidate at a time. A partial ClientHello expires
5.75 seconds after admission, even under continuous duplicate traffic. Only a
complete, signature-verified ClientHello permits a server KEM response.

## Authentication and key schedule

Suite 1 uses ML-DSA-65 raw public keys (1952 bytes), ML-DSA-65 signatures
(3309 bytes, pure ML-DSA, empty signature context), ML-KEM-768 encapsulation
keys (1184 bytes), ciphertexts (1088 bytes), and shared secrets (32 bytes).
Identity files contain a raw 32-byte private ML-DSA seed or the raw public key.
Exchange the public files through a separately authenticated channel. Both
endpoints require an explicit pin. Identity private files contain unencrypted
seeds and are created with mode 0600 on POSIX.

Let `hash` denote SHA-384. The client generates a fresh session ID, nonce and
ephemeral ML-KEM-768 key pair. It sends a signed, fixed-width ClientHello.

```text
client_core = cookie[40] || hash(client_public)[48] || hash(server_public)[48]
              || client_nonce[32] || ephemeral_encapsulation_key[1184]
csig        = ML-DSA.Sign(client_private, "QLP1/client signature\0" || H(3,sid) || client_core)
CH          = client_core || csig[3309]
```

The receiver verifies both pins, the cookie binding and the signature. It
generates a fresh server nonce and encapsulates to the authenticated ephemeral
key. The sender verifies the server signature under the configured server pin
before decapsulating. ML-KEM implicit rejection alone cannot authenticate the
shared secret. Both Finished values confirm the transcript and KEM result.

```text
server_core = server_nonce[32] || kem_ciphertext[1088]
t0          = hash(H(3,sid) || CH || H(4,sid) || server_core)
ssig        = ML-DSA.Sign(server_private, "QLP1/server signature\0" || t0)
th          = hash(t0 || ssig)
K(s,l,n)    = HKDF-SHA384(IKM=shared_secret, salt=s, info="QLP1/" || ASCII(l), length=n)
SF          = HMAC-SHA384(K(th,"server finished",48), "QLP1/SF\0" || th)
CF          = HMAC-SHA384(K(th,"client finished",48), "QLP1/CF\0" || th || SF)
SH          = server_core || ssig[3309] || SF[48]
final       = hash(th || SF || CF)
C           = K(final,"client traffic",36)
S           = K(final,"server traffic",36)
```

After verifying SH and SF, the client transmits CF in FINISH. Only a matching CF
opens the receiver's application state and triggers the first protected
ESTABLISHED record. The sender authenticates ESTABLISHED before sending data.
A retransmitted last fragment of the identical ClientHello from the same source
and session can trigger a cached ServerHello flight. A repeated valid FINISH
before DATA can trigger a cached ESTABLISHED. The implementation never
re-encapsulates or regenerates signatures inside this retry path. If a stale
ClientHello is accepted for a new exchange, fresh server encapsulation and
nonce yield new traffic secrets. Replay cannot authenticate old Finished or DATA
under these keys. There is no ticket, resumption or 0-RTT state.

## Records and plaintext encodings

Each direction starts numbering at zero and rotates its traffic key automatically
every 1024 records. The record number is global within its direction throughout
the session. The first epoch uses the traffic material derived in the handshake.
The schedule below uses the global record number `n`.

```text
epoch         = floor(n / 1024)
material[0]   = C for client-to-server records, S for server-to-client records
material[e]   = HKDF-SHA384(IKM=material[e-1], salt=uint64_be(e),
                            info=ASCII("QLP1/traffic epoch"), length=36)   for e >= 1
key           = material[epoch][0:32]
nonce         = material[epoch][32:36] || uint64_be(n)
AAD           = H(6,sid) || uint64_be(n)
```

For implementations checking the KDF, initial material consisting of the 36
ascending bytes `00` through `23` (hex) yields epoch-one material
`3217875bb12cfc529d5d889990f37312e42142cae6db256b19a82d5007e38603002034b6`.

The 16-byte GCM tag follows the ciphertext. Sender record 1023 uses epoch zero,
record 1024 uses epoch one and record 2048 uses epoch two. The sender advances
before encrypting the first new-epoch record. A receiver accepts only its
current or immediately following epoch. It derives at most one candidate
before checking the tag. Only a successful AEAD check commits new receive key
material and advances the highest accepted number. A far-future epoch is
rejected before HKDF. A lower or repeated record number cannot change keys.
Each direction advances independently and drops superseded key references.
Python and its backend cannot guarantee erasure of the old material.

Only numbers 0 through 1,048,575 are valid per direction across all epochs.
Creating another record after exhaustion fails. Retransmission uses cached
datagram bytes without invoking encryption or advancing a key. This symmetric
ratchet adds no fresh KEM entropy. An attacker with current key material can
compute later epochs. A fresh authenticated handshake provides fresh KEM input.

This rotation rule revises the prepublication v0.1 profile. Earlier prototypes
using one traffic key per direction cannot interoperate beyond record 1023.

| Inner type, 1 byte | Direction | Remaining plaintext |
| --- | --- | --- |
| 1 ESTABLISHED | S to C | Empty |
| 2 DATA | C to S | message ID[16], start[4], total[4], chunk bytes |
| 3 ACK | S to C | message ID[16], next byte offset[4] |
| 4 RECEIPT | S to C | message ID[16], total[4], SHA-256 of full message[32] |
| 5 CLOSE | C to S | message ID[16], SHA-256 of full message[32] |

The random message ID is independent of the session ID. Total ranges from
0 to 8,388,608 inclusive. The initial offset is zero. Each chunk has exactly
`min(1100, total-start)` bytes. Empty messages use one zero-length DATA with
start and total zero. Every nonempty chunk advances the expected offset.
An 8 MiB message needs 7627 chunks. All fragments share the same ID and total.
The receiver rejects inconsistent extents, IDs and totals before appending.
There is no preallocation based on an untrusted total. Only one partial message
and one outstanding DATA are supported.

Each endpoint admits records strictly newer than its greatest authenticated
record number. An endpoint checks shape, session, sequence range, and source,
then verifies the tag before advancing the replay state or appending any payload.
A failed tag does not consume that sequence number. Stop-and-wait precludes
legitimate out-of-order **new** DATA. A receiver can recognize the exact bytes of
the last previously authenticated DATA and repeat its cached ACK or RECEIPT.
This path only retransmits a cached datagram. Earlier duplicates are ignored.
There is no second application callback. An unexpected authenticated record
may consume its sequence number, but cannot advance the message offset.

## Delivery, retries and limits

The sender waits for the matching ACK before starting another DATA. On the last
chunk it waits for a matching RECEIPT with the exact message ID, total and digest.
The receiver calls the delivery callback once, before creating this receipt.
Both CLIs exclusively create the requested output, write the entire payload
and check a file synchronization operation before accepting it. Python flushes
its buffered writer, checks `fsync` and checks close. Rust checks `write_all`
and `File::sync_all` before dropping the file handle. Rust's standard file
destructor cannot report a subsequent close-only error. A reported write,
synchronization or Python close failure fails delivery and suppresses the
receipt. The receipt certifies the callback succeeded. Neither CLI synchronizes
the parent directory or guarantees recovery of the pathname after a crash.

The client sends CLOSE after verifying the receipt and can then return success.
The receiver returns immediately on valid CLOSE. Otherwise it serves identical
final DATA from its cached receipt, subject to the reply budget, until its
5.75-second linger or overall timeout expires. A successful delivery callback
commits local acceptance. Any subsequent carrier error or timeout sending the
initial receipt, retransmitting it, or waiting for CLOSE ends the linger and
the receiver returns the accepted digest. The sender reports success only
after authenticating its matching receipt. A callback error fails local
delivery, propagates to the caller, and suppresses the receipt. Losing all receipt
copies can produce sender failure after receiver delivery. A new client invocation starts a distinct session and could deliver
the same application bytes again. There is no cross-session exactly-once store.

The initiator sends at most six copies of each logical flight (probe, complete
ClientHello, FINISH or DATA). After each send the reply wait in seconds is 0.25,
0.5, 1, 1, 1, 1 respectively. Every outgoing datagram, including a handshake
fragment or response, is paced by a 1 ms delay. Each cached ServerHello,
ESTABLISHED, ACK and RECEIPT permits at most six transmissions including its
initial send. Its next eligible transmission starts at least 0.25, 0.5, 1, 1,
then 1 second after the previous transmission started. An early duplicate is
ignored without consuming a transmission or advancing the timer. On a lost
ClientHello or partial ServerHello the client repeats the entire same
ClientHello flight. The receiver waits up to 5.75 seconds for CF. Expired partial or unconfirmed handshakes release the one
receiver slot. An established receiver waits for DATA until its overall deadline.
The command-line timeout defaults to 60 seconds and uses a monotonic deadline
for network operations. A datagram must return from the carrier read before
the applicable absolute deadline to enter protocol processing. A caller's
delivery callback or filesystem operation
can take additional time.

The receiver retains at most five fragments per handshake collector, one
bounded application bytearray and a temporary complete immutable delivery copy,
one cached authenticated request/response, and fixed-size handshake state.
Endpoint admission is deliberately single-session. A reachable peer can occupy
that slot temporarily, and UDP floods can exhaust link or host resources.
This stop-and-wait baseline implements bounded backoff and pacing. It has no
adaptive congestion controller, rate discovery, receiver credit negotiation,
PMTU discovery, NAT traversal, mobility, streams or multiplexing. High delay or
loss can make the default timeout insufficient for larger files.

Identity compromise, endpoint compromise, and metadata exposure remain relevant.
Confidentiality of recorded sessions after later identity-key compromise depends
on secure ephemeral secret deletion and endpoint integrity. Python and its
cryptographic backend provide no guaranteed memory erasure here. Start a new
session for fresh KEM entropy. This experimental construction has no formal
security proof or independent audit.
