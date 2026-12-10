# Quantum Leap 6.2.2 operator guide

## Cryptographic suite policy

6.2.2 implements hybrid X25519 + ML-KEM-768 as **QLP5 suite 2** in both
runtimes. Every peer is pinned to one suite for control and file traffic.
`qltrust add` defaults to suite 2 for new peers; `--suite 1` explicitly selects
the preserved ML-KEM-only profile. Existing host records without a suite field
retain suite 1. The `Home.trust()` library API and low-level network CLI retain
suite 1 as their compatibility default; pass `suite=2` or `--suite 2` explicitly.

Both peers must agree. A timeout, unknown suite, invalid proof or missing
provider never causes a fallback. Selecting QLF5 or QLF6 for a copy changes the
file format inside the pinned cryptographic suite; it does not weaken suite 2.

To migrate an existing alias, stop the old connection, explicitly remove its
trust entry, and reimport the **same independently verified public pin** with
`--suite 2` on both peers. Keep the actual address/port and original identity.

```bash
qldisconnect bob
qltrust remove bob
qltrust add bob --address 192.0.2.20 --port 49400 --public bob.qlpub --suite 2
```

Restart the peer listener with matching policy. `qlstatus --json` reports
`configured_suite` separately from `established_suite`; a listener alone has
no established suite. Connect, ping and copy reject an old or mismatched agent.
Status labels such an existing connection `suite_mismatch` until it is replaced.

For either independent low-level CLI:

```bash
quantum-leap demo --suite 2
quantum-leap session demo --suite 2 --ipv6
```

The [hybrid contract](HYBRID_HANDSHAKE_DRAFT.md) defines the exact wire changes;
[6.2.2 release notes](releases/v6.2.2.md) link the validation record. Pinned
ML-DSA-65 authentication remains a separate security assumption. This is
experimental software without an external audit.

## Progressive delivery retained from 6.2.1

6.2.1 makes the QLF7/SRP/4 profile the preferred QLCP transfer mode. It starts
from file metadata, serves receiver-selected blocks, and retains a sparse
verified cache across interruption. The low-level verified reader can obtain a
range before the full file is present. Whole-file publication still requires
both SHA-256 and an SRP/4 Merkle seal. QLF6/SRP/3 and QLF5 remain compatible.
The nine tools retain explicitly pinned identities and QL's encrypted UDP
transport. QLHttp remains a draft for a later milestone.

## Install and provision two hosts

The tools require Python 3.11+ on POSIX, with the project's cryptographic
provider, Unix-domain IPC and descriptor-relative filesystem operations.
Install the Python package from this checkout:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
ql --version
```

Create each machine's identity with `QLKeygen --export-public NAME.qlpub`.
Exchange only public files through an already trusted channel and compare the
displayed fingerprints. Then import the peer on each machine:

```bash
# Alice: replace the example address with Bob's actual reachable address.
QLTrust add bob --address 192.0.2.20 --port 49400 --public bob.qlpub

# Bob: use Alice's source address as Bob will observe it.
QLTrust add alice --address 192.0.2.10 --port 49400 --public alice.qlpub
mkdir -m 700 "$HOME/ql-share"
QLServe --peer alice --bind 192.0.2.20 --port 49400 --data-port 49401 \
  --root "$HOME/ql-share" --allow-write
```

The selected UDP control and data ports must be reachable. Without a fixed
`--data-port`, the server selects a per-job ephemeral port. One listener serves
one configured peer; use separate control/data ports for additional listeners.
The file service stays in the foreground for a service manager to supervise.

Identity creation, explicit trust, export permissions and agent ownership retain
the [6.1 setup contract](TOOLS_6_1.md). Existing private identities are reused;
upgrading does not rotate them or silently replace host pins.

After upgrading an existing installation, restart `QLServe` and disconnect and
reconnect saved QL agents so both processes load the new implementation and
exchange fresh capabilities. Already running 6.1.0/6.2.0 processes continue to
advertise their old profiles until restarted.

## Connect, copy and inspect

On Alice:

```bash
QLConnect bob
QLStatus bob --json
QLPing bob
QLCP model.gguf bob:model.gguf
QLCP bob:model.gguf downloaded-model.gguf
QLDisconnect bob
```

Lowercase forms and `ql <verb>` are equivalent. `--home` or `QL_HOME` selects
the private configuration environment. Exactly one copy endpoint is remote,
using a configured alias and a relative export path. Existing parent directories
must be present. `QLCP` can connect to a known host automatically; `--no-connect`
requires a responsive existing agent connection.

### Select the file profile

```bash
QLCP model.gguf bob:model.gguf --protocol auto
QLCP model.gguf bob:model.gguf --protocol 7
QLCP model.gguf bob:model.gguf --protocol 6
QLCP model.gguf bob:model.gguf --protocol 5
```

| Selection | Behavior before file preparation |
|---|---|
| `auto` (default) | Select the highest mutually advertised profile in order QLF7, QLF6, QLF5 |
| `7` | Require QLF7/SRP/4; fail before transfer if the connected peer does not offer it |
| `6` | Require an explicit QLF6 capability; fail if the connected peer does not offer it |
| `5` | Select the original sequential QLF5 file contract |

The tools hello retains the legacy `bulk: QLF5` field and adds a bounded profile
offer. Old clients can still connect to new servers. A missing offer from an old
server means QLF5 only. A malformed offer fails closed. A ready response must
retain the selected profile and exact authorized manifest. Once an operation
starts, failures do not cause a profile downgrade or an unrequested retry.

QLCP stores QLF5, QLF6 and QLF7 checkpoints in separate managed namespaces. Changing
profiles is not a conversion of an unfinished or completed operation. Repeat
the same source, destination and profile to reconcile that operation.

The independent low-level Python and Rust commands use explicit selection:

```bash
python -m quantum_leap send-file --help
python -m quantum_leap receive-file --help
./target/debug/quantum-leap send-file --help
```

Their `--protocol` option defaults to `5` to preserve existing scripts; choose
`--protocol 7` on both endpoints for QLF7. External basis files remain a QLF5
feature. QLF7 sends literal blocks or authenticated reuse descriptors for
matching cached blocks. It does not use QSH6 compression, ZERO/REPEAT coding or
external bases. `--literal` forces data bytes even for matching cached blocks.
The preserved QLF6 profile uses bounded QSH6 RAW/ZERO/REPEAT/RLE1 representation.

## How QLF7 changes a copy

The authenticated tools connection authorizes an operation ID, generation,
size and canonical block geometry. Preparation performs no payload reads. The
generation binds the opened source's identity and metadata, including nanosecond
mtime/ctime, to the source pin. It is an authenticated source assertion, not a
whole-file hash known in advance. Source mutation invalidates the operation.

The data association uses one interactive control stream and one bulk data
stream, sharing QLS6's congestion controller, pacer and flow control. The
receiver pipelines at most four demands within an 8 MiB requested-data budget;
a block larger than that runs alone. Blocks begin at 64 KiB; very large files
use larger canonical blocks, up to 64 MiB, to cap the inventory at 1,048,576
entries. The format maximum is 64 TiB. It does not imply that a file that large
has been tested.

A demanded block is hashed by the source and sent with its descriptor in one
application response. The receiver verifies the actual bytes, syncs staging,
then syncs its hint record before acknowledging verified progress. Cached
blocks are rehashed on demand and authenticated against the current source;
saved hints alone never authorize a read. A damaged incomplete cache block is
refetched. Corruption of an already published file fails closed.

Once every block is verified, the source scans the file and checks all previously
served descriptors while calculating conventional SHA-256 and the SRP/4 Merkle
seal. The receiver independently checks both. Only then can a bulk copy sync and
publish the target through a no-replace link. This moves the complete hash scan
to completion; it does not remove final verification work.

Associations rotate with fresh keys at drained work boundaries before QLS6's
record lifetime is exhausted. A completely lost association requires an explicit
rerun. Sparse state persists, while traffic keys and counters do not.

See [FILE_V7.md](FILE_V7.md) for exact framing, verification and checkpoint order.

## Read a verified range

The low-level reader is available in both implementations. Provision the same
identity and public peer pins as for low-level file transfer, then start the
reader on the receiving host before starting the source:

```bash
# Receiver: reserve whole.gguf as the eventual full-file target, but read only
# this 4 KiB range into a separate, previously absent file.
python -m quantum_leap read-file \
  --identity receiver.key --peer sender.pub --bind 192.0.2.20 --port 49402 \
  --output whole.gguf --state-dir .model-cache \
  --offset 1048576 --length 4096 --range-output sample.bin

# Source: --reader permits the receiver to stop after a partial read.
python -m quantum_leap send-file --protocol 7 --reader \
  --identity sender.key --peer receiver.pub --host 192.0.2.20 --port 49402 \
  --input model.gguf
```

Replace `python -m quantum_leap` with `./target/debug/quantum-leap` for Rust.
Use the receiver's concrete local address; QLS6 requires a concrete bind.
The `read-file` command selects QLF7 directly. Each read result is capped at
8 MiB, but the implementation verifies whole backing blocks before returning
the requested bytes. `--range-output` uses no-replace creation and must differ
from the reserved whole-file output. Without it, the command prints the range
length and SHA-256 while leaving the verified bytes in the private cache.

`--complete` fetches the rest and verifies the final seal, while still leaving
the whole-file output unpublished. The Python `file_v7.VerifiedReader` and Rust
`file_v7::VerifiedReader` APIs expose `read_at`, `complete`, `publish`, and
`close`; only explicit publication or a normal full receive publishes the file.
An ordinary `send-file` without `--reader` treats early reader closure as a
failed/incomplete bulk transfer. The source's partial-reader outcome is distinct
from its successful whole-file receipt.

This is a verified file-access primitive. A model runtime still needs a loader
that requests the required tensor blocks; an ordinary mmap of an incomplete
staging file must not be used. expXa/GGUF paging is not implemented by this release.

## Preserved QLF6 behavior

The authenticated tools connection authorizes the exact file manifest, including
its conventional SHA-256 and Merkle root. A separate pinned QLS6 data association
carries a control stream and four logical data lanes. All lanes share the same
congestion window, pacing and flow-control budget; they are not separate TCP
connections or separate competing congestion controllers.

A working window contains at most 8 MiB, divided into 64 KiB shards. The receiver
assigns bounded work based on observed verified throughput and QL RTT. Near the
tail it uses small grants. Each shard has one owner and at most four assignments
within the documented retry scope. A reset lane's unfinished work becomes
eligible only after the old owner has stopped accepting/writing that work.
Verified shards are not redelivered into the file.

The receiver hashes reconstructed shards, writes them to private staging, and
persists verified progress before confirming it. Out-of-order completion is
bounded to the working window. Completed windows advance the durable prefix;
restart revalidates the recorded prefix and the actual bytes of saved shards.
The final file is published only after whole-file SHA-256 and Merkle verification
and the required filesystem durability barriers.

The Merkle tree uses the SRP/3 domain-separated definition, including shard
positions and file geometry. It is a separate value from ordinary file SHA-256.
QLF6 does not provide proof exchange, partial-file publication, multi-source
fetching or automatic execution of received bytes.

See [FILE_V6.md](FILE_V6.md) for exact framing, checkpoint order, retry limits,
session renewal and acceptance semantics.

## Interruption and outcomes

Rerun an unchanged operation with its original profile to resume or reconcile:

```bash
QLCP large-model.gguf bob:models/large-model.gguf \
  --protocol 7 --timeout 1800 --transfer-timeout 21600
```

`--timeout` bounds a phase, including hashing; `--transfer-timeout` optionally
caps the complete operation. The server can impose its own cap and file quota.
The default per-file quota is 1 TiB, which is a configuration limit rather than
evidence of a tested 1 TiB transfer.

A total data-association failure still requires verified resume. Both profiles
share one network path per association. Integrity, authentication, framing and disk
errors abort instead of being retried as ordinary packet loss.

A missing final receipt can leave the sender uncertain even after the receiver
published the file. Repeating the same operation reconciles the durable state.
An unrelated existing destination is never replaced to resolve that uncertainty.
Disconnecting a connection does not mean a remote file operation was rolled back.

## Status and diagnostics

```bash
QLStatus --json
QLStatus bob --json
QLDoctor --json
QLCP model.gguf bob:model.gguf --protocol 7 --json
```

Status distinguishes local support, peer-advertised file profiles, the selected
job profile and actual connection liveness. Connection statistics expose RTT,
congestion and recovery observations. QLF7 receipts include `merkle_root`,
`verified_shards` and `resumed_bytes`, alongside SHA-256, operation ID and size.
For QLF7, `encoded_size` counts accepted literal block data only, excluding
descriptors and transport overhead. `resumed_bytes` counts blocks rehashed and
accepted as reuse in this invocation; their sum equals the final file size.
`resumed_from` is the contiguous reused prefix, so a warm tail can have positive
`resumed_bytes` with `resumed_from == 0`. Merely opening a cache counts nothing.
A fully revalidated local publication recovery classifies its bytes as reused;
network completion still authenticates all blocks against the current source.

QLF6 receipts retain `merkle_root`,
`verified_shards`, `reassigned_shards`, `recovered_lanes` and `resumed_bytes`,
alongside ordinary SHA-256, operation ID, logical size and encoded byte counts.
`resumed_from` is the initial durable prefix; `resumed_bytes` also includes the
verified out-of-order pieces retained in its active window. `encoded_size`
counts complete QSH6 packs newly accepted and verified by this receiver
invocation, including automatic reconnections. It excludes retained data,
incomplete or rejected packs, duplicates and transport framing. An already
committed operation can therefore be reaffirmed with zero encoded bytes. A
packet ACK is not a durable file receipt. QLCP's command JSON retains its
existing `encoded_bytes` key for that encoded-size counter.

## Preserved operating boundaries

- Copies preserve regular-file bytes; newly received files are mode 0600.
  Ownership, timestamps and executable modes are not preserved.
- Export paths cannot escape through `..`, symlinks, internal state or the
  private QL identity home. Uploads require `--allow-write`.
- Trust is explicit. Status does not discover arbitrary machines, and the
  tools do not configure routers, firewalls, NAT traversal or relays.
- Recursive synchronization, remote-to-remote copies, Windows agents and
  browser integration remain future work.
- QLHttp remains a future implementation, with its current
  [draft](QLHTTP_DRAFT.md) retained for review.
