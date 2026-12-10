# Quantum Leap 6.2.0 operator guide

6.2.0 retains the nine connected-host tools and adds the QLF6 file profile,
adapted from Shard Rush 0.4.0/SRP/3. QLCP can use adaptive receiver grants,
independently verified pieces, bounded lane recovery and a Merkle commitment.
The tools still use explicitly pinned identities and QL's own encrypted
UDP transport. QLHttp remains a draft for **6.2.1**; 6.1.1 is skipped.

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
exchange fresh capabilities. An already running 6.1.0 process continues to
offer QLF5 until restarted.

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
QLCP model.gguf bob:model.gguf --protocol 6
QLCP model.gguf bob:model.gguf --protocol 5
```

| Selection | Behavior before file preparation |
|---|---|
| `auto` (default) | Select QLF6 when the authenticated peer advertises it; otherwise select the mutually supported legacy QLF5 profile |
| `6` | Require an explicit QLF6 capability; fail if the connected peer does not offer it |
| `5` | Select the original sequential QLF5 file contract |

The tools hello retains the legacy `bulk: QLF5` field and adds a bounded profile
offer. Old clients can still connect to new servers. A missing offer from an old
server means QLF5 only. A malformed offer fails closed. A ready response must
retain the selected profile and exact authorized manifest. Once an operation
starts, failures do not cause a profile downgrade or an unrequested retry.

QLCP stores QLF5 and QLF6 checkpoints in separate managed namespaces. Changing
profiles is not a conversion of an unfinished or completed operation. Repeat
the same source, destination and profile to reconcile that operation.

The independent low-level Python and Rust commands use explicit selection:

```bash
python -m quantum_leap send-file --help
python -m quantum_leap receive-file --help
./target/debug/quantum-leap send-file --help
```

Their `--protocol` option defaults to `5` to preserve existing scripts; choose
`--protocol 6` on both endpoints for QLF6. External basis files remain a QLF5
feature. QLF6 uses the bounded QSH6 representation for each shard, with RAW,
ZERO, REPEAT and optional bounded RLE1; it does not discover a private basis
catalogue or embed Zstandard. `--literal` disables content-dependent savings.

## How QLF6 changes a copy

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
  --protocol 6 --timeout 1800 --transfer-timeout 21600
```

`--timeout` bounds a phase, including hashing; `--transfer-timeout` optionally
caps the complete operation. The server can impose its own cap and file quota.
The default per-file quota is 1 TiB, which is a configuration limit rather than
evidence of a tested 1 TiB transfer.

A total data-association failure still requires verified resume. Logical lanes
share the same network path; a lane recovery feature does not make the host or
network permanently reachable. Integrity, authentication, framing and disk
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
QLCP model.gguf bob:model.gguf --protocol 6 --json
```

Status distinguishes local support, peer-advertised file profiles, the selected
job profile and actual connection liveness. Connection statistics expose RTT,
congestion and recovery observations. QLF6 receipts include `merkle_root`,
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
- QLHttp implementation is planned for **6.2.1**, with the current
  [draft](QLHTTP_DRAFT.md) retained for review.
