# Quantum Leap 6.1.0 operator tools

This records the original 6.1 tool contract. For current QLF6 negotiation and
recovery, use the [6.2.0 tools guide](TOOLS_6_2.md). QLHttp implementation has moved
to 6.2.1; the previously proposed 6.1.1 is skipped.

QL6.1.0 introduces commands for using Quantum Leap between machines whose
identities you already trust. `QLConnect` establishes a real authenticated
connection. `QLCP` uses that connection to authorize a resumable file copy.
`QLStatus` distinguishes saved trust, listening servers, and live connections.

The tools are installed by the **Python package**. They require Python 3.11+,
the project's cryptography provider, and a POSIX operating system with Unix
sockets and descriptor-relative filesystem operations. The existing Rust
`quantum-leap` executable remains the independent protocol implementation; it
does not embed Python or silently launch these tools.

The package version changes from 0.6.0 to **6.1.0** to follow the requested release
series. Existing QLP5, QLS6, QLO5 and QLF5 identifiers retain their meaning.

## Installed commands

Every requested-case name has an equivalent lowercase command. `ql <verb>` is
the single-command alternative, and `python -m quantum_leap tools <verb>` works
without relying on the shell's executable search path.

| Command | Equivalent | Purpose |
|---|---|---|
| `QLCP` / `qlcp` | `ql cp` | Push or pull a file using authenticated QL transfer |
| `QLStatus` / `qlstatus` | `ql status` | Inspect trusted hosts, local listeners and connection state |
| `QLConnect` / `qlconnect` | `ql connect` | Start or reuse a background connection agent |
| `QLDisconnect` / `qldisconnect` | `ql disconnect` | Close connections while preserving saved trust |
| `QLServe` / `qlserve` | `ql serve` | Serve one pinned peer from an explicitly selected directory |
| `QLKeygen` / `qlkeygen` | `ql keygen` | Create or reuse the machine's ML-DSA-65 identity |
| `QLTrust` / `qltrust` | `ql trust` | Add, inspect or remove verified host aliases |
| `QLPing` / `qlping` | `ql ping` | Measure an authenticated round trip to a connected peer |
| `QLDoctor` / `qldoctor` | `ql doctor` | Check local configuration, permissions and crypto availability |

All tools accept `--home DIRECTORY` and `--json`. The default home is `QL_HOME`,
or `$XDG_CONFIG_HOME/quantum-leap`, or `~/.config/quantum-leap`. Each directory is
a separate identity/trust environment; tests can run multiple environments on
one machine. Session traffic keys remain in memory.

## Install

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
QLKeygen --help
ql --version
```

### 1. Create identities on both machines

On Alice:

```bash
QLKeygen --export-public alice.qlpub
```

On Bob:

```bash
QLKeygen --export-public bob.qlpub
```

Exchange only the `.qlpub` files using an already trusted method, and compare
the printed SHA-256 fingerprints. Each machine keeps its own `identity.key`.
Running `QLKeygen` again reuses that identity; it does not rotate it. Exporting
to an existing filename is refused.

### 2. Name the peers and import their pins

These example addresses are placeholders; replace them with your actual machine
addresses. QL6.1.0 host entries use literal IPv4 or IPv6 addresses.

On Alice:

```bash
QLTrust add bob --address 192.0.2.20 --port 49400 --public bob.qlpub
```

On Bob:

```bash
QLTrust add alice --address 192.0.2.10 --port 49400 --public alice.qlpub
```

`--fingerprint HEX` additionally checks an independently recorded fingerprint.
The supplied public pin is the trust decision; there is no implicit trust on
first contact. Reusing an alias with a different key or endpoint is refused.
An operator must explicitly remove the old entry before importing a replacement.

### 3. Start Bob's file service

```bash
mkdir -m 700 "$HOME/ql-share"
QLServe --peer alice --bind 192.0.2.20 --port 49400 --data-port 49401 \
  --root "$HOME/ql-share" --allow-write
```

The listener stays in the foreground, so a service manager can supervise it.
It prints a JSON readiness record. The bind address must identify a concrete
local interface, including loopback for tests; wildcard binds are unsupported.

`--root` is the only remote file namespace. Remote `models/model.gguf` means
`$HOME/ql-share/models/model.gguf`, and that parent directory must already exist.
Without `--allow-write`, the peer can pull files but cannot upload new files.
Files outside the export, symlinks, traversal through `..`, and internal QLCP
state are rejected. The service does not execute commands or create arbitrary
directory trees.

An export directory must be separate from the active QL configuration home.
The service rejects the configuration home itself, its ancestors, and its
descendants before announcing readiness. This prevents sharing a broad home
directory from exposing QL's own signing seed.

One listener accepts one configured peer at a time. To serve another peer,
start another listener with a different UDP control port and its own peer
alias. Choose distinct fixed data ports as well if transfers can overlap.
Read/write policy is per listener. Incoming connection status remains visible
on the serving machine.

The incoming source IP must also match the peer's configured address. If that
machine is behind NAT, use the source address the server will actually see.
Identity-pin verification remains mandatory after this address filter.

### 4. Connect, inspect and copy

On Alice:

```bash
QLConnect bob
QLStatus
QLPing bob

QLCP model.gguf bob:model.gguf
QLCP bob:model.gguf downloaded-model.gguf

QLStatus bob --json
QLDisconnect bob
```

The background agent owns the authenticated connection across commands.
`QLCP` automatically connects to an already trusted host if needed;
`--no-connect` requires an existing connection. A remote endpoint uses the local
alias and a relative path: `bob:models/model.gguf`. Exactly one endpoint must be
remote. Prefix local filenames containing a colon with `./` to disambiguate.

On Bob, `QLStatus alice` shows the incoming connection, and
`QLPing alice --incoming` pings through it. Disconnecting the incoming connection
returns the server to listening. Disconnecting the outgoing connection stops
its local agent. `QLDisconnect --all` handles all configured hosts.

## Copy semantics and recovery

QLCP copies one regular file at a time. The server authorizes the exact file
manifest on the persistent connection, then uses the existing QLF5 data
protocol. QLF5 transfers bounded 8 MiB segments, verifies whole-file and prefix
hashes, and saves durable progress. The receiver publishes the completed file
without replacing an unrelated existing file.

The copy preserves file bytes, not ownership, timestamps or executable modes;
new received files are private (mode 0600). Recursive and remote-to-remote copies
are not implemented in this release.

Rerun the same command to resume or reconcile an interrupted copy. A repeated
copy of an already committed matching operation can return a verified receipt
without writing a replacement. The checkpoint records bind identities, manifest
and destination. A changed source, mismatched state or conflicting destination
fails visibly.

```bash
QLCP very-large-model.gguf bob:models/very-large-model.gguf \
  --timeout 1800 --transfer-timeout 21600
```

`--timeout` is the phase budget, including local hashing. The optional
`--transfer-timeout` caps the operation. The server can impose its own cap and
`--max-file-size` quota; the default per-file quota is 1 TiB. A quota is not a
claim that a file of that size was tested.

Pulls can select a local checkpoint location with `--state-dir`; it must be a
private directory on the destination filesystem. Otherwise QLCP uses its managed
checkpoint directory alongside the destination. The server manages its own
checkpoints alongside exported output files. Retain checkpoints for resume.
`--literal` disables QLF5 shard reuse. Automatic basis discovery is not enabled.

A successful result includes the verified SHA-256, operation ID, byte count,
resumed offset and encoded byte count. A failed final exchange may mean the file
was committed but the sender did not receive confirmation; errors preserve that
distinction. Repeating the operation reconciles durable state. An unrelated
existing destination is never overwritten to resolve uncertainty.

## Connections, liveness and network deployment

Saved trust alone never means a host is connected. Status queries the local
agent or server. Authenticated nonce-bound heartbeats detect loss of the peer;
an exited process or stale socket is reported as disconnected or unresponsive.
Host entries are not a network scan, and arbitrary discovered machines are not
automatically added to the trust set.

The new tools use **QL over UDP on IPv4/IPv6**. The underlying native IP carriers
remain available through the existing protocol CLI/API. Native IP tools, general
same-port multi-peer admission and discovery are future work.

Allow the selected UDP control port and bulk port through the server firewall.
Without `--data-port`, each bulk job uses an ephemeral server UDP port. The
authenticated control response communicates the selected port and a per-job
rendezvous token; QLF5 still authenticates both identities. Pull requests send a
client-side UDP rendezvous first. This is not an automatic NAT traversal or
relay service: the configured server address and ports must be reachable.

Trust removal closes the local connection, removes its pin and prevents old
agents from continuing to authorize work. It does not remove a peer's copy of
your public key. Configure trust on both ends when revoking mutual access.

## Diagnostics and automation

```bash
QLDoctor --json
QLTrust list --json
QLStatus --json
QLCP model.gguf bob:model.gguf --json
```

JSON results go to standard output. Operational errors go to standard error and
return a nonzero exit status. `QLDoctor` performs local checks; it does not claim
that a remote host or firewall is reachable. Use `QLConnect` and `QLPing` for
authenticated network checks.

`QLDoctor` writes its diagnostic report to standard output even when a check
fails; its `healthy`/`ok` values and exit status indicate failure. `QLKeygen` can
repair an interrupted public export or a proven private publication staging
link while preserving the existing private seed.

Keep the configuration and runtime directories owned by the invoking user with
mode 0700, and private files with mode 0600. Unsafe permissions and symlinks are
rejected. Excessively long home paths are refused because Unix socket pathnames
have a platform limit; select a shorter `--home` path.

## Next protocol and tools

The [tools control contract](TOOLS_CONTROL_V1.md) describes framing, negotiation,
heartbeats, copy authorization and local IPC for implementers.

[QLHttp](QLHTTP_DRAFT.md) is now a draft for 6.2.1. QL6.1.0 includes no HTTP listener,
HTTP parser, browser gateway or QLHttp executable. See the
[ecosystem roadmap](ECOSYSTEM_ROADMAP.md) for proposed QLSync, discovery, inspection
and application tools, with the reason for each proposal.
