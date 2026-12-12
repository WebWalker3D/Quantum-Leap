# QLdns native Linux resolver design

## Intent

Build QLdns-server and QLdns-client so QL-aware Linux applications can resolve
`ql://` names using Quantum Leap. Feather consumes the local client through a
Unix socket and then opens a separately authenticated QLHttp connection.

## Implementation decisions

Use the existing native Rust Quantum Leap library and suite 2; build two Rust
executables in the dedicated `WebWalker3D/QLdns-server` and
`WebWalker3D/QLdns-client` repositories, each pinning the shared library revision. This avoids duplicating cryptography and ships
without a Python dependency. A Python-only service was considered but does not
meet the desired compiled native delivery. Ordinary DNS or HTTP transport was
discarded because the requested resolver uses QL as its network transport.

The authoritative server is configured with numeric bootstrap addresses and an
out-of-band ML-DSA public-key pin. Queries use QLS6 streams with explicit QLDNS/1
application framing. A cookie-gated, bounded public-key prelude supplies each
reader's own identity to the existing mutually authenticated QL handshake.
Reader identities prove key possession and grant only public resolution, never
zone modification. No universal private key, TOFU or network suite downgrade.

## Components

- `qldns-server`: server key generation, config/zone checking, authoritative
  resolution, bounded public admission, concurrent QL sessions and zone reload
  on file change with last-good retention on an invalid update.
- `qldns-client`: local Unix-socket daemon, strict positive and negative TTL
  caching, numeric bootstrap failover, bounded requests and CLI lookup.
- Feather adapter: query the local daemon for unknown configured authorities;
  use returned endpoint, pin and QLH1 profile with a locally configured client
  identity. Retire cached sessions when the record changes or expires.
- Linux packaging: source build, portable binary tarball, staged install,
  systemd/OpenRC integration and removal without deleting operator data.

## Wire and IPC contract

Network request/response bodies are UTF-8 JSON inside bounded QLS6 streams with
an application magic. Local IPC uses one newline-terminated JSON object per
connection, at most 4096 request bytes and 32768 response bytes.

Request: `{"version":1,"id":"<32 hex>","authority":"demo.ql:443"}`.
The name is ASCII DNS-label syntax (A-labels supported), lowercase, max 253
characters; port is 1..65535. A URL may be accepted by the CLI but path/query/
fragment are stripped before resolution. No system DNS lookup is performed.

Response: `version`, `id`, `status`, `authority`, remaining `ttl`, zone `serial`,
and optional `record`. Status is `ok`, `nxdomain`, `refused`, `servfail`, or
`invalid_request`. A record has `authority`, `ttl`, `record_revision`,
`endpoints` (`address`, `port`), `crypto_suite` (2), `server_public_key` (base64),
and `profile` (`service`, `scope_id` hex, `max_body`, `max_active`, `deadline_ms`).
The QLH1 authority is the resolved authority. The service's private keys and
local paths never appear in network records. Positive TTL is 1..3600 seconds;
negative TTL is 1..300 seconds. Cached answers with less than one whole second
remaining are refreshed; no zero-TTL or expired answer is served on failure.

The client also supports the same newline JSON contract over stdin/stdout with
`qldns-client rpc --config PATH`. This permits application integration without a
running local daemon and is independently testable where Unix sockets are blocked.

## Trust and scope

The bootstrap resolver pin authenticates the authoritative response. The
returned service pin independently authenticates the subsequent content
connection. Local client identity paths/executables are operator configuration.
The local IPC directory must be operator-owned; the read-only socket may be
world-readable/writable. No writes through the resolver protocol.

This first implementation has one local zone authority with optional equivalent
bootstrap failovers. Distributed shadow nodes and signed portable snapshots are
future work: a session-authenticated answer is not transferable signature proof.
QCS 0.2.0 still requires a provisioned client identity; name resolution does not
change content-server admission. No change to system resolver configuration.

## Verification

Exercise true QL UDP traffic, independent client keys, wrong pins, source-bound
cookies, invalid queries, expired cache, NXDOMAIN, failover and deadlines.
Test native installation into a temporary root and the installed commands.
Test Feather's real worker resolving through QLdns then fetching QCS HTML/assets.
Run the existing Rust core tests after the small session adapter refactor.
Report build/architecture coverage precisely; do not infer distro validation
from a single build host.
