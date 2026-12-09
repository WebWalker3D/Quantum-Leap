# V5 implementation and release findings

Date: 9 December 2026. This record describes the restored V5 implementation,
not an exhaustive vulnerability search or external audit. The previous unpublished
workspace was unavailable on resumption, so its test counts were not reused as
verification of the restored source. Published V4 at
`c9ee2e5ff80274a836c53bcf282c7c0a7e99de0c` was the reconstruction base.

## Implemented scope

The main missing V4 feature was large-file delivery beyond the 65 MiB message and
64 MiB standalone-object limits. V5 adds a separate service with 64-bit extents,
8 MiB bounded segments, Shard Rush-inspired recipes, whole-file verification,
portable durable checkpoints, fresh-session reconciliation and no-replace output.
The default quota is 1 TiB; the configured limit is not a test-size claim.

| Finding | Correction | Verification |
|---|---|---|
| Reordering could trigger fast loss from three later physical writes before an RTT-based reorder allowance | Added time guard and independent earliest-loss timer while retaining the physical-witness requirement | Synthetic reordered ACK cancels a premature loss/cwnd cut; existing loss/accounting tests pass |
| Queued feedback could be processed after an already-due recovery decision | Process at most two already-readable datagrams before due recovery, without allowing noise to refill the allowance | Bounded scheduler/feedback regression |
| Slow final file hashing could outlast the six-attempt packet schedule despite remaining request time | File-only passive receipt wait after all initial DATA attempts; no seventh DATA, no hard-deadline extension | Virtual-time receipt at 200 seconds, six exact DATA sends and hard-end regression |
| Losing the first delayed receipt could leave no remaining DATA trigger for recovery | Proactive exact cached receipt retries share the existing six-opportunity budget | Delayed/lost receipt and exact-image tests |
| A 26-second final idle window could cut off a valid selected STATUS verification | Separate admission horizon from selected request phase; cap both with optional overall end | Selected request completes beyond a short admission horizon |
| Python persistent listeners/senders needed ownership and whole-file serialization | Noncopyable thread/process ownership, nonreentrant methods and whole-operation socket lease | Copy/thread/reentry and sequential live-session regressions |
| Large-file expansion needed a bound below the standalone object maximum | Enforce encoded request limit before DATA0 allocation and verify inner logical length/ID before decode | Oversized/mismatched segment tests |
| Restart needed interoperable durable state instead of volatile session counters | Exact 768-byte checkpoint, ordered role/service/output/stage bindings, prefix hash and STATUS-first recovery | Independent vectors and actual interrupted transfer switching both language implementations |
| Planning/apply gaps could mutate state before a response was safely prepared | Typed prepare→validate/seal→one durable apply→send transaction | Invalid response prevents apply; injected apply/recovery failures |
| Final basis slice could differ for a source shorter than its supplied basis | Use the matching bounded logical segment slice, prehash complete basis independently | Longer basis and short final segment in unit and live interop tests |
| Preexisting outputs or link-before-journal crashes could be confused | No-replace publication and same-inode-only recovery; full-content committed revalidation | Different-inode conflict, link-before-metadata and changed-stage tests |
| Python accepted a no-basis manifest despite a receiver-configured basis | Enforce exact basis-presence policy consistently with Rust | Independent reproduction now returns REJECTED, no checkpoint/output |
| Reopened committed state could turn an unrelated CONFLICT/CLOSE into apparent success | Require matching successfully applied COMMITTED affirmation in this invocation | Independent reproduction and both implementation outcome guards |
| Rust could turn a later fatal carrier error into failure after durable acceptance | Preserve affirmed success for transport errors; retain actual plan/apply/revalidation errors | Positive fatal-I/O and negative revalidation tests |
| Rust BEGIN missed an output-name recheck between planning and apply | Recheck absence before creating PREPARING metadata or a stage | Name appears after prepare; existing file remains untouched |
| Rust receiver telemetry always reported zero encoded bytes | Count only QLO5 payload bytes accepted during this invocation; check overflow before apply | Exact-length and restart accounting tests |
| Some copied golden constants still described the V4 namespace | Independently regenerate transcript vectors and IPv6 cookie HMAC; update object fixture hash | Full Rust/Python suites and independent vector checkers |
| README and current documents described V4 limits and omitted large-file behavior | New V5 contract, current commands and Shard Rush mapping; historical evidence retained | Local documentation-link and package-inventory checks |

## Review boundary

The focused release review found and reproduced the basis-policy and unrelated
committed-state outcome discrepancies. Their reproductions passed after the fixes.
It also inspected the slow-receipt path, preparation/application ordering, file
allocation bounds, deadline separation and owner guards. No remaining transfer-
integrity blocker was identified within that finite review. This statement does
not claim that all possible defects were found.

No Daybreak or external scan was launched. No new local fuzz/stress campaign was
used to complete V5. Existing fuzz tooling remains available through an explicit
workflow dispatch. The [validation record](../VALIDATION.md) identifies actual
checks and sizes; prior V4 fuzz results are historical evidence only.

## Deliberately retained boundaries

- Existing Internet routers require IP; experimental raw protocols can be blocked.
- Private keys and file contents are not encrypted at rest by this transport.
- Same-owner/root/ancestor control, filesystem rollback and uncertain remote
  filesystem semantics are outside the local checkpoint integrity boundary.
- No claim of arbitrary WAN speed, TCP/QUIC fairness, universal reachability,
  exhaustive vulnerabilities found, formal AKE proof or FIPS module validation.
- No transparent gateway for SSH/databases, automatic identity lifecycle,
  multipath, migration, NAT traversal, general compression or content-defined delta.
- Standardized cryptographic primitives do not independently audit their composition,
  providers, key erasure or complete application implementation.
