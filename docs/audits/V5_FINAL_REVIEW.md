# V5 focused independent release review

Date: 2026-12-09. Reviewed restored working-tree implementation in
`the restored Quantum-Leap worktree` while root completed integration.
This was a finite code review plus scoped regression reproduction, not an
external security audit, formal proof, Daybreak scan, fuzz or stress campaign.
Production source was read-only for this reviewer; root and file owner applied fixes.

## Findings and disposition

| Finding | Consequence | Evidence / disposition |
|---|---|---|
| Python ignored receiver-configured basis when manifest had no basis flag; Rust required an exact presence match | Language-dependent acceptance policy; receiver's explicit option could silently be ignored | Independently reproduced with real Store and source. `data/v5-repro-basis-policy.py` initially exit 1, observed ABSENT(0); after root fix exit 0, observed REJECTED(4). |
| An already committed Store could report accepted completion after only serving a different manifest as CONFLICT and then seeing CLOSE/None | Receiver outcome incorrectly associated an unrelated exchange with the prior stored operation | `data/v5-repro-committed-conflict-close.py` uses real durable publication/reopen/planning and only substitutes the listener. Initially returned old operation `dbed...` for `7a...`, exit 1. After root fix stop_on_close=False, FileReceiveError, exit 0. Rust owner applied corresponding affirmation gate. |
| Rust preserved postcommit success only for timeout/WouldBlock transport errors | A later carrier failure could misreport a completed durable acceptance as failed | Control-flow finding in receive_file_on. Owner added receive_error handling requiring a matching successful COMMITTED affirmation and no application failure; actual committed Store + ConnectionReset and negative cases pass. |
| Rust BEGIN apply did not recheck output absence before durable state writes | A destination created after plan/open could produce misleading RECEIVING and unnecessary state before later conflict | Owner added check before PREPARING/stage creation and a scoped regression: existing destination unchanged, state contains lock only. |
| Rust receiver FileReceipt encoded_size was hardcoded zero | Public metadata discrepancy with Python; no content-integrity failure | Owner now tracks invocation-local accepted QLO5 payload bytes, with overflow checked during planning and assignment after the durable checkpoint. Basis-tail and resumed-tail regressions assert exact counts; owner reports 17 file tests and Clippy pass. |

## Positive checks

The inspected implementations contain:

- Dedicated reserved file service and maximum 8,393,096 encoded bytes enforced
  on DATA zero before file-request allocation.
- Inner object operation ID/logical-size precheck before object decoding, bounded
  8 MiB logical segment, u64 manifest offsets, checked canonical segment extents.
- Role-bound deterministic operation IDs, exact manifest responses, local verified
  prefix before resume, bounded reconciliation and rejected offset/phase regression.
- Source/basis prehashing and mutation checks, bounded matching slices for a
  longer basis and short final source segment.
- Exact portable QLC5 geometry, anchored state/output descriptors, durable
  checkpoint replacement, no-overwrite publication and retained same-inode link
  for crash reconciliation.
- Full staged-content hash before COMMIT and before a COMMITTED affirmation.
- A response preparation/sealing phase before the synchronous durability action,
  with no receipt transmission until the action succeeds.
- Fresh request sessions instead of restoring old traffic state from disk.
- File-only passive terminal-receipt waiting after six DATA attempts, plus bounded
  proactive exact cached receipt retries. Normal message retry policy is unchanged.
- Separate listener admission horizon and selected request phase, capped by the
  original optional overall end; only matching completed COMMITTED responses
  refresh the final recovery horizon.
- Noncopyable, same-thread/process Python FileSender/FileReceiver state and a
  whole-file sender socket lease. Listener request reentry is rejected.

Independently ran optimized `test_file_transport`: 10 tests passed. This includes
virtual-time 200-second receipt arrival with exactly six DATA writes, delayed
receipt recovery, unchanged hard deadline, bounded exact proactive retries,
allocation bound, ownership/reentry, two live requests, response preparation
failure, reordering guard, and full selected phase after a short idle horizon.
It is targeted evidence for those mechanisms, not a multi-minute real-disk run.
Root separately reported actual Rust/Python 17-byte transfer and 24 MiB+17
basis-backed interruption at 8 MiB with both implementations switched on restart.
Those root results were not counted as this reviewer's independent executions.

## Remaining scope

No new transfer-integrity blocker was found in this finite review after the
listed fixes. Integrated test, package and publication outcomes are recorded in
[VALIDATION.md](../VALIDATION.md). Actual tested file sizes must stay
separate from synthetic >4 GiB grammar vectors and configured 1 TiB quota.
Previously stated external-audit, sustained-fuzz, WAN, fairness, at-rest encryption,
filesystem trust and secret-erasure limitations remain.
