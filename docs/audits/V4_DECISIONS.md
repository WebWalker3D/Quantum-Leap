# V4 recorded implementation decisions

These are the coordinator's rulings, in order. Costs describe what would need
reconsideration if a choice proves wrong. They do not imply unresolved findings
in the reviewed code. The [disposition](V4_REMEDIATION.md),
[protocol](../PROTOCOL_V4.md) and [performance record](../PERFORMANCE_V4.md) provide
the substantive scope and evidence.

| # | Decision and reason | Cost if wrong |
|---|---|---|
| 1 | Implement in an isolated worktree and publish under the existing repository authorization | Reversible branch/repository rework |
| 2 | Run separate parallel source/design audits before fixing the V4 contract | Reconciliation time if their proposals conflict |
| 3 | Choose 2048 positions, 400-byte payloads, 4096-record epochs, 65 MiB messages and 64 MiB objects | Wire redesign, memory or throughput regression; the coupled bounds require revalidation |
| 4 | Implement bounded coalescing and exact smaller-record repair without claiming PMTU discovery | Lower efficiency on changing paths; failure below the base size remains |
| 5 | Independently adapt Shard Rush's pipeline and verified recipes while preserving CPAL | Lower peak throughput than its multiple-TCP approach on some links |
| 6 | Explicitly defer partial resume, persistent cross-session deduplication and automatic identity lifecycle | Additional application reconciliation and future persistent-state work |
| 7 | Use three implementers with disjoint files and one integration owner | Coordination/review effort if interfaces diverge |
| 8 | Amend recovery to repair all independently proven holes and grow from acknowledged, currently charged post-timeout transmissions | Excess retransmission or congestion pressure if accounting is wrong; targeted charge/evidence tests and reruns required |
| 9 | Validate complete bundled DATA semantics before committing replay or epoch state | Additional receive-path complexity; old-cell and sibling regressions required |
| 10 | Close the carrier fragmentation-policy dependency during sequential IPv6/CLI integration | Carrier regression risk; actual socket-policy and native interoperation checks required |
| 11 | Overlap frozen-source review with measurement, withholding evidence approval until results arrived | Rerun/review reconciliation if an implementation change affects observations |
| 12 | Reuse unchanged V3 baselines and rerun corrected V4 with raw results and chronology disclosed | Temporal host bias; ranges and scheduling limits must accompany the narrow comparison |
| 13 | Preserve physical bundles and explicitly use 96-cell credit for the strict no-repair latency fixture after reproducing endpoint UDP queue overflow; keep production defaults and separate full-window checks | Narrower fixture coverage or remaining host-dependent failures; record the selected credit and retain default-credit interoperation/performance evidence |

The release workflow retains no unaddressed source-review findings. External
security assurance, real routed deployment, identity lifecycle and consistent
performance under delay variation remain open work, as the current reports state.
