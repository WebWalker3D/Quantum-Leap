# Quantum Leap Firewall Implementation Plan

**Goal:** Make Quantum Leap a firewall engine for ordinary IP and native QL.

**Architecture:** One QL-owned policy and state engine with Linux packet queue
and authenticated QLS6 inputs. Kernel hooks deliver packets; QL decides verdicts.

**Tech Stack:** Python 3.11+, existing QL 6.2.3 crypto/session implementation,
Linux NFQUEUE, nft only for packet delivery hooks.

**Spec:** `docs/superpowers/specs/2026-12-10-quantum-leap-firewall-design.md`.

## Global constraints

CPAL-1.0; default deny; no host network changes during development; no new crypto;
no fake native identity based on UDP headers; bounded state and fail-closed errors.

## Work items

- [x] Packet parser, policy validator, stateful engine, native session guard and
  focused adversarial tests in firewall_packet.py, firewall.py, test_firewall.py.
- [x] Linux NFQUEUE adapter, hook renderer and adapter tests in firewall_queue.py
  and test_firewall_queue.py. Real isolated queue harness and mandatory CI job added;
  local kernel execution is blocked by NETLINK_NETFILTER permissions (exit 77).
- [x] Native QLS6 admission/frame hooks, opt-in QLServe path, real suite-2 tests.
- [x] CLI, examples, install/operating guide, reproducible demo and integration
  test harness. Run the firewall suite and relevant existing QL regressions.
- [ ] Independent review, resolve concrete findings, commit and deliver a feature
  branch/draft PR with exact tested scope and remaining limitations.

Review and local commits are complete. Final local suite: 617 tests, no failures,
12 environment/build skips; all 83 firewall tests pass with Python assertions
disabled. GitHub publication was blocked by automatic approval review because
the build request did not explicitly authorize uploading the implementation.
Publishing the branch/draft PR and executing the kernel CI gate await that approval.

## Review focus

- Fragments, IPv6 extension headers and malformed transport lengths fail closed.
- Forged ACK/UDP replies cannot inherit unrelated state or wrong hook scope.
- Proven QL peers still require policy admission; QLP5 bytes alone grant nothing.
- Every QL connection creation, close and reconnect carries/releases its guard.
- Queue errors, missing daemon and full queues never become automatic accepts.
