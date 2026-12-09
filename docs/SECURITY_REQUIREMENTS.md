# V5 security requirements and implementation boundaries

The detailed contract is [PROTOCOL_V5.md](PROTOCOL_V5.md); the threat model is
[SECURITY.md](../SECURITY.md). These requirements apply to the supported profile.

- Use established ML-KEM-768, ML-DSA-65, AES-256-GCM and SHA-384 HKDF/HMAC primitives;
  do not invent cryptographic mathematics or permit silent downgrade.
- Require distinct explicitly pinned identities, carrier/service/role binding,
  mutual proof and confirmation before application DATA.
- Bound unauthenticated contexts, expensive work, framing, fragments and deadlines.
  A cookie is return reachability, not peer identity.
- Reserve each encryption nonce once; cache exact retry images. Enforce replay,
  epoch retention, failed-tag and total-record bounds.
- Keep receiver credit independent of aggregate congestion/pacing. Count physical
  transmissions correctly and apply a time guard before declaring reordered data lost.
- Enforce the file request allocation bound before DATA0 admission and the logical
  segment bound before QLO5 reconstruction. No peer-selected local paths or bases.
- Bind a durable file operation to the full manifest, ordered peers, service,
  output parent/name, stage inode and verified durable prefix.
- Separate preparation, response sealing, durable application and receipt release.
  No disk-success claim before the required file and directory synchronization.
- Require matching current-invocation COMMITTED affirmation before final receive
  success; preserve that success across later transport errors while surfacing
  actual application/revalidation failures.
- Publish without replacement; recover a link-before-journal crash only through
  the same inode. Leave unknown files and conflicting destinations untouched.
- Restart with fresh authenticated sessions; never persist old traffic keys or
  nonces in the file checkpoint. Verify source prefixes before resume.
- Keep work and memory bounded, with separate phase and optional overall deadlines,
  finite receipt opportunities and finite no-progress reconciliation.
- Preserve typed uncertainty and diagnostic operation/offset information.
- Retain ownership/noncopy/reentry guards and whole-operation carrier exclusivity.
- Keep documentation and validation tied to actual source. An internal review,
  short test run or standards-based primitive does not imply an audited protocol.

External construction review, independent sustained stateful fuzzing, routed WAN
and fairness measurements, side-channel review, full secret-erasure guarantees and
identity lifecycle automation remain outside the current assurance claim.
