# QLP5 suite 2: executable symbolic analysis

This directory contains the **executed ProVerif 2.05 analysis for Quantum Leap
6.2.3**, together with its generated models, complete compressed proof output
and a machine-readable result manifest. It analyzes the suite-2 construction
introduced in 6.2.2. It does not implement a second handshake or change the
wire protocol.

The result is conditional symbolic evidence. It is not a computational proof
of the HKDF combiner, a proof about the Rust/Python source code, a security
audit by an external organization, or a whole-stack security certification.
The [construction and implementation review](../docs/audits/V6_2_3_HANDSHAKE_REVIEW.md)
connects the model to the implementation and records the findings corrected
during review.

## Run the analysis

Install [ProVerif 2.05 using its official instructions](https://bblanche.gitlabpages.inria.fr/proverif/install.html).
For an existing OCaml/opam environment, `opam install proverif.2.05` is one
supported route. Alternatively, build the official source with OCaml using
`./build -nointeract`. The proof tool is a development dependency; it is not
bundled with Quantum Leap or needed by its users at runtime.

From the repository root:

```bash
python formal/check_models.py --proverif proverif --jobs 2
```

The command generates all model files, runs the actual prover, checks every
expected result, and writes `formal/results/summary.json` plus full
`*.log.gz` outputs. Each scenario has a configurable 600-second default
limit. An unknown result, timeout, nonzero tool exit, missing query, unexpected
proof or unexpected attack fails the command. An expected attack is part of
the test: accepting a broken model as secure would also fail the command.

For one scenario or a separate output directory:

```bash
python formal/check_models.py --scenario baseline --output /tmp/ql-formal-baseline
python formal/check_models.py --scenario mutant_no_client_signature --output /tmp/ql-formal-mutant
```

`--proverif /absolute/path/to/proverif` selects a locally built executable.
`--jobs 1` lowers resource use. Run the complete default matrix for a release;
a selected scenario produces only a partial manifest, with `all_passed: false`
even if its `selected_passed` result is true.

To check that archived outputs still match their model hashes and expected
verdicts:

```bash
python formal/check_models.py --verify-recorded
```

That last command **does not run ProVerif** and is not evidence of a new proof
run. It requires the complete unique scenario set, checks that every model
matches the current template/generator, and validates the retained evidence.
The result manifest records the tool
version, executable hash, template hash, per-model hash, tool exit code,
elapsed time, exact result lines and hash of each uncompressed output.

The tool used for the retained run was built from the
[official ProVerif 2.05 source archive](https://bblanche.gitlabpages.inria.fr/proverif/proverif2.05.tar.gz),
SHA-256:

```text
4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4
```

It was compiled locally with OCaml 4.13.1. The executable hash is recorded in
the manifest; a different compiler or platform may legitimately produce a
different executable hash. The models and expected results, rather than that
particular machine binary, are the portable deliverable.

## What is modeled

The active attacker controls a public channel: messages may be intercepted,
replayed, replaced, delayed or withheld. Client and server roles are replicated
without a session bound in all positive proof cases and the identity/signature
negative cases. The explicitly labeled ephemeral-disclosure negative control
uses one completed client/server execution to exhibit the expected loss of
confidentiality; its scope is a bounded witness, not an unbounded theorem.
The replicated cases have two distinct pinned client principals and
one pinned server principal, with one shared application/carrier context and
a second distinct application/carrier context. This allows client-identity
confusion and context substitution to be tested at the acceptance events.

Each fresh client role creates independent symbolic SID, nonce, ML-KEM secret
key and X25519 scalar. Each fresh server role creates a new nonce, KEM
encapsulation randomness and X25519 scalar. The two shared components enter
the model's KDF as the ordered pair `(ML-KEM secret, X25519 secret)`. With the
fixed 32-byte lengths enforced by the implementation, this represents the
specified 64-byte concatenation without an ambiguity of field boundaries.

The following dependency chain is present in the model:

1. `t0` binds the suite, INIT/SERVER message roles, SID, original client hello,
   carrier, service, client nonce, client KEM/X25519 shares, server nonce and
   server KEM/X25519 contributions.
2. The server signature binds its explicit role/domain, `t0` and pinned server
   identity. `th` includes that signature. The client verifies the signature
   and server Finished before generating its identity proof.
3. The client signature binds its role/domain, `th` and both ordered identity
   pins. Client Finished binds `th` and that signature. AUTH is authenticated
   encryption under its dedicated KDF label and header/transcript AAD.
4. The final transcript includes `th`, server Finished and the complete AUTH
   ciphertext. Separate labels derive the client and server traffic roots.
5. The server accepts only after checking AUTH, client Finished and the pinned
   client signature. The client accepts only after an authenticated server
   ESTABLISHED confirmation at the expected record context.
6. Modeled QLS6 DATA/FEEDBACK root derivations include suite, base SID and the
   fixed session context in the exporter salt, with separate lane labels.

The server signature intentionally does not bind the configured client pin.
Consequently, the model does not ask the server-hello event to certify an
already-authenticated client identity. Both identity pins are included in the
accepted-session agreement queries, after AUTH and ESTABLISHED.

The attacker also receives **suite-1 signature oracles** for arbitrary
transcript values under the same identities. These are deliberately more
permissive than actual suite-1 handshakes. Suite-2 role/domain separation must
prevent those signatures from being reused as suite-2 authentication. This
is a symbolic cross-suite substitution check. It is not a proof that every
CLI, trust store or worker propagates policy correctly; those paths need
runtime regressions.

## Queries and interpretation

Every scenario contains the same eight queries. Their exact outputs are in
[the result manifest](results/summary.json).

| Query | Meaning |
|---|---|
| `client_secrecy` | An attacker cannot recover the client payload probe emitted only after client acceptance. |
| `server_secrecy` | An attacker cannot recover the server payload probe emitted after server acceptance. |
| `data_lane_secrecy` | An attacker cannot recover a probe encrypted using the derived DATA lane root. |
| `feedback_lane_secrecy` | An attacker cannot recover a probe encrypted using the derived FEEDBACK lane root. |
| `server_authenticates_client` | Each accepted server session has a distinct preceding client AUTH event agreeing on both identities, context and directional roots. |
| `client_has_server_confirmation` | Each accepted client session has a distinct preceding server acceptance with that same agreement. |
| `server_auth_before_client_proof` | Every client identity-proof event has a preceding honest server-hello event for its server identity/transcript/context. |
| `not_completed` | This deliberately asks whether completion is unreachable. It must be **false**, with a completion witness. |

A true secrecy or correspondence query is the desired result for an
uncompromised construction. A false result for `not_completed` is also
required: secrecy alone would be uninformative if a modeling error prevented
any handshake from completing. ProVerif's false results in the negative
scenarios are reconstructed attacks, not a timeout or an inconclusive result.

The events concern handshake acceptance. They do not claim exactly-once
application effects, durable file publication or general traffic replay
protection. Those are different state machines.

## Compromise and negative-control matrix

The matrix contains 13 scenarios and 104 expected query outcomes. `S` below
means all four payload probes remain secret. All complete runs must also
produce the expected completion witness.

| Scenario | Secrecy expectation | Authentication expectation |
|---|---|---|
| `baseline` | S | All three correspondences hold. |
| `kem_compromised` | S | All three hold with X25519 still ideal. |
| `x25519_compromised` | S | All three hold with ML-KEM still ideal. |
| `both_components_compromised` | All four fail. | Server still requires the client signature, but an attacker can forge server confirmation after recovering both exchange secrets. |
| `server_identity_precompromised` | Client and lane probes fail; the honest server probe remains secret. | Client/server confirmation and server-before-proof guarantees fail. |
| `client_identity_precompromised` | Server probe fails; the client and lane probes remain secret. | Server authentication of that client fails. |
| `all_identities_precompromised` | All four fail. | All three fail. This also models unrestricted signature forgery for the protocol's honest identities. |
| `identities_postcompromised` | S | Historical completed-session correspondences hold. |
| `kem_and_identities_postcompromised` | S | Same, with ML-KEM compromised from the start and signing keys disclosed later. |
| `x25519_and_identities_postcompromised` | S | Same, with X25519 compromised from the start and signing keys disclosed later. |
| `ephemeral_postcompromised` | All four fail. | Historical acceptance correspondences remain true. Retaining/recovering both client ephemeral secrets defeats past-session confidentiality. |
| `mutant_no_client_signature` | Server probe fails. | Both identity-agreement correspondences fail. A valid AUTH tag/Finished is insufficient to authenticate the pinned client. |
| `mutant_no_server_signature` | Client and lane probes fail. | Client confirmation and server-before-proof fail. Finished alone is insufficient to authenticate the pinned server. |

The component-compromise destructors give the attacker every KEM secret from
its ciphertext, or every DH secret from the corresponding public shares.
They leave the other component and the authentication primitive ideal. This
models loss of confidentiality of that exchange component, not arbitrary
memory corruption in a cryptographic library.

The late-identity-compromise scenarios use ProVerif's phase mechanism. All
honest handshakes and probe emissions occur in phase 0; phase 1 publishes all
long-term signing keys. Incomplete phase-0 handshakes no longer advance. No
phase-1 sessions are started. This checks secrecy of completed, recorded
sessions after later signing-key exposure with ephemerals unavailable. It
does not establish post-compromise security, recovery after compromise,
security of sessions started with already-compromised identity keys, or any
claim about when a running implementation erases physical memory.

The bounded ephemeral-disclosure negative control publishes both client
ephemeral secrets after client completion. Its expected confidentiality
failures make the erasure assumption visible. An initial replicated version
of this negative control exceeded the local 600-second limit; that timeout is
not counted as a proof or attack result. The retained single-session model
was then executed successfully to obtain the concrete disclosure witness.

## Assumptions and limits

ProVerif analyzes the symbolic primitives declared in the model. Hashing,
signatures, MACs and AEAD are ideal except for the explicitly enabled
compromise rules. The KDF is an ideal, domain-separated constructor: unknown
input components cannot be canceled, inverted or recovered through related
outputs. **That is an assumption of this analysis, not a proof that actual
HKDF-SHA384 has every required robust-combiner property.** The interpretation
of the either-component cases is conditional on that assumption and on the
uncompromised component retaining suitable security under malicious peer
inputs and joint use.

The DH theory includes the commutativity equation required for honest
X25519 agreement. It does not model the full field algebra, scalar clamping,
low-order points, high-bit aliases, noncanonical encodings or provider errors.
The KEM theory models agreement and selected global compromise, not ML-KEM's
coefficient checks or implicit rejection behavior. Actual validation of these
cases remains part of the independent vectors and negative/runtime tests.

Tuples represent unambiguous, fixed-layout fields. There is no byte parser,
fragment reassembly, record-size calculation, integer overflow, allocator,
filesystem or native network socket in this model. The cookie is a public
context field whose transcript binding is retained; return-path validation,
DoS budgets, timers and reachability through middleboxes are not analyzed.

Fresh `new` values and single-pass role continuations assume sound randomness
and the one-encryption/one-activation owner discipline. The model does not
prove real nonce uniqueness under crashes, forks, copies, uncertain provider
failures or retransmission bugs. It also omits QLS6 OPEN/READY retransmission
ownership, lane SID byte encodings, record ratchets/replay windows, file
receipts, revocation, authorization, metadata leakage and timing/memory side
channels. The exporter root calculation is modeled; the complete QLS6 state
machine is not.

The result must not be presented as a proof of TLS equivalence, FIPS validation,
constant-time execution, memory erasure, anonymous clients or external audit.
The release preserves these limits in its security documentation.

## Files

- `qlp5_suite2.pv.in`: common model template, with explicit compromise and
  mutant insertion points.
- `generate_models.py`: deterministic scenario generation.
- `models/*.pv`: complete, directly runnable models for independent inspection.
- `check_models.py`: strict execution/result checking and optional archived
  evidence validation.
- `test_checker.py`: no-prover regressions for unknown verdicts, phase binding,
  incomplete manifests, exact query counts, declared-result consistency and
  evidence hashes; run `python -m unittest discover -s formal -p test_checker.py`.
- `results/summary.json`: machine-readable results and hashes.
- `results/*.log.gz`: complete output from each executed prover invocation.

The [official ProVerif manual](https://bblanche.gitlabpages.inria.fr/proverif/manual.pdf)
explains correspondence queries, attack traces, phases, and the limits of its
Diffie-Hellman equational model. The models here are project-authored CPAL-1.0
work; ProVerif itself is separately distributed under its upstream license.
