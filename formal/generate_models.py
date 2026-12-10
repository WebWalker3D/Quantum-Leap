#!/usr/bin/env python3
# SPDX-License-Identifier: CPAL-1.0
# Quantum Leap. Original Developer: Blaine Bouvier, Copyright (c) 2026.
"""Generate explicit ProVerif scenarios; the checked files are committed too."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TEMPLATE = ROOT / "qlp5_suite2.pv.in"
KEM_BREAK = "reduc forall pk:kempublic, r:coins; breakkem(kct(pk,r)) = kss(pk,r)."
DH_BREAK = "reduc forall a:scalar, b:scalar; breakdh(share(a),share(b)) = dh(a,share(b))."
VERIFY_SERVER = "let (=suite2,=serverSignature,=t0,=pin(pkS)) = verify(ssig,pkS) in"
VERIFY_CLIENT = "let (=suite2,=clientSignature,=th,=pin(pkC),=pin(pkS)) = verify(csig,pkC) in"
SCENARIOS = {
    "baseline": {},
    "kem_compromised": {"breaks": KEM_BREAK},
    "x25519_compromised": {"breaks": DH_BREAK},
    "both_components_compromised": {"breaks": KEM_BREAK + "\n" + DH_BREAK},
    "server_identity_precompromised": {"pre": "out(net,skS);"},
    "client_identity_precompromised": {"pre": "out(net,skA);"},
    "all_identities_precompromised": {"pre": "out(net,(skA,skB,skS));"},
    "identities_postcompromised": {"post": "| (phase 1; out(net,(skA,skB,skS)))"},
    "kem_and_identities_postcompromised": {"breaks": KEM_BREAK, "post": "| (phase 1; out(net,(skA,skB,skS)))"},
    "x25519_and_identities_postcompromised": {"breaks": DH_BREAK, "post": "| (phase 1; out(net,(skA,skB,skS)))"},
    "ephemeral_postcompromised": {
        "client_post": "; phase 1; out(net,(kemC,xC))",
        "bounded_witness": True,
    },
    "mutant_no_client_signature": {"verify_client": "(* MUTANT: skipped pinned client signature verification. *)"},
    "mutant_no_server_signature": {"verify_server": "(* MUTANT: skipped pinned server signature verification. *)"},
}


def render_models():
    """Return deterministic complete model text without changing any files."""
    text = TEMPLATE.read_text()
    models = {}
    for name, config in SCENARIOS.items():
        values = {
            "SCENARIO": name,
            "COMPONENT_BREAKS": config.get("breaks", ""),
            "VERIFY_SERVER": config.get("verify_server", VERIFY_SERVER),
            "VERIFY_CLIENT": config.get("verify_client", VERIFY_CLIENT),
            "PRECOMPROMISE": config.get("pre", ""),
            "POSTCOMPROMISE": config.get("post", ""),
            "CLIENT_POST": config.get("client_post", ""),
        }
        model = text
        for key, value in values.items():
            model = model.replace("@" + key + "@", value)
        if "@" in model:
            raise ValueError("unexpanded template token")
        if config.get("bounded_witness"):
            # A concrete single-session trace suffices to demonstrate loss of
            # secrecy after both ephemeral secrets are recovered. Positive
            # scenarios retain all replicated roles; no unbounded theorem is
            # claimed for this deliberately bounded negative control.
            replacements = {
                "(!Client(skA,spk(skS),serviceA,carrierUdp))":
                    "Client(skA,spk(skS),serviceA,carrierUdp)",
                "      (!Client(skB,spk(skS),serviceA,carrierUdp)) |\n": "",
                "(!Server(skS,spk(skA),serviceA,carrierUdp))":
                    "Server(skS,spk(skA),serviceA,carrierUdp)",
                "      (!Server(skS,spk(skB),serviceA,carrierUdp)) |\n": "",
                "      (!Client(skA,spk(skS),serviceB,carrierIp)) |\n": "",
                "      (!Server(skS,spk(skA),serviceB,carrierIp)) |\n": "",
            }
            for before, after in replacements.items():
                if model.count(before) != 1:
                    raise ValueError("bounded-witness role no longer matches the template")
                model = model.replace(before, after)
            model = "(* BOUNDED NEGATIVE WITNESS: one client and one server session. *)\n" + model
        models[name] = model
    return models


def generate():
    (ROOT / "models").mkdir(exist_ok=True)
    for name, model in render_models().items():
        (ROOT / "models" / f"{name}.pv").write_text(model)
    print(f"Generated {len(SCENARIOS)} ProVerif scenarios.")


if __name__ == "__main__":
    generate()
