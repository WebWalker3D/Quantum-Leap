#!/usr/bin/env python3
# SPDX-License-Identifier: CPAL-1.0
# Quantum Leap. Original Developer: Blaine Bouvier, Copyright (c) 2026.
"""Run real ProVerif scenarios and require both proofs and expected attacks.

Unknown/unproved, timeout, malformed output and an unexpected truth value fail.
A Completed reachability witness is required in every scenario.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

from generate_models import ROOT, SCENARIOS, generate, render_models

KEYS = ["client_secrecy", "server_secrecy", "data_lane_secrecy", "feedback_lane_secrecy",
        "server_authenticates_client", "client_has_server_confirmation",
        "server_auth_before_client_proof", "not_completed"]
SECURE = [True] * 7 + [False]
EXPECTED = {
    "baseline": SECURE,
    "kem_compromised": SECURE,
    "x25519_compromised": SECURE,
    "identities_postcompromised": SECURE,
    "kem_and_identities_postcompromised": SECURE,
    "x25519_and_identities_postcompromised": SECURE,
    "both_components_compromised": [False,False,False,False,True,False,True,False],
    "server_identity_precompromised": [False,True,False,False,True,False,False,False],
    "client_identity_precompromised": [True,False,True,True,False,True,True,False],
    "all_identities_precompromised": [False,False,False,False,False,False,False,False],
    "ephemeral_postcompromised": [False,False,False,False,True,True,True,False],
    "mutant_no_client_signature": [True,False,True,True,False,False,True,False],
    "mutant_no_server_signature": [False,True,False,False,True,False,False,False],
}

QUERY_PATTERNS = [
    rf"RESULT not attacker_bitstring\({name}\[\]\) is (?:true|false)\."
    for name in ("client_payload", "server_payload", "data_payload", "feedback_payload")
] + [
    r"RESULT inj-event\(ServerAccepted\((?P<ctx>ctx(?:_\d+)?),(?P<kc>kc(?:_\d+)?),(?P<ks>ks(?:_\d+)?)\)\) ==> inj-event\(ClientAuth\((?P=ctx),(?P=kc),(?P=ks)\)\) is (?:true|false)\.",
    r"RESULT inj-event\(ClientAccepted\((?P<ctx>ctx(?:_\d+)?),(?P<kc>kc(?:_\d+)?),(?P<ks>ks(?:_\d+)?)\)\) ==> inj-event\(ServerAccepted\((?P=ctx),(?P=kc),(?P=ks)\)\) is (?:true|false)\.",
    r"RESULT event\(ClientAuth\(\((?P<hello>hello(?:_\d+)?),ctx(?:_\d+)?\),kc(?:_\d+)?,ks(?:_\d+)?\)\) ==> event\(ServerHello\((?P=hello)\)\) is (?:true|false)\.",
    r"RESULT not event\(Completed\) is (?:true|false)\.",
]
# ProVerif may add exactly the corresponding non-injective statement after
# an injectivity failure. Keep its identity/context/key bindings intact too.
SUPPLEMENTS = [re.compile(pattern.replace(r"RESULT inj-event\(", r"RESULT \(even event\(")
                         .replace(r" ==> inj-event\(", r" ==> event\(") + r"\)")
               for pattern in QUERY_PATTERNS[4:6]]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_results(log: bytes):
    # A falsified injective query can add a non-injective explanation. It is
    # not a ninth query. Ignore only this recognized complete form; unknown
    # RESULT lines remain visible and fail validation.
    lines = [line for line in log.decode(errors="replace").splitlines()
             if line.startswith("RESULT ")
             and not any(pattern.fullmatch(line) for pattern in SUPPLEMENTS)]
    values = []
    for line in lines:
        match = re.search(r" is (true|false)\.$", line)
        values.append(match.group(1) == "true" if match else None)
    return lines, values


def evaluate(name: str, exit_code, log: bytes):
    lines, values = parse_results(log)
    late = bool(SCENARIOS[name].get("post") or SCENARIOS[name].get("client_post"))
    patterns = [pattern.replace("attacker_bitstring", "attacker_bitstring_p1")
                if late else pattern for pattern in QUERY_PATTERNS]
    exact_queries = len(lines) == len(KEYS) and all(
        re.fullmatch(pattern, line) is not None for pattern, line in zip(patterns, lines)
    )
    passed = type(exit_code) is int and exit_code == 0 and exact_queries and values == EXPECTED[name]
    return passed, lines, values


def require_complete_scenarios(records):
    if type(records) is not list or any(type(record) is not dict for record in records):
        raise ValueError("invalid scenario records")
    names = [record.get("scenario") for record in records]
    if (len(names) != len(SCENARIOS) or any(type(name) is not str for name in names)
            or len(set(names)) != len(names) or set(names) != set(SCENARIOS)):
        raise ValueError("release evidence must contain the complete unique scenario set")


def exact_verdict_map(value, expected):
    return (type(value) is dict and set(value) == set(KEYS)
            and all(type(value[key]) is bool and value[key] is expected[key] for key in KEYS))


def verify_recorded(output: Path) -> bool:
    """Read-only evidence checks; never substitutes for a fresh proof run."""
    summary = json.loads((output / "summary.json").read_text())
    if type(summary) is not dict:
        raise ValueError("invalid evidence manifest")
    records = summary.get("scenarios")
    require_complete_scenarios(records)
    if summary.get("all_passed") is not True:
        raise ValueError("manifest does not record a complete successful matrix")
    if not str(summary.get("tool", "")).startswith("Proverif 2.05."):
        raise ValueError("unexpected recorded prover version")
    if re.fullmatch(r"[0-9a-f]{64}", str(summary.get("tool_binary_sha256", ""))) is None:
        raise ValueError("invalid prover executable hash")
    if summary.get("template_sha256") != sha256((ROOT / "qlp5_suite2.pv.in").read_bytes()):
        raise ValueError("recorded template differs from current source")
    generated = render_models()
    for record in records:
        name = record["scenario"]
        if record.get("model") != f"models/{name}.pv" or record.get("stdout_gzip") != f"{name}.log.gz":
            raise ValueError(f"unexpected evidence path: {name}")
        model = ROOT / "models" / f"{name}.pv"
        model_bytes = model.read_bytes()
        if model_bytes != generated[name].encode():
            raise ValueError(f"recorded model differs from current generation: {name}")
        log = gzip.decompress((output / f"{name}.log.gz").read_bytes())
        if record.get("model_sha256") != sha256(model_bytes):
            raise ValueError(f"recorded model differs: {name}")
        if record.get("stdout_sha256") != sha256(log):
            raise ValueError(f"recorded proof output differs: {name}")
        passed, lines, values = evaluate(name, record.get("exit_code"), log)
        if not passed:
            raise ValueError(f"proof result failed, missing or unknown: {name}")
        if (record.get("passed") is not True or record.get("failure") is not None
                or record.get("result_lines") != lines
                or not exact_verdict_map(record.get("expected"), dict(zip(KEYS, EXPECTED[name])))
                or not exact_verdict_map(record.get("observed"), dict(zip(KEYS, values)))):
            raise ValueError(f"declared results disagree with proof output: {name}")
    print(f"Verified {len(records)} archived scenarios and their hashes; ProVerif was not rerun.")
    return True


def check_one(name: str, proverif: str, timeout: int, output: Path) -> dict:
    model = ROOT / "models" / f"{name}.pv"
    model_hash = sha256(model.read_bytes())
    started = time.monotonic()
    failure = None
    try:
        result = subprocess.run([proverif, str(model)], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=timeout, check=False)
        log, returncode = result.stdout, result.returncode
    except subprocess.TimeoutExpired as exc:
        log = exc.stdout or b""
        returncode = None
        failure = f"timeout after {timeout}s"
    passed, lines, values = evaluate(name, returncode, log)
    expected = EXPECTED[name]
    if sha256(model.read_bytes()) != model_hash:
        passed = False
        failure = "model source changed during the prover invocation"
    if not passed and failure is None:
        failure = f"exit={returncode}; expected={expected!r}; actual={values!r}; queries={len(lines)}"
    log_path = output / f"{name}.log.gz"
    log_path.write_bytes(gzip.compress(log, compresslevel=9, mtime=0))
    record = {
        "scenario": name, "passed": passed, "failure": failure,
        "model": str(model.relative_to(ROOT)), "model_sha256": model_hash,
        "exit_code": returncode, "elapsed_seconds": round(time.monotonic()-started,3),
        "expected": dict(zip(KEYS,expected)), "observed": dict(zip(KEYS,values)),
        "result_lines": lines, "stdout_gzip": log_path.name, "stdout_sha256": sha256(log),
    }
    print(f"{name}: {'PASS' if passed else 'FAIL'} ({record['elapsed_seconds']}s)", flush=True)
    if failure:
        print(failure, flush=True)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proverif", default="proverif")
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--scenario", action="append", choices=sorted(SCENARIOS))
    parser.add_argument("--output", type=Path, default=ROOT / "results")
    parser.add_argument("--verify-recorded", action="store_true",
                        help="check complete archived output hashes/verdicts without rerunning proofs")
    args = parser.parse_args()
    if args.verify_recorded:
        if args.scenario:
            parser.error("archived release verification requires the full matrix")
        try:
            verify_recorded(args.output)
        except (ValueError, OSError, KeyError, TypeError) as exc:
            parser.error(str(exc))
        return 0
    proverif = shutil.which(args.proverif)
    if proverif is None:
        parser.error("ProVerif is required; install it using the official instructions in README.md")
    if args.jobs < 1 or args.timeout < 1:
        parser.error("jobs and timeout must be positive")
    selected = args.scenario or list(SCENARIOS)
    if len(set(selected)) != len(selected):
        parser.error("duplicate scenarios are not allowed")
    generate()
    args.output.mkdir(parents=True,exist_ok=True)
    version = subprocess.run([proverif,"-help"],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                             check=False,timeout=10).stdout.decode(errors="replace").splitlines()[0]
    records = []
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = [pool.submit(check_one,name,proverif,args.timeout,args.output) for name in selected]
        for future in as_completed(futures):
            records.append(future.result())
    records.sort(key=lambda result:selected.index(result["scenario"]))
    complete = set(selected) == set(SCENARIOS)
    selected_passed = bool(records) and all(record["passed"] for record in records)
    summary = {"tool":version,"tool_binary_sha256":sha256(Path(proverif).read_bytes()),
               "template_sha256":sha256((ROOT/"qlp5_suite2.pv.in").read_bytes()),
               "all_passed":complete and selected_passed, "selected_passed":selected_passed,
               "complete_matrix":complete,"scenarios":records}
    (args.output/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    return 0 if selected_passed else 1


if __name__ == "__main__":
    sys.exit(main())
