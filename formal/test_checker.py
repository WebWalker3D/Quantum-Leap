#!/usr/bin/env python3
# SPDX-License-Identifier: CPAL-1.0
# Quantum Leap. Original Developer: Blaine Bouvier, Copyright (c) 2026.
"""Regression tests for proof-output/evidence validation; no prover is invoked."""
import gzip
import json
import re
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check_models as checker

BASELINE_RESULTS = b'''RESULT not attacker_bitstring(client_payload[]) is true.
RESULT not attacker_bitstring(server_payload[]) is true.
RESULT not attacker_bitstring(data_payload[]) is true.
RESULT not attacker_bitstring(feedback_payload[]) is true.
RESULT inj-event(ServerAccepted(ctx,kc,ks)) ==> inj-event(ClientAuth(ctx,kc,ks)) is true.
RESULT inj-event(ClientAccepted(ctx,kc,ks)) ==> inj-event(ServerAccepted(ctx,kc,ks)) is true.
RESULT event(ClientAuth((hello,ctx),kc,ks)) ==> event(ServerHello(hello)) is true.
RESULT not event(Completed) is false.
'''


class CheckerTests(unittest.TestCase):
    def test_valid_results_include_reachability_witness(self):
        self.assertTrue(checker.evaluate("baseline", 0, BASELINE_RESULTS)[0])
        dead = BASELINE_RESULTS.replace(b"not event(Completed) is false",b"not event(Completed) is true")
        self.assertFalse(checker.evaluate("baseline",0,dead)[0])

    def test_supplement_is_not_an_extra_query(self):
        supplement = (b"RESULT (even event(ClientAccepted(ctx,kc,ks)) ==> "
                      b"event(ServerAccepted(ctx,kc,ks)) is false.)\n")
        log = BASELINE_RESULTS + supplement
        self.assertEqual(checker.parse_results(log),checker.parse_results(BASELINE_RESULTS))

    def test_unknown_or_unproved_verdict_fails(self):
        unknown = BASELINE_RESULTS.replace(b"client_payload[]) is true.",b"client_payload[]) cannot be proved.")
        self.assertFalse(checker.evaluate("baseline",0,unknown)[0])
        extra = BASELINE_RESULTS + b"RESULT (unknown extra result)\n"
        self.assertFalse(checker.evaluate("baseline",0,extra)[0])

    def test_missing_extra_reordered_or_wrong_queries_fail(self):
        lines = BASELINE_RESULTS.splitlines(keepends=True)
        cases = [b"".join(lines[:-1]), BASELINE_RESULTS + lines[0],
                 b"".join([lines[1],lines[0],*lines[2:]]),
                 BASELINE_RESULTS.replace(b"client_payload",b"unrelated_secret")]
        for log in cases:
            with self.subTest(log=log[:65]):
                self.assertFalse(checker.evaluate("baseline",0,log)[0])

    def test_correspondence_arguments_preserve_agreement(self):
        changes = [
            (b"==> inj-event(ClientAuth(ctx,kc,ks))",b"==> inj-event(ClientAuth(other_context,other_kc,other_ks))"),
            (b"==> inj-event(ServerAccepted(ctx,kc,ks))",b"==> inj-event(ServerAccepted(ctx,ks,kc))"),
            (b"==> event(ServerHello(hello))",b"==> event(ServerHello(unrelated_hello))"),
            (b"event(ClientAuth((hello,ctx),kc,ks))",b"event(ClientAuth(hello))"),
        ]
        for before, after in changes:
            with self.subTest(after=after):
                self.assertFalse(checker.evaluate("baseline",0,BASELINE_RESULTS.replace(before,after))[0])
        unrelated = (BASELINE_RESULTS + b"RESULT (even event(ClientAccepted(ctx,kc,ks)) ==> "
                     b"event(ServerAccepted(other_context,kc,ks)) is false.)\n")
        self.assertFalse(checker.evaluate("baseline",0,unrelated)[0])

    def test_nonzero_timeout_and_boolean_exit_codes_fail(self):
        for code in (1,2,-9,None,False):
            with self.subTest(code=code):
                self.assertFalse(checker.evaluate("baseline",code,BASELINE_RESULTS)[0])

    def test_late_compromise_requires_phase_one_secrecy_queries(self):
        late = BASELINE_RESULTS.replace(b"attacker_bitstring(",b"attacker_bitstring_p1(")
        self.assertTrue(checker.evaluate("identities_postcompromised",0,late)[0])
        self.assertFalse(checker.evaluate("identities_postcompromised",0,BASELINE_RESULTS)[0])
        self.assertFalse(checker.evaluate("baseline",0,late)[0])

    @staticmethod
    def archive(output):
        # Synthetic result text exercises the checker only; no proof is claimed.
        records = []
        for name, expected in checker.EXPECTED.items():
            lines = BASELINE_RESULTS.decode().splitlines()
            for index, value in enumerate(expected):
                lines[index] = re.sub(r" is (true|false)\.$",f" is {str(value).lower()}.",lines[index])
            if checker.SCENARIOS[name].get("post") or checker.SCENARIOS[name].get("client_post"):
                lines = [line.replace("attacker_bitstring(","attacker_bitstring_p1(") for line in lines]
            log = ("\n".join(lines)+"\n").encode()
            (output/f"{name}.log.gz").write_bytes(gzip.compress(log,mtime=0))
            records.append({"scenario":name,"passed":True,"failure":None,
                            "model":f"models/{name}.pv",
                            "model_sha256":checker.sha256((checker.ROOT/"models"/f"{name}.pv").read_bytes()),
                            "exit_code":0,"stdout_gzip":f"{name}.log.gz",
                            "stdout_sha256":checker.sha256(log),"result_lines":lines,
                            "expected":dict(zip(checker.KEYS,expected)),
                            "observed":dict(zip(checker.KEYS,expected))})
        summary = {"tool":"Proverif 2.05. Synthetic checker-test fixture",
                   "tool_binary_sha256":"0"*64,
                   "template_sha256":checker.sha256((checker.ROOT/"qlp5_suite2.pv.in").read_bytes()),
                   "all_passed":True,"scenarios":records}
        (output/"summary.json").write_text(json.dumps(summary))
        return summary

    def test_declared_results_must_match_archived_prover_output(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            summary = self.archive(output)
            self.assertTrue(checker.verify_recorded(output))
            for changed in (False,1):
                summary["scenarios"][0]["observed"]["client_secrecy"] = changed
                (output/"summary.json").write_text(json.dumps(summary))
                with self.assertRaisesRegex(ValueError,"declared results"):
                    checker.verify_recorded(output)

    def test_output_hash_and_paths_are_checked(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            summary = self.archive(output)
            summary["scenarios"][0]["stdout_gzip"] = "../outside.log.gz"
            (output/"summary.json").write_text(json.dumps(summary))
            with self.assertRaisesRegex(ValueError,"unexpected evidence path"):
                checker.verify_recorded(output)
            summary = self.archive(output)
            (output/"baseline.log.gz").write_bytes(gzip.compress(BASELINE_RESULTS+b"tampered\n"))
            with self.assertRaisesRegex(ValueError,"proof output differs"):
                checker.verify_recorded(output)

    def test_manifest_requires_every_unique_scenario(self):
        full = [{"scenario":name} for name in checker.SCENARIOS]
        checker.require_complete_scenarios(full)
        for records in ([],full[:-1],full+[full[0]],[*full[:-1],full[0]],
                        [*full[:-1],{"scenario":"unknown"}]):
            with self.subTest(records=records):
                with self.assertRaisesRegex(ValueError,"complete unique"):
                    checker.require_complete_scenarios(records)

    def test_model_generation_drift_fails_even_with_updated_model_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/"models").mkdir()
            for name, model in checker.render_models().items():
                (root/"models"/f"{name}.pv").write_text(model)
            (root/"qlp5_suite2.pv.in").write_bytes((checker.ROOT/"qlp5_suite2.pv.in").read_bytes())
            baseline = root/"models"/"baseline.pv"
            baseline.write_text(baseline.read_text()+"\n(* Unrendered model edit. *)\n")
            output = root/"results"
            output.mkdir()
            with patch.object(checker,"ROOT",root):
                self.archive(output)  # Records the changed model's matching hash.
                with self.assertRaisesRegex(ValueError,"current generation"):
                    checker.verify_recorded(output)

    def test_verify_recorded_rejects_empty_or_subset_before_reading_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            for records in ([],[{"scenario":"baseline"}]):
                (output/"summary.json").write_text(json.dumps({"all_passed":True,"scenarios":records}))
                with self.assertRaisesRegex(ValueError,"complete unique"):
                    checker.verify_recorded(output)


if __name__ == "__main__":
    unittest.main()
