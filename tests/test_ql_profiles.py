# SPDX-License-Identifier: CPAL-1.0
# Copyright (c) 2026 Blaine Bouvier. See LICENSE and NOTICE.
"""Authenticated copy-profile negotiation and legacy compatibility."""
import unittest

from quantum_leap import ql_control as control
from quantum_leap.ql_cli import parser


class ProfileNegotiationTests(unittest.TestCase):
    def test_legacy_hello_selects_qlf5_and_refuses_required_qlf6(self):
        offered = control.bulk_profiles({"app": control.APP, "bulk": "QLF5", "write": True})
        self.assertEqual(control.select_bulk_profile(offered), "qlf5")
        self.assertEqual(control.select_bulk_profile(offered, "5"), "qlf5")
        with self.assertRaises(control.ToolError) as raised:
            control.select_bulk_profile(offered, "6")
        self.assertEqual(raised.exception.code, "unsupported_profile")

    def test_explicit_offer_prefers_qlf6_and_retains_legacy_choice(self):
        offered = control.bulk_profiles({"app": control.APP, "bulk": "QLF5",
                                         "bulk_profiles": ["qlf5", "qlf6"]})
        self.assertEqual(control.select_bulk_profile(offered), "qlf6")
        self.assertEqual(control.select_bulk_profile(offered, "6"), "qlf6")
        self.assertEqual(control.select_bulk_profile(offered, "5"), "qlf5")

    def test_future_profile_is_not_selected_without_local_support(self):
        offered = control.bulk_profiles({"app": control.APP, "bulk": "QLF5",
                                         "bulk_profiles": ["qlf8", "qlf5"]})
        self.assertEqual(control.select_bulk_profile(offered), "qlf5")

    def test_srp4_offer_is_preferred_and_legacy_choices_remain_explicit(self):
        offered = control.bulk_profiles({"app": control.APP, "bulk": "QLF5",
                                         "bulk_profiles": ["qlf5", "qlf7", "qlf6"]})
        self.assertEqual(offered, ("qlf7", "qlf6", "qlf5"))
        self.assertEqual(control.select_bulk_profile(offered), "qlf7")
        for version in ("5", "6", "7"):
            self.assertEqual(control.select_bulk_profile(offered, version), "qlf" + version)

    def test_required_srp4_fails_on_older_peer_before_preparation(self):
        for offered in (("qlf5",), ("qlf6", "qlf5")):
            with self.subTest(offered=offered), self.assertRaises(control.ToolError) as raised:
                control.select_bulk_profile(offered, "7")
            self.assertEqual(raised.exception.code, "unsupported_profile")

    def test_malformed_authenticated_offers_fail_closed(self):
        for value in (None, "qlf6", [], ["qlf6"], ["qlf5", "qlf5"], ["qlf5", True],
                      ["qlf5", {}], ["qlf5", "qlf/6"], ["qlf5", "a" * 17],
                      ["qlf5"] + [f"future{i}" for i in range(8)]):
            with self.subTest(value=value), self.assertRaises(control.ToolError):
                control.bulk_profiles({"app": control.APP, "bulk": "QLF5", "bulk_profiles": value})
        for value in (None, [], {"app": "other", "bulk": "QLF5"}, {"app": control.APP, "bulk": "QLF6"}):
            with self.subTest(value=value), self.assertRaises(control.ToolError):
                control.bulk_profiles(value)

    def test_no_mutually_supported_profile_fails_before_copy(self):
        for offered in ([], ["qlf8"], None, [True]):
            with self.subTest(offered=offered), self.assertRaises(control.ToolError):
                control.select_bulk_profile(offered)

    def test_operator_protocol_selection_is_explicit(self):
        options = parser().parse_args(["cp", "source", "peer:destination"])
        self.assertEqual(options.protocol, "auto")
        self.assertEqual(parser().parse_args(["cp", "source", "peer:destination", "--protocol", "5"]).protocol, "5")
        self.assertEqual(parser().parse_args(["cp", "source", "peer:destination", "--protocol", "6"]).protocol, "6")
        self.assertEqual(parser().parse_args(["cp", "source", "peer:destination", "--protocol", "7"]).protocol, "7")

    def test_diagnostic_updates_cannot_replace_state_or_smuggle_unbounded_values(self):
        self.assertEqual(control.copy_metrics({"verified_shards": 3, "active_lanes": 4}),
                         {"verified_shards": 3, "active_lanes": 4})
        for invalid in ({}, None, {"state": "complete"}, {"verified_shards": True},
                        {"durable_prefix": -1}, {"encoded_size": 1 << 64},
                        {"recovered_lanes": 1.5}, {"active_lanes": 5}):
            with self.subTest(invalid=invalid), self.assertRaises(control.ToolError):
                control.copy_metrics(invalid)


if __name__ == "__main__":
    unittest.main()
