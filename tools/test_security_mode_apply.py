"""A saved security mode must be enforced at connect time, not merely recorded."""

import json
import os
from pathlib import Path
import tempfile
import unittest

import cypherpunkctl
import vault_vm


def write_private(path: Path, doc: dict) -> None:
    """Write a 0600 JSON file the way the state directory holds them."""
    path.write_text(json.dumps(doc))
    path.chmod(0o600)


class EnforcementClassification(unittest.TestCase):
    def test_every_setting_declares_how_it_is_enforced(self):
        for key, spec in vault_vm.CYPHERPUNK_CUSTOM_SCHEMA.items():
            self.assertIn(spec["enforcement"], vault_vm.ENFORCEMENT_NOTES, key)

    def test_no_relaxation_can_be_offered_without_a_warning(self):
        for key, spec in vault_vm.CYPHERPUNK_CUSTOM_SCHEMA.items():
            for value, opt in spec["options"].items():
                if opt["level"] != "cypherpunk":
                    self.assertTrue(opt["warning"], f"{key}={value}")

    def test_authenticated_time_is_not_claimed_anywhere_in_the_schema(self):
        # Strict RFC 8915 NTS is not implemented in this tree, so no option may promise it.
        blob = json.dumps(vault_vm.CYPHERPUNK_CUSTOM_SCHEMA).lower()
        self.assertNotIn("8915", blob)
        self.assertNotIn("nts", blob)

    def test_the_floor_claim_is_computed_from_the_settings(self):
        relaxed = vault_vm.validate_cypherpunk_custom({"hop_topology": "two_hop_pinned"})
        self.assertTrue(relaxed["at_or_above_advanced_floor"])
        self.assertTrue(relaxed["weakened_from_max"])
        self.assertEqual(relaxed["utmost_layers_active"], 4)

    def test_the_weakened_flag_follows_the_levels_not_the_warning_count(self):
        full = vault_vm.validate_cypherpunk_custom(None)
        self.assertFalse(full["weakened_from_max"])
        self.assertEqual(full["utmost_layers_active"], full["utmost_layers_total"])

    def test_the_exported_schema_is_a_copy_and_cannot_rewrite_the_policy(self):
        env = vault_vm.SecurityEnvironment(
            hardware_keys=("Nitrokey 3",),
            tpm2_usable=True,
            qubes_available=True,
            kvm_available=True,
            signing_vm_configured=False,
        )
        exported = vault_vm.evaluate_tiers(env)["tiers"][2]["custom_schema"]
        exported["hop_topology"]["options"]["two_hop_pinned"]["level"] = "cypherpunk"
        self.assertEqual(
            vault_vm.CYPHERPUNK_CUSTOM_SCHEMA["hop_topology"]["options"]["two_hop_pinned"]["level"],
            "advanced",
        )


class ProfileRequirements(unittest.TestCase):
    def test_a_three_hop_topology_is_refused_on_a_shorter_signed_chain(self):
        settings = vault_vm.validate_cypherpunk_custom(None)["settings"]
        self.assertEqual(vault_vm.required_hops(settings), 3)
        with self.assertRaisesRegex(vault_vm.VaultVmError, "3-hop chain"):
            vault_vm.verify_profile(settings, {"hops": 2})
        vault_vm.verify_profile(settings, {"hops": 3})

    def test_a_profile_without_a_hop_count_is_refused_rather_than_assumed(self):
        settings = vault_vm.validate_cypherpunk_custom(None)["settings"]
        with self.assertRaisesRegex(vault_vm.VaultVmError, "hop count"):
            vault_vm.verify_profile(settings, {})

    def test_a_relaxed_topology_accepts_the_two_hop_chain_it_asks_for(self):
        settings = vault_vm.validate_cypherpunk_custom({"hop_topology": "two_hop_pinned"})["settings"]
        self.assertEqual(vault_vm.required_hops(settings), 2)
        vault_vm.verify_profile(settings, {"hops": 2})

    def test_the_wire_clock_is_reported_as_recorded_not_applied(self):
        settings = vault_vm.validate_cypherpunk_custom(None)["settings"]
        applied = vault_vm.applied_settings(settings)
        self.assertEqual(applied["recorded_only"], {"cover_defense": "wire_clock_strict"})
        self.assertTrue(applied["ephemeral_browser"])
        self.assertTrue(applied["dns_fail_closed"])
        self.assertEqual(applied["env"]["CPVPN_WIRE_CLOCK_JITTER_US"], "75")


class ConnectTimeEnforcement(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self.saved_env = os.environ.get("CPVPN_WIRE_CLOCK_JITTER_US")
        self.addCleanup(self.restore_env)

    def restore_env(self):
        if self.saved_env is None:
            os.environ.pop("CPVPN_WIRE_CLOCK_JITTER_US", None)
        else:
            os.environ["CPVPN_WIRE_CLOCK_JITTER_US"] = self.saved_env

    def test_a_device_with_no_saved_mode_is_left_alone(self):
        self.assertIsNone(cypherpunkctl.apply_security_mode({"hops": 2}, {}, self.state))

    def test_advanced_mode_refuses_to_connect_without_hardware_protection(self):
        write_private(self.state / "protection.json", {"mode": "vault-vm"})
        with self.assertRaisesRegex(RuntimeError, "needs nitrokey key protection"):
            cypherpunkctl.apply_security_mode({"hops": 2}, {"security_level": "advanced"}, self.state)

    def test_basic_mode_refuses_a_device_with_no_protection_at_all(self):
        with self.assertRaisesRegex(RuntimeError, "set up with none"):
            cypherpunkctl.apply_security_mode({"hops": 2}, {"security_level": "basic"}, self.state)

    def test_a_matching_mode_is_accepted_and_reports_its_tier(self):
        write_private(self.state / "protection.json", {"mode": "nitrokey"})
        plan = cypherpunkctl.apply_security_mode({"hops": 2}, {"security_level": "advanced"}, self.state)
        self.assertEqual(plan["security_level"], "advanced")

    def test_a_legacy_alias_in_preferences_still_resolves(self):
        write_private(self.state / "protection.json", {"mode": "nitrokey"})
        plan = cypherpunkctl.apply_security_mode({"hops": 2}, {"security_level": "safer"}, self.state)
        self.assertEqual(plan["security_level"], "advanced")

    def test_cypherpunk_mode_applies_the_local_layers_and_names_the_recorded_one(self):
        write_private(self.state / "protection.json", {"mode": "nitrokey"})
        os.environ.pop("CPVPN_WIRE_CLOCK_JITTER_US", None)
        plan = cypherpunkctl.apply_security_mode({"hops": 3}, {"security_level": "cypherpunk"}, self.state)
        self.assertEqual(plan["env"], ["CPVPN_WIRE_CLOCK_JITTER_US"])
        self.assertEqual(os.environ["CPVPN_WIRE_CLOCK_JITTER_US"], "75")
        self.assertTrue(plan["ephemeral_browser"])
        self.assertEqual(plan["recorded_only"], {"cover_defense": "wire_clock_strict"})

    def test_cypherpunk_mode_refuses_a_chain_too_short_for_its_topology(self):
        write_private(self.state / "protection.json", {"mode": "nitrokey"})
        with self.assertRaisesRegex(vault_vm.VaultVmError, "3-hop chain"):
            cypherpunkctl.apply_security_mode({"hops": 2}, {"security_level": "cypherpunk"}, self.state)

    def test_a_tampered_custom_policy_fails_closed_instead_of_using_defaults(self):
        write_private(self.state / "protection.json", {"mode": "nitrokey"})
        prefs = {"security_level": "cypherpunk", "cypherpunk_custom": {"hop_topology": "direct_to_exit"}}
        with self.assertRaises(vault_vm.VaultVmError):
            cypherpunkctl.apply_security_mode({"hops": 3}, prefs, self.state)

    def test_a_custom_policy_naming_an_unknown_layer_fails_closed(self):
        write_private(self.state / "protection.json", {"mode": "nitrokey"})
        prefs = {"security_level": "cypherpunk", "cypherpunk_custom": {"no_such_layer": "x"}}
        with self.assertRaises(vault_vm.VaultVmError):
            cypherpunkctl.apply_security_mode({"hops": 3}, prefs, self.state)

    def test_a_relaxed_saved_policy_is_honoured_rather_than_silently_maximised(self):
        write_private(self.state / "protection.json", {"mode": "nitrokey"})
        prefs = {
            "security_level": "cypherpunk",
            "cypherpunk_custom": {"hop_topology": "two_hop_pinned", "wire_clock_jitter_us": 120},
        }
        plan = cypherpunkctl.apply_security_mode({"hops": 2}, prefs, self.state)
        self.assertEqual(os.environ["CPVPN_WIRE_CLOCK_JITTER_US"], "120")
        self.assertTrue(plan["warnings"])


if __name__ == "__main__":
    unittest.main()
