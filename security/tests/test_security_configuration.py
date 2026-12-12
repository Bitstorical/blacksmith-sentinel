"""File purpose: SEC-3.0 configuration and manual CI safety unit tests.
Version/date: v0.1.2 / 2026-11-13
Company: Blacksmith Labs
Owner: Habip.D
"""

from __future__ import annotations

import sys
from copy import deepcopy
import unittest
from pathlib import Path


SECURITY = Path(__file__).resolve().parents[1]
ROOT = SECURITY.parent
sys.path.insert(0, str(SECURITY / "scripts"))
import active_assessment  # noqa: E402
import security_runner  # noqa: E402


class SecurityConfigurationTests(unittest.TestCase):
    def test_required_standalone_configuration_exists(self) -> None:
        for relative in ("configs/tools.json", "configs/semgrep/sentinel.yml", "configs/gitleaks/gitleaks.toml", "scripts/standalone_scope.py", "ai/test_cases/generic_threats.json"):
            self.assertTrue((SECURITY / relative).is_file(), relative)

    def test_unverified_semgrep_lock_blocks_execution_while_native_pins_are_approved(self) -> None:
        # The repository may now have a legitimate, owner-approved Semgrep
        # platform lock. Test fail-closed policy using a synthetic unapproved
        # configuration without altering the real tools.json or lockfile.
        manifest = deepcopy(security_runner.load_manifest())
        semgrep = manifest["tools"]["semgrep"]
        semgrep.pop("platforms", None)
        semgrep.update(verification_state="unverified", artifact_sha256=None)
        with self.assertRaises(security_runner.ConfigurationError):
            security_runner.verified_tool(manifest, "semgrep")
        for name in ("gitleaks", "osv", "zizmor"):
            with self.subTest(name=name):
                self.assertEqual(security_runner.verified_tool(manifest, name)["verification_state"], "verified")

    def test_manual_workflow_has_no_automatic_trigger(self) -> None:
        text = (ROOT / ".github/workflows/security-assurance.yml").read_text(encoding="utf-8")
        self.assertIn("workflow_dispatch:", text)
        self.assertNotIn("\n  push:", text)
        self.assertNotIn("\n  pull_request:", text)
        self.assertIn("permissions:\n  contents: read", text)

    def test_active_target_is_refused_without_policy_and_acknowledgement(self) -> None:
        with self.assertRaises(security_runner.ConfigurationError):
            active_assessment.authorize("nuclei", "https://staging.example.invalid", acknowledged=False, environment={})
        with self.assertRaises(security_runner.ConfigurationError):
            active_assessment.authorize("nuclei", "https://example.onrender.com", acknowledged=True, environment={"SECURITY_ACTIVE_APPROVED": "1"})


if __name__ == "__main__":
    unittest.main()
