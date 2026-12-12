"""Purpose: Mock-only Sentinel SCAN-1.0 CLI and service profile regression tests.
Version/date: v1.0.0 / 2026-11-14
Company: Blacksmith Labs
Owner: Habip.D
"""

import tempfile
import unittest
from pathlib import Path

from sentinel.cli import parser_factory
from sentinel.config import Paths
from sentinel.services.engine import SecurityService


class ProfileCliTest(unittest.TestCase):
    def test_profile_is_optional_and_legacy_default_remains_none(self):
        cli = parser_factory()
        self.assertIsNone(cli.parse_args(["scan", "semgrep"]).profile)
        self.assertEqual(cli.parse_args(["scan", "semgrep", "--profile", "backend"]).profile, "backend")
        self.assertEqual(cli.parse_args(["targets", "show", "application"]).profile, "application")
        self.assertEqual(cli.parse_args(["report", "show", "--profile", "security"]).profile, "security")
        self.assertEqual(cli.parse_args(["report", "--profile", "security", "show"]).profile, "security")

    def test_runner_and_report_invocation_pass_selected_scope_without_shell(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = Paths(Path(tmp))
            (paths.security / "scripts").mkdir(parents=True)
            paths.runner.write_text("# synthetic runner", encoding="utf-8")
            seen = []
            def executor(args, **kwargs):
                seen.append(args)
                return type("Result", (), {"exit_code": 0, "elapsed": 0.0, "captured": "", "cancelled": False, "timed_out": False})()
            service = SecurityService(paths, executor=executor)
            service.report(profile="backend")
            self.assertEqual(seen[0][-3:], ["report", "--profile", "backend"])


if __name__ == "__main__":
    unittest.main()
