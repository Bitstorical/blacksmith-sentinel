"""File purpose: Catch missing Sentinel modules in cumulative release archives.
Version/date: v0.4.0 / 2026-11-14
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  python -m unittest discover -s sentinel/tests -p 'test_*.py'
"""
from __future__ import annotations

import importlib
import unittest
from pathlib import Path


class SentinelPackageIntegrityTests(unittest.TestCase):
    def test_all_required_modules_can_be_imported(self) -> None:
        modules = (
            "sentinel.__main__",
            "sentinel.cli",
            "sentinel.config",
            "sentinel.console",
            "sentinel.formatting",
            "sentinel.targets",
            "sentinel.services.engine",
            "sentinel.services.locking",
            "sentinel.services.process",
            "sentinel.services.updates",
            "sentinel.services.versions",
            "sentinel.services.release_updates",
        )
        for module in modules:
            with self.subTest(module=module):
                self.assertIsNotNone(importlib.import_module(module))

    def test_engine_and_sec322_interfaces_are_present(self) -> None:
        from sentinel.services.engine import SecurityService
        from sentinel.cli import parser_factory

        root = Path(__file__).resolve().parents[2]
        self.assertTrue(callable(SecurityService))
        self.assertIn("semgrep-lock", parser_factory().format_help())
        self.assertIn("semgrep-remediation", parser_factory().format_help())
        for relative in (
            "sentinel/services/engine.py",
            "sentinel/services/process.py",
            "security/scripts/security_runner.py",
            "security/scripts/security_report.py",
            "security/scripts/scanner_bootstrap.py",
            "security/scripts/semgrep_lock.py",
            "security/scripts/semgrep_remediation.py",
            "security/tests/test_semgrep_remediation.py",
            "security/configs/scan-targets.json",
            "security/tests/test_scan_targets.py",
            "security/tests/test_release_cache.py",
            "security/docs/SEC-3.5-verified-scanner-release-updates.md",
        ):
            with self.subTest(path=relative):
                self.assertTrue((root / relative).is_file(), relative)
