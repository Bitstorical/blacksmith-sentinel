"""File purpose: Mock-only SEC-3.1 scanner activation regression tests.
Version/date: v0.1.4 / 2026-12-04
Company: Blacksmith Labs
Owner: Habip.D
"""

from __future__ import annotations

import json
from copy import deepcopy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import scanner_bootstrap as bootstrap  # noqa: E402
import security_report as report  # noqa: E402
import security_runner as runner  # noqa: E402


class ActivationTests(unittest.TestCase):
    def test_each_individual_mode_dispatches_only_its_selected_tool(self) -> None:
        for mode in ("semgrep", "gitleaks", "gitleaks-history", "osv", "zizmor"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                with patch.object(runner, "REPORTS", Path(directory)), patch.object(runner, "load_manifest", return_value={}), patch.object(runner, "_revision", return_value={"commit": "abc", "working_tree_dirty": False}), patch.object(runner, "_run_one", return_value={"tool": mode, "state": "completed", "exit_code": 0}) as scan:
                    self.assertEqual(runner.run(mode), 0)
                self.assertEqual(scan.call_count, 1)
                self.assertEqual(scan.call_args.args[1], mode.removesuffix("-history"))
                self.assertEqual(scan.call_args.kwargs["historical"], mode.endswith("-history"))

    def test_quick_excludes_history_and_full_includes_it(self) -> None:
        self.assertEqual(runner.MODES["quick"], ("semgrep", "gitleaks", "osv", "zizmor"))
        self.assertEqual(runner.MODES["full"][-1], "gitleaks-history")
        quick, _ = runner._scanner_command("gitleaks")
        history, _ = runner._scanner_command("gitleaks", historical=True)
        self.assertEqual(quick[1], "dir")
        self.assertEqual(history[1], "git")

    def test_command_construction_does_not_create_missing_report_directories(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            reports = root / "not-created"
            # This tests argument construction, not the presence of the entire
            # synthetic checkout; create real isolated input fixtures.
            for relative in ("backend/app", "frontend/src", ".github/workflows"):
                (root / relative).mkdir(parents=True)
            for relative in ("backend/requirements.lock", "frontend/package-lock.json",
                             "security/configs/semgrep/sentinel.yml",
                             "security/configs/gitleaks/gitleaks.toml",
                             "security/configs/gitleaks/baseline.json",
                             "security/configs/osv/README.md", "security/configs/zizmor/README.md"):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            with patch.object(runner, "ROOT", root), patch.object(runner, "REPORTS", reports):
                for name in runner.SCANNERS:
                    with self.subTest(name=name):
                        command, output = runner._scanner_command(name)
                        self.assertEqual(output, reports / name / "results.json")
                        self.assertTrue(command)
                        self.assertFalse(reports.exists())
                _, history = runner._scanner_command("gitleaks", historical=True)
                self.assertEqual(history, reports / "gitleaks" / "history.json")
                self.assertFalse(reports.exists())

    def test_execution_path_prepares_private_report_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "gitleaks" / "results.json"
            runner._prepare_report_directory("gitleaks", output)
            self.assertTrue(output.parent.is_dir())
            self.assertEqual(output.parent.stat().st_mode & 0o777, 0o700)

    def test_report_directory_failure_has_scanner_context(self) -> None:
        with patch.object(Path, "mkdir", side_effect=PermissionError("denied")):
            with self.assertRaisesRegex(runner.ConfigurationError, "gitleaks: cannot prepare report directory"):
                runner._prepare_report_directory("gitleaks", Path("security/reports/gitleaks/results.json"))

    def test_manifest_does_not_claim_execution_ready_from_version_pin_alone(self) -> None:
        manifest = runner.load_manifest()
        # Semgrep uses its managed installation, not PATH; use an explicit
        # fixture so this assertion does not depend on a developer's scanners.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "semgrep-venv/bin/semgrep"
            binary.parent.mkdir(parents=True)
            binary.write_text("synthetic fixture; never executed")
            binary.chmod(0o700)
            with patch.object(runner, "_semgrep_install_root", return_value=root), \
                    patch.object(runner.subprocess, "run") as probe:
                state = runner.tool_readiness(manifest, "semgrep")
                probe.assert_not_called()
            self.assertTrue(state["installed"])
            self.assertTrue(state["version_pinned"])
            self.assertFalse(state["integrity_verified"])
            self.assertFalse(state["execution_ready"])

    def test_preflight_reports_incomplete_without_launching_a_scan(self) -> None:
        with patch.object(runner, "tool_readiness", return_value={"installed": False, "version_matched": False, "integrity_verified": False, "execution_ready": False}), patch.object(runner, "_run_one") as launch:
            self.assertEqual(runner.run("preflight"), 2)
        launch.assert_not_called()

    def test_wrong_version_and_digest_are_distinct_readiness_failures(self) -> None:
        item = {"version": "1.0", "binary": "semgrep", "version_argument": "--version", "artifact_sha256": "a" * 64, "binary_sha256": "b" * 64, "verification_state": "verified"}
        manifest = {"tools": {"semgrep": item}}
        with patch.object(runner.shutil, "which", return_value="/synthetic/semgrep"), patch.object(runner, "_sha256", return_value="a" * 64), patch.object(runner.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="semgrep 2.0", stderr="")):
            state = runner.tool_readiness(manifest, "semgrep", probe=True)
        self.assertFalse(state["version_matched"])
        self.assertFalse(state["integrity_verified"])
        self.assertFalse(state["execution_ready"])

    def test_matching_version_and_approved_executable_are_ready(self) -> None:
        item = {"version": "1.0", "binary": "gitleaks", "version_argument": "version", "artifact_sha256": "a" * 64, "binary_sha256": "b" * 64, "verification_state": "verified"}
        with patch.object(runner.shutil, "which", return_value="/synthetic/gitleaks"), patch.object(runner, "_sha256", return_value="b" * 64), patch.object(runner.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="gitleaks 1.0", stderr="")):
            state = runner.tool_readiness({"tools": {"gitleaks": item}}, "gitleaks", probe=True)
        self.assertTrue(state["version_matched"])
        self.assertTrue(state["integrity_verified"])
        self.assertTrue(state["execution_ready"])

    def test_verified_archive_receipt_binds_installed_binary_to_approved_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "bin" / "gitleaks"
            binary.parent.mkdir()
            binary.write_bytes(b"synthetic-scanner")
            config = {"binary": "gitleaks", "version": "8.30.0", "artifact_sha256": "a" * 64, "artifact_url": "https://github.com/gitleaks/gitleaks/releases/download/v8.30.0/example.tar.gz", "binary_sha256": None}
            receipt = root / "gitleaks-receipt.json"
            receipt.write_text(json.dumps({"version": config["version"], "artifact_sha256": config["artifact_sha256"], "artifact_url": config["artifact_url"], "binary_sha256": runner._sha256(binary)}), encoding="utf-8")
            self.assertTrue(runner._verified_native_install(binary, config))
            binary.write_bytes(b"changed")
            self.assertFalse(runner._verified_native_install(binary, config))

    def test_raw_secret_fields_are_discarded_before_retention(self) -> None:
        safe = runner._safe_report("gitleaks", [{"RuleID": "synthetic", "File": "fixture.txt", "StartLine": 1, "Secret": "synthetic-invalid-value", "Match": "synthetic-invalid-value"}])
        self.assertNotIn("synthetic-invalid-value", json.dumps(safe))

    def test_zizmor_v1_shape_preserves_location_and_confidence(self) -> None:
        safe = runner._safe_report("zizmor", [{"ident": "template-injection", "desc": "Review input", "determinations": {"severity": "High", "confidence": "Low"}, "locations": [{"symbolic": {"key": {"Local": {"verbatim_path": ".github/workflows/ci.yml"}}}, "concrete": {"location": {"start_point": {"row": 6}}}}]}])
        findings = report.parse_zizmor(safe)
        self.assertEqual(findings[0]["location"], ".github/workflows/ci.yml:7")
        self.assertEqual(findings[0]["confidence"], "low")
        self.assertEqual(findings[0]["kind"], "potential_weakness")

    def test_invalid_json_and_timeout_preserve_previous_result(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "results.json"
            output.write_text('{"results":[]}', encoding="utf-8")
            config = {"binary": "semgrep", "version": "1.0.0", "version_argument": "--version", "timeout_seconds": 2, "binary_sha256": "a" * 64}
            for scanner_result in (0, subprocess.TimeoutExpired("semgrep", 2)):
                with patch.object(runner, "ROOT", root), patch.object(runner, "verified_tool", return_value=config), patch.object(runner, "_sha256", return_value="a" * 64), patch.object(runner.shutil, "which", return_value="/synthetic/semgrep"), patch.object(runner, "_scanner_command", return_value=(["semgrep", "--output", str(output)], output)), patch.object(runner.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="semgrep 1.0.0", stderr="")), patch.object(runner, "_execute_scanner", side_effect=scanner_result if isinstance(scanner_result, Exception) else None, return_value=scanner_result if isinstance(scanner_result, int) else None):
                    result = runner._run_one({}, "semgrep")
                self.assertIn(result["state"], {"scanner_error", "timeout"})
                self.assertEqual(output.read_text(encoding="utf-8"), '{"results":[]}')

    def test_unverified_ci_pin_stops_before_download_or_install(self) -> None:
        # An owner may have approved Semgrep locally. Test an explicitly
        # unapproved fixture, not the current developer's approved manifest.
        manifest = deepcopy(runner.load_manifest())
        semgrep = manifest["tools"]["semgrep"]
        semgrep.pop("platforms", None)
        semgrep.update(verification_state="unverified", artifact_sha256=None)
        with patch.object(bootstrap.urllib.request, "urlopen") as download, patch.object(bootstrap.subprocess, "run") as install:
            with self.assertRaises(runner.ConfigurationError):
                bootstrap.preflight(manifest, "quick")
        download.assert_not_called()
        install.assert_not_called()

    def test_report_after_partial_scan_stays_generated_and_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "run-status.json").write_text(json.dumps({"schema": "SEC-3.0-run-v1", "mode": "quick", "tools": [{"tool": "semgrep", "state": "configuration_error"}]}), encoding="utf-8")
            exceptions = root / "exceptions.json"
            exceptions.write_text('{"schema":"SEC-3.0-exceptions-v1","exceptions":[]}', encoding="utf-8")
            summary = report.generate_report(root, exceptions)
        self.assertEqual(summary["report_status"], "generated")
        self.assertEqual(summary["coverage"], "incomplete")
        self.assertGreater(summary["finding_counts"]["operational_gap"], 0)

    def test_previous_scanner_file_is_preserved_and_stale_result_is_not_clean_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "semgrep").mkdir()
            retained = root / "semgrep" / "results.json"
            retained.write_text('{"results":[]}', encoding="utf-8")
            (root / "gitleaks").mkdir()
            (root / "gitleaks" / "results.json").write_text("[]", encoding="utf-8")
            (root / "run-status.json").write_text(json.dumps({"schema": "SEC-3.0-run-v1", "mode": "semgrep", "tools": [{"tool": "semgrep", "state": "completed", "commit": "older-commit", "working_tree_dirty": False}]}), encoding="utf-8")
            exceptions = root / "exceptions.json"
            exceptions.write_text('{"schema":"SEC-3.0-exceptions-v1","exceptions":[]}', encoding="utf-8")
            with patch.object(report.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="current-commit")):
                summary = report.generate_report(root, exceptions)
            self.assertEqual(summary["inputs"]["semgrep"], "stale")
            self.assertEqual(summary["coverage"], "incomplete")
            self.assertEqual(retained.read_text(encoding="utf-8"), '{"results":[]}')
            self.assertTrue((root / "gitleaks" / "results.json").exists())


if __name__ == "__main__":
    unittest.main()
