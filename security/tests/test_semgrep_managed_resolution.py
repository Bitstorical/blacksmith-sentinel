"""File purpose: Offline managed scanner resolution regression tests; no scanner execution.
Version/date: SENT-STD.3.8A / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

RUNNER = Path(__file__).resolve().parents[1] / "scripts" / "security_runner.py"
SPEC = importlib.util.spec_from_file_location("sentinel_managed_runner", RUNNER)
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


class ManagedSemgrepTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.security = self.root / "security"
        self.managed = self.security / ".tools"
        self.lock = self.security / "configs/semgrep/reviewed.txt"
        self.lock.parent.mkdir(parents=True)
        self.lock.write_text("synthetic lock fixture\n")
        self.binary = self.managed / "semgrep-venv/bin/semgrep"
        self.binary.parent.mkdir(parents=True)
        self.binary.write_text("not an executable scanner; mock subprocess only\n")
        self.binary.chmod(0o700)
        self.receipt = self.managed / "semgrep-receipt.json"
        self.config = {
            "binary": "semgrep", "distribution": "pypi-locked",
            "verification_state": "verified", "version": "1.187.0",
            "version_argument": "--version", "timeout_seconds": 300,
            "artifact_sha256": hashlib.sha256(self.lock.read_bytes()).hexdigest(),
            "requirements_ci": str(self.lock.relative_to(self.root)),
        }
        self.manifest = {"tools": {"semgrep": self.config}}
        self.good_receipt = {
            "version": self.config["version"],
            "lock_sha256": self.config["artifact_sha256"],
        }
        self.receipt.write_text(json.dumps(self.good_receipt))
        for context in (
            patch.object(runner, "ROOT", self.root),
            patch.object(runner, "SECURITY", self.security),
            patch.dict(os.environ, {}, clear=True),
        ):
            context.start()
            self.addCleanup(context.stop)

    def test_managed_binary_selected_without_path(self):
        with patch.object(runner.shutil, "which", return_value="/untrusted/semgrep") as lookup:
            self.assertEqual(runner._scanner_binary("semgrep", self.config), str(self.binary))
            lookup.assert_not_called()
        self.assertTrue(runner._verified_semgrep_install(self.binary, self.config))

    def test_managed_launcher_symlink_is_accepted_by_receipt_verifier(self):
        launcher = self.managed / "bin/semgrep"
        launcher.parent.mkdir()
        launcher.symlink_to(self.binary)
        self.assertTrue(runner._verified_semgrep_install(launcher, self.config))

    def test_missing_receipt_fails_closed(self):
        self.receipt.unlink()
        self.assertFalse(runner._verified_semgrep_install(self.binary, self.config))

    def test_stale_version_fails_closed(self):
        self.receipt.write_text(json.dumps({**self.good_receipt, "version": "1.182.0"}))
        self.assertFalse(runner._verified_semgrep_install(self.binary, self.config))

    def test_stale_digest_fails_closed(self):
        self.receipt.write_text(json.dumps({**self.good_receipt, "lock_sha256": "0" * 64}))
        self.assertFalse(runner._verified_semgrep_install(self.binary, self.config))

    def test_changed_lock_fails_closed(self):
        self.lock.write_text("different lock contents\n")
        self.assertFalse(runner._verified_semgrep_install(self.binary, self.config))

    def test_external_lab_even_with_matching_receipt_is_rejected(self):
        lab = self.managed / "sec34/validated-venv/bin/semgrep"
        lab.parent.mkdir(parents=True)
        lab.write_text("not an approved installation")
        lab.chmod(0o700)
        self.assertFalse(runner._verified_semgrep_install(lab, self.config))
        self.binary.unlink()
        with patch.object(runner.shutil, "which", return_value=str(lab)):
            self.assertIsNone(runner._scanner_binary("semgrep", self.config))

    def test_symlink_receipt_is_rejected(self):
        other = self.managed / "other-receipt.json"
        self.receipt.rename(other)
        self.receipt.symlink_to(other)
        self.assertFalse(runner._verified_semgrep_install(self.binary, self.config))

    def _ci_alias(self):
        # Exercise macOS-style path aliasing on every supported test host.
        actual = self.root / "ci"
        actual.mkdir()
        alias = self.root / "ci-alias"
        alias.symlink_to(actual, target_is_directory=True)
        return alias

    def test_ci_uses_runner_temp_managed_root(self):
        with patch.dict(os.environ, {"RUNNER_TEMP": str(self._ci_alias())}):
            self.assertEqual(runner._semgrep_install_root(), self.root / "ci/sec31-tools")
            self.assertIsNone(runner._scanner_binary("semgrep", self.config))
            target = runner._semgrep_install_root()
            binary = target / "semgrep-venv/bin/semgrep"
            binary.parent.mkdir(parents=True)
            binary.write_text("synthetic fixture")
            binary.chmod(0o700)
            (target / "semgrep-receipt.json").write_text(json.dumps(self.good_receipt))
            self.assertEqual(runner._scanner_binary("semgrep", self.config), str(binary))
            self.assertTrue(runner._verified_semgrep_install(binary, self.config))

    def test_readiness_never_probes_invalid_installation(self):
        self.receipt.unlink()
        with patch.object(runner.subprocess, "run") as execute:
            state = runner.tool_readiness(self.manifest, "semgrep", probe=True)
            execute.assert_not_called()
        self.assertFalse(state["execution_ready"])

    def test_valid_readiness_uses_managed_executable(self):
        with patch.object(runner, "verified_tool", return_value=self.config), \
                patch.object(runner.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "1.187.0", "")) as execute:
            state = runner.tool_readiness(self.manifest, "semgrep", probe=True)
            self.assertEqual(execute.call_args.args[0], [str(self.binary), "--version"])
        self.assertTrue(state["execution_ready"])

    def test_version_evidence_accepts_only_unambiguous_complete_lines(self):
        expected = '1.188.0'
        for stdout, stderr in [
            (expected + '\n', ''),
            ('\x1b[1msemgrep version: v1.188.0\x1b[0m', ''),
            ('', 'osemgrep 1.188.0\n'),
            ('1.188.0\n', 'warning: version check disabled'),
        ]:
            with self.subTest(stdout=stdout, stderr=stderr):
                evidence = runner.semgrep_version_evidence(stdout, stderr)
                self.assertEqual(evidence, {'status': 'recognized', 'reported_version': expected})
                self.assertTrue(runner._version_matches('semgrep', expected, subprocess.CompletedProcess([], 0, stdout, stderr)))
        rejected = [
            ('1.187.0', 'Upgrade available: 1.188.0'),
            ('1.188.0.post1', ''), ('1.188.0.1', ''), ('1.188.0-rc.1', ''),
            ('1.188.0+build', ''), ('11.188.0', ''), ('1.188.01', ''),
            ('1.187.0', '1.188.0'), ('', ''), ('Please install 1.188.0', ''),
            ('1.188.0' + '\x1b[2J', ''), ('x' * 65537, ''),
        ]
        for stdout, stderr in rejected:
            with self.subTest(stdout=stdout[:100], stderr=stderr):
                self.assertFalse(runner._version_matches('semgrep', expected, subprocess.CompletedProcess([], 0, stdout, stderr)))
        self.assertFalse(runner._version_matches('semgrep', expected, subprocess.CompletedProcess([], 1, expected, '')))

    def test_preflight_uses_same_strict_parser_and_managed_child_path(self):
        with patch.object(runner, "verified_tool", return_value=self.config), \
                patch.dict(os.environ, {'PATH': '/external/bin', 'FORCE_COLOR': '1', 'SEMGREP_FORCE_COLOR': '1'}), \
                patch.object(runner.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "\x1b[1msemgrep version: v1.187.0\x1b[0m", "")) as execute:
            self.assertTrue(runner.tool_readiness(self.manifest, "semgrep", probe=True)['execution_ready'])
            env = execute.call_args.kwargs['env']
            self.assertEqual(env['PATH'].split(os.pathsep)[0], str(self.binary.parent))
            self.assertEqual(env['NO_COLOR'], '1')
            self.assertNotIn('FORCE_COLOR', env)
            self.assertNotIn('SEMGREP_FORCE_COLOR', env)
        with patch.object(runner, "verified_tool", return_value=self.config), \
                patch.object(runner.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "1.187.0.post1", "")):
            self.assertFalse(runner.tool_readiness(self.manifest, "semgrep", probe=True)['execution_ready'])

    def test_readiness_rejects_invalid_manifest_before_probe(self):
        with patch.object(runner, "verified_tool", side_effect=runner.ConfigurationError("bad lock")), \
                patch.object(runner.subprocess, "run") as execute:
            state = runner.tool_readiness(self.manifest, "semgrep", probe=True)
            execute.assert_not_called()
        self.assertFalse(state["execution_ready"])

    def test_scan_rejects_invalid_receipt_before_execution(self):
        self.receipt.unlink()
        with patch.object(runner, "verified_tool", return_value=self.config), \
                patch.object(runner.subprocess, "run") as execute, \
                patch.object(runner, "_execute_scanner") as scan:
            state = runner._run_one(self.manifest, "semgrep")
            execute.assert_not_called()
            scan.assert_not_called()
        self.assertEqual(state["state"], "configuration_error")

    def test_missing_managed_native_scanner_retains_path_fallback(self):
        with patch.object(runner.shutil, "which", return_value="/example/gitleaks") as lookup:
            self.assertEqual(runner._scanner_binary("gitleaks", {"binary": "gitleaks"}), "/example/gitleaks")
            lookup.assert_called_once_with("gitleaks")


    def _native_fixture(self, name, executable, *, destination=None):
        root = destination or self.managed
        binary = root / "bin" / executable
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_bytes(b"synthetic native scanner fixture")
        binary.chmod(0o700)
        config = {"binary": executable, "distribution": "release-archive",
                  "version": "1.2.3", "version_argument": "--version",
                  "verification_state": "verified", "timeout_seconds": 10,
                  "artifact_sha256": "a" * 64,
                  "binary_sha256": runner._sha256(binary)}
        return binary, config, {"tools": {name: config}}

    def test_native_managed_installations_ready_without_path(self):
        for name, executable in (("gitleaks", "gitleaks"), ("osv", "osv-scanner"), ("zizmor", "zizmor")):
            with self.subTest(name=name):
                binary, config, manifest = self._native_fixture(name, executable)
                with patch.object(runner.shutil, "which", return_value=None) as lookup, \
                        patch.object(runner.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "1.2.3", "")) as execute:
                    self.assertEqual(runner._scanner_binary(name, config), str(binary))
                    self.assertTrue(runner.tool_readiness(manifest, name, probe=True)["execution_ready"])
                    lookup.assert_not_called()
                    self.assertEqual(execute.call_args.args[0], [str(binary), "--version"])

    def test_native_tampered_managed_binary_is_not_probed_or_replaced_by_path(self):
        binary, config, manifest = self._native_fixture("gitleaks", "gitleaks")
        binary.write_bytes(b"tampered")
        with patch.object(runner.shutil, "which", return_value="/other/gitleaks") as lookup, \
                patch.object(runner.subprocess, "run") as execute:
            state = runner.tool_readiness(manifest, "gitleaks", probe=True)
            self.assertTrue(state["installed"])
            self.assertFalse(state["integrity_verified"])
            self.assertFalse(state["execution_ready"])
            lookup.assert_not_called()
            execute.assert_not_called()

    def test_invalid_managed_native_entry_does_not_fall_back(self):
        binary, config, _ = self._native_fixture("osv", "osv-scanner")
        with patch.object(runner.shutil, "which", return_value="/other/osv-scanner") as lookup:
            binary.chmod(0o600)
            self.assertIsNone(runner._scanner_binary("osv", config))
            binary.unlink()
            binary.symlink_to(self.root / "missing")
            self.assertIsNone(runner._scanner_binary("osv", config))
            lookup.assert_not_called()

    def test_native_ci_uses_same_managed_root_as_bootstrap(self):
        with patch.dict(os.environ, {"RUNNER_TEMP": str(self._ci_alias())}):
            binary, config, manifest = self._native_fixture("zizmor", "zizmor", destination=self.root / "ci/sec31-tools")
            with patch.object(runner.shutil, "which", return_value=None) as lookup, \
                    patch.object(runner.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "1.2.3", "")):
                self.assertEqual(runner._scanner_binary("zizmor", config), str(binary))
                self.assertTrue(runner.tool_readiness(manifest, "zizmor", probe=True)["execution_ready"])
                lookup.assert_not_called()

    def test_path_fallback_native_candidate_still_requires_integrity(self):
        binary, _, manifest = self._native_fixture("gitleaks", "gitleaks", destination=self.root / "external")
        binary.write_bytes(b"unapproved")
        with patch.object(runner.shutil, "which", return_value=str(binary)), \
                patch.object(runner.subprocess, "run") as execute:
            self.assertFalse(runner.tool_readiness(manifest, "gitleaks", probe=True)["execution_ready"])
            execute.assert_not_called()


if __name__ == "__main__":
    unittest.main()
