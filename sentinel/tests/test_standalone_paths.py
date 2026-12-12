"""File purpose: Offline standalone installation/target and provider registry tests.
Version/date: SENT-STD.2 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

No real scans, installers, external services or user projects are accessed.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sentinel import NAMES, SCANNERS, SINGLE_CHECKS
from sentinel.cli import main, parser_factory, run, show_scanners, _print_records
from sentinel.config import Paths, ProjectPathError
from sentinel.console import _show_scanner_selection
from sentinel.scanners import REGISTRY, RELEASE_SOURCES, NATIVE_SCANNERS, label, numbered
from sentinel.services.engine import SecurityService
from sentinel.services.locking import operation_lock, OperationBusy
from sentinel.services.versions import VersionRecord, _load_runner


SOURCE = Path(__file__).resolve().parents[2]


class StandalonePathTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="sentinel-standalone-")
        self.addCleanup(temp.cleanup)
        self.workspace = Path(temp.name).resolve()
        self.installation = self.workspace / "sentinel-installation"
        self.installation.mkdir()
        self.project_a = self.workspace / "team-a" / "sample"
        self.project_b = self.workspace / "team-b" / "sample"
        self.project_a.mkdir(parents=True)
        self.project_b.mkdir(parents=True)
        self.paths = Paths(self.installation)
        self.a = self.paths.with_project(self.project_a)
        self.b = self.paths.with_project(self.project_b)

    def test_installation_independent_from_project(self):
        self.assertEqual(self.a.scan_root, self.project_a)
        self.assertEqual(self.b.scan_root, self.project_b)
        for attribute in ("root", "installation_root", "security", "runner", "bootstrap", "manifest", "tools", "tool_bin", "operation_directory"):
            with self.subTest(attribute=attribute):
                self.assertEqual(getattr(self.a, attribute), getattr(self.b, attribute))
        self.assertEqual(self.a.installation_root, self.installation)
        self.assertEqual(self.a.environment()["PATH"], self.b.environment()["PATH"])
        self.assertFalse(self.project_a.joinpath("security").exists())

    def test_same_name_different_directories_do_not_share_report_identity(self):
        self.assertEqual(self.a.project.display_name, self.b.project.display_name)
        self.assertNotEqual(self.a.project.project_id, self.b.project.project_id)
        self.assertNotEqual(self.a.project_report_root, self.b.project_report_root)
        self.assertTrue(self.a.project_report_root.is_relative_to(self.installation / "reports"))
        self.assertFalse(self.a.project_report_root.exists())

    def test_canonical_alias_deduplicates_identity(self):
        alias = self.workspace / "alias"
        alias.symlink_to(self.project_a, target_is_directory=True)
        self.assertEqual(self.paths.with_project(alias).project, self.a.project)

    def test_relative_target_uses_explicit_caller_directory(self):
        relative = self.paths.with_project("team-a/sample", base=self.workspace)
        self.assertEqual(relative.project, self.a.project)

    def test_dangerous_missing_or_wrong_type_targets_rejected(self):
        file = self.workspace / "file.txt"
        file.write_text("not a folder")
        for target in (Path("/"), Path.home(), self.installation, self.workspace / "absent", file, "", "\n"):
            with self.subTest(target=target), self.assertRaises(ProjectPathError):
                self.paths.with_project(target)
        descendant = self.installation / "child"
        descendant.mkdir()
        with self.assertRaises(ProjectPathError):
            self.paths.with_project(descendant)

    def test_parent_default_is_installation_parent_not_cwd(self):
        with patch("sentinel.config.__file__", str(self.installation / "sentinel" / "config.py")):
            discovered = Paths.discover(base=self.project_a)
            self.assertTrue(discovered.standalone)
            self.assertEqual(discovered.scan_root, self.workspace)
            self.assertEqual(Paths.discover(legacy_layout=True).scan_root, self.installation)
            with self.assertRaises(ProjectPathError):
                Paths.discover(target=self.project_a, legacy_layout=True)

    def test_invalid_parent_does_not_prevent_installation_diagnostics(self):
        fake_install = Path.home() / "sentinel-installation"
        with patch("sentinel.config.__file__", str(fake_install / "sentinel" / "config.py")):
            # Resolve the trusted fake installation only; its parent is home.
            with patch("sentinel.config.ProjectContext.resolve", side_effect=ProjectPathError("Unsafe parent")):
                paths = Paths.discover()
            self.assertTrue(paths.standalone)
            self.assertIsNone(paths.project)
            self.assertIn("Unsafe parent", paths.target_display)
            self.assertEqual(paths.root, fake_install.resolve())

    def test_one_shared_operation_lock_for_both_projects(self):
        with operation_lock(self.a):
            with self.assertRaises(OperationBusy):
                with operation_lock(self.b):
                    self.fail("Second lock should be refused")

    def test_project_service_passes_explicit_root_and_uses_project_reports(self):
        self.paths.runner.parent.mkdir(parents=True)
        self.paths.runner.write_text("# synthetic runner")
        with patch("sentinel.services.engine.execute") as child:
            service = SecurityService(self.a, executor=child)
            service.report()
            self.assertEqual(child.call_args.args[0][-2:], ["--project-root", str(self.project_a)])
            self.assertEqual(child.call_args.kwargs["cwd"], self.installation)
        self.assertTrue(self.a.profile_reports().is_relative_to(self.a.project_report_root))
        self.assertIsNone(SecurityService(self.a).summary())
        self.assertFalse(self.paths.reports.exists())

    def test_invalid_project_blocks_scan_report_and_automation(self):
        invalid = Paths(self.installation, standalone=True, project_error="Select project")
        with patch("sentinel.cli._discover", return_value=invalid), patch("sentinel.cli.subprocess.run") as child, patch("sentinel.cli.SecurityService") as service, contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            for args in (["scan", "quick", "--yes"], ["report", "show"], ["findings"], ["history"], ["targets", "list"], ["--runner", "quick"]):
                self.assertEqual(main(args), 2, args)
            child.assert_not_called()
            service.assert_not_called()

    def test_global_target_after_subcommand_and_conflict_handling(self):
        with patch("sentinel.cli._discover", return_value=self.a) as discover, contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["paths", "--target", str(self.project_a)]), 0)
            discover.assert_called_once_with(str(self.project_a), False)
            discover.reset_mock()
            self.assertEqual(main(["paths", "--target", str(self.project_a), "--project-root", str(self.project_b)]), 2)
            self.assertEqual(main(["paths", "--target", str(self.project_a), "--legacy-layout"]), 2)
            discover.assert_not_called()

    def test_report_root_rejects_symlink(self):
        (self.installation / "reports").symlink_to(self.project_b, target_is_directory=True)
        with self.assertRaises(ProjectPathError):
            _ = self.a.project_report_root

    def test_launcher_from_different_cwd_preserves_caller_relative_target(self):
        # Copy only the application and launcher, not the assessed project or scanners.
        shutil.copytree(SOURCE / "sentinel", self.installation / "sentinel", ignore=shutil.ignore_patterns("tests", "__pycache__"))
        shutil.copy2(SOURCE / "sentinel.sh", self.installation / "sentinel.sh")
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", NO_COLOR="1")
        result = subprocess.run([str(self.installation / "sentinel.sh"), "paths", "--target", "sample"], cwd=self.project_a.parent, env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"Scan target:  {self.project_a}", result.stdout)
        self.assertIn(f"Installation: {self.installation}", result.stdout)
        self.assertFalse((self.project_a / "security").exists())


class ScannerRegistryTests(unittest.TestCase):
    def test_registry_matches_existing_adapters_and_approved_manifest(self):
        paths = Paths(SOURCE)
        runner = _load_runner(paths)
        manifest = json.loads(paths.manifest.read_text())
        self.assertEqual(tuple(runner.SCANNERS), SCANNERS)
        self.assertEqual(set(SCANNERS), set(runner.SCOPES))
        self.assertEqual(set(SCANNERS), set(RELEASE_SOURCES))
        self.assertTrue(set(SCANNERS).issubset(manifest["tools"]))
        self.assertEqual(tuple(runner.MODES["quick"]), SCANNERS)
        self.assertEqual(tuple(runner.MODES["full"]), SINGLE_CHECKS)
        self.assertEqual(NATIVE_SCANNERS, ("gitleaks", "osv", "zizmor"))
        for key in SCANNERS:
            self.assertIn(REGISTRY[key].provider, NAMES[key])
            self.assertEqual(parser_factory().parse_args(["scan", key]).target, key)

    def test_provider_names_and_sources_are_visible_in_menu_and_status(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            _show_scanner_selection()
            show_scanners()
            _print_records([VersionRecord(key, "not installed", "not selected") for key in SCANNERS])
        for key in SCANNERS:
            self.assertIn(label(key), out.getvalue())
        self.assertIn("Open Source Vulnerabilities (OSV) database", out.getvalue())
        self.assertIn("Google / OSV.dev", out.getvalue())

    def test_registry_is_read_only_and_menu_slots_do_not_collide(self):
        with self.assertRaises(TypeError):
            REGISTRY["unknown"] = REGISTRY["osv"]
        slots = numbered(tuple(f"scanner-{n}" for n in range(12)), reserved=(5, 6, 7, 8, 9))
        self.assertEqual(list(slots)[:5], ["1", "2", "3", "4", "10"])
        self.assertFalse(set(slots) & {"0", "5", "6", "7", "8", "9"})
        self.assertEqual(len(slots), 12)


if __name__ == "__main__":
    unittest.main()
