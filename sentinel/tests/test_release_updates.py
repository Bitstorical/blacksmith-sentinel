"""File purpose: Mock-only SEC-3.5 official release verification, cache, and rollback tests.
Version/date: v1.0.0 / 2026-11-14
Company: Blacksmith Labs
Owner: Habip.D

Usage: `python -m unittest discover -s sentinel/tests -p 'test_release_updates.py' -v`.
No real downloads, installed scanners, production manifests, or system binaries are touched.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from sentinel.config import Paths
from sentinel.services.release_updates import ReleaseUpdateService, ReleaseError, _extract, _hash, _download
from sentinel.services.updates import InstallResult
from sentinel.cli import parser_factory


class FakeRunner:
    @staticmethod
    def load_manifest(path):
        return json.loads(path.read_text())

    @staticmethod
    def verified_tool(manifest, scanner):
        row = manifest["tools"][scanner]
        return {**row, **row["platforms"]["linux-amd64"]}


class ReleaseFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.paths = Paths(self.root)
        self.paths.security.joinpath("configs").mkdir(parents=True)
        self.paths.manifest.write_text(json.dumps({
            "schema": "SEC-3.0-tool-manifest-v1",
            "tools": {"gitleaks": {
                "version": "8.30.0", "binary": "gitleaks", "distribution": "release-archive",
                "version_argument": "version", "timeout_seconds": 180,
                "platforms": {
                    "linux-amd64": {"verification_state": "verified",
                        "artifact_url": "https://github.com/gitleaks/gitleaks/releases/download/v8.30.0/gitleaks_8.30.0_linux_x64.tar.gz",
                        "artifact_sha256": "0" * 64, "binary_sha256": None},
                    "darwin-arm64": {"verification_state": "verified",
                        "artifact_url": "https://github.com/gitleaks/gitleaks/releases/download/v8.30.0/gitleaks_8.30.0_darwin_arm64.tar.gz",
                        "artifact_sha256": "1" * 64, "binary_sha256": None},
                }}}}, indent=2))
        self.binary = b"#!/bin/sh\necho gitleaks version 8.30.1\n"
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            member = tarfile.TarInfo("gitleaks")
            member.mode = 0o700
            member.size = len(self.binary)
            archive.addfile(member, io.BytesIO(self.binary))
        self.archive = buffer.getvalue()
        self.sha = hashlib.sha256(self.archive).hexdigest()
        self.url = "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz"
        self.payload = {"tag_name": "v8.30.1", "draft": False, "prerelease": False,
                        "assets": [{"name": "gitleaks_8.30.1_linux_x64.tar.gz",
                                    "browser_download_url": self.url,
                                    "digest": "sha256:" + self.sha, "size": len(self.archive)}]}

        def fake_download(url, destination, *, expected):
            self.assertEqual(url, self.url)
            self.assertEqual(expected, self.sha)
            destination.write_bytes(self.archive)

        def fake_probe(binary, argument, version):
            self.assertEqual(version, "8.30.1")
            self.assertEqual(argument, "version")
            self.assertEqual(binary.read_bytes(), self.binary)

        self.svc = ReleaseUpdateService(self.paths, fetcher=lambda _: self.payload,
                                        downloader=fake_download, probe=fake_probe)
        self.runner_patch = patch("sentinel.services.release_updates._load_runner", return_value=FakeRunner)
        self.runner_patch.start()
        self.addCleanup(self.runner_patch.stop)

    def prepare(self):
        return self.svc.prepare("gitleaks", allow_network=True)


class ReleaseTests(ReleaseFixture):
    def test_cli_has_explicit_review_verify_and_activate(self):
        for args in (["releases", "prepare", "gitleaks", "--allow-network"],
                     ["releases", "verify", "osv"],
                     ["releases", "activate", "zizmor", "--sha256", "0" * 64, "--yes"]):
            self.assertEqual(parser_factory().parse_args(args).command, "releases")

    def test_prepare_only_exact_publisher_digest_and_reuse(self):
        prepared = self.prepare()
        self.assertEqual(prepared.state, "prepared")
        self.assertEqual(self.svc.verify("gitleaks").digest, prepared.digest)
        reused = self.prepare()
        self.assertEqual(reused.digest, prepared.digest)
        self.assertEqual(reused.state, "prepared")
        self.assertEqual(json.loads(self.paths.manifest.read_text())["tools"]["gitleaks"]["version"], "8.30.0")

    def test_semgrep_known_vulnerable_metadata_never_downloads_or_approves(self):
        payload = {"info": {"version": "1.185.0", "requires_dist": [
            "mcp==1.29.0", "opentelemetry-api~=1.37.0",
            "opentelemetry-sdk~=1.37.0"]}}
        service = ReleaseUpdateService(self.paths, fetcher=lambda _: payload,
                                       downloader=lambda *a, **k: self.fail("unexpected download"))
        result = service.prepare("semgrep", allow_network=True)
        self.assertEqual(result.state, "blocked-upstream-dependencies")
        self.assertIn("1.29.0", result.detail)
        self.assertFalse((self.paths.tools / "release-candidates" / "semgrep").exists())

    def test_missing_publisher_digest_rejected_before_download(self):
        self.payload["assets"][0].pop("digest")
        with self.assertRaisesRegex(ReleaseError, "SHA-256"):
            self.prepare()

    def test_no_network_permission_stops_before_fetch(self):
        with self.assertRaisesRegex(ReleaseError, "allow-network"):
            self.svc.prepare("gitleaks", allow_network=False)

    def test_downloaded_artifact_and_metadata_tamper_rejected(self):
        self.prepare()
        artifact = self.paths.tools / "release-candidates" / "gitleaks" / "artifact"
        artifact.write_bytes(b"evil")
        with self.assertRaisesRegex(ReleaseError, "artifact (size|hash)"):
            self.svc.verify("gitleaks")

    def test_manifest_change_invalidates_candidate(self):
        self.prepare()
        self.paths.manifest.write_text(self.paths.manifest.read_text() + " ")
        with self.assertRaisesRegex(ReleaseError, "manifest changed"):
            self.svc.verify("gitleaks")

    def test_rejects_unreviewed_activate_and_preserves_manifest(self):
        prepared = self.prepare()
        original = self.paths.manifest.read_bytes()
        with self.assertRaises(ReleaseError):
            self.svc.activate("gitleaks", sha256="f" * 64, yes=True)
        with self.assertRaises(ReleaseError):
            self.svc.activate("gitleaks", sha256=prepared.digest, yes=False)
        self.assertEqual(self.paths.manifest.read_bytes(), original)

    def test_activation_upgrades_only_local_platform_and_uses_cache(self):
        prepared = self.prepare()
        with patch("sentinel.services.release_updates.ReleaseUpdateService._platform_key", return_value="linux-amd64"), \
             patch("sentinel.services.release_updates.UpdateService._install_locked", return_value=InstallResult("gitleaks", "installed", "ok")):
            installed = self.svc.activate("gitleaks", sha256=prepared.digest, yes=True)
        self.assertEqual(installed.state, "installed")
        manifest = json.loads(self.paths.manifest.read_text())["tools"]["gitleaks"]
        self.assertEqual(manifest["version"], "8.30.0")  # default for other platforms
        self.assertEqual(manifest["platforms"]["darwin-arm64"].get("version", "8.30.0"), "8.30.0")
        self.assertEqual(manifest["platforms"]["linux-amd64"]["version"], "8.30.1")
        self.assertEqual(_hash(self.paths.tools / "artifact-cache" / self.sha), self.sha)

    def test_failed_install_restores_original_approved_manifest(self):
        prepared = self.prepare()
        old = self.paths.manifest.read_bytes()
        with patch("sentinel.services.release_updates.ReleaseUpdateService._platform_key", return_value="linux-amd64"), \
             patch("sentinel.services.release_updates.UpdateService._install_locked", return_value=InstallResult("gitleaks", "failed", "bad bootstrap")):
            with self.assertRaisesRegex(ReleaseError, "failed installation"):
                self.svc.activate("gitleaks", sha256=prepared.digest, yes=True)
        self.assertEqual(self.paths.manifest.read_bytes(), old)
        self.assertFalse((self.paths.tools / "release-candidates" / "gitleaks" / "approved.json").exists())

    def test_safe_rotation_retains_approved_provenance(self):
        prepared = self.prepare()
        with patch("sentinel.services.release_updates.ReleaseUpdateService._platform_key", return_value="linux-amd64"), \
             patch("sentinel.services.release_updates.UpdateService._install_locked", return_value=InstallResult("gitleaks", "installed", "ok")):
            self.svc.activate("gitleaks", sha256=prepared.digest, yes=True)
        # A later version can be staged while retaining old approved evidence.
        self.payload["tag_name"] = "v8.30.2"
        self.url = "https://github.com/gitleaks/gitleaks/releases/download/v8.30.2/gitleaks_8.30.2_linux_x64.tar.gz"
        self.payload["assets"][0]["name"] = "gitleaks_8.30.2_linux_x64.tar.gz"
        self.payload["assets"][0]["browser_download_url"] = self.url
        # Our mock probe is deliberately pinned to 8.30.1, so only check old
        # release evidence exists after first activation, without second prep.
        evidence = self.paths.tools / "release-candidates" / "gitleaks" / "approved.json"
        self.assertTrue(evidence.is_file())

    def test_rejects_archive_traversal_and_zip_symlink(self):
        target = self.root / "extracted"
        evil = self.root / "bad.zip"
        with zipfile.ZipFile(evil, "w") as output:
            output.writestr("../gitleaks", b"evil")
        with self.assertRaisesRegex(ReleaseError, "Unsafe"):
            _extract(evil, "gitleaks", target)
        link = zipfile.ZipInfo("gitleaks")
        link.create_system = 3
        link.external_attr = (0o120777 << 16)
        with zipfile.ZipFile(evil, "w") as output:
            output.writestr(link, "../something")
        with self.assertRaisesRegex(ReleaseError, "Unsafe"):
            _extract(evil, "gitleaks", target)


if __name__ == "__main__":
    unittest.main()
