"""File purpose: Offline, synthetic SEC-3.2.2 Semgrep candidate/approval regressions.
Version/date: SENT-STD.2.1 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  python -m unittest discover -s security/tests -p 'test_semgrep_lock.py' -v
"""
import hashlib
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import semgrep_lock as lock


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _wheel(folder: Path, name: str, version: str) -> Path:
    target = folder / f"{name}-{version}-py3-none-any.whl"
    with zipfile.ZipFile(target, "w") as zipout:
        zipout.writestr(f"{name}-{version}.dist-info/METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
    return target


class SemgrepLockTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config_dir = self.root / "security" / "configs" / "semgrep"
        self.config_dir.mkdir(parents=True)
        self.manifest = self.root / "security" / "configs" / "tools.json"
        self.wheel_digest = "a" * 64
        self.state = {"schema": "SEC-3.0-tool-manifest-v1", "tools": {"semgrep": {"version": "1.182.0", "platforms": {"darwin-arm64": {"verification_state": "unverified", "wheel_sha256": self.wheel_digest, "artifact_sha256": None}}}}}
        self.manifest.write_text(json.dumps(self.state))
        patches = [patch.object(lock, "ROOT", self.root), patch.object(lock, "LOCK_DIR", self.config_dir), patch.object(lock, "MANIFEST", self.manifest), patch.object(lock, "platform_id", return_value="darwin-arm64")]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)

    def _candidate(self, *, semgrep_hash=None, python=None):
        py = python or f"{sys.version_info.major}.{sys.version_info.minor}"
        target = lock.lock_path()
        target.write_text(
            f"# Semgrep-Lock-Version: 1\n# Platform: darwin-arm64\n# Python: {py}\n# Semgrep: 1.182.0\n"
            f"semgrep==1.182.0 --hash=sha256:{semgrep_hash or self.wheel_digest}\n"
            f"requests==2.34.0 --hash=sha256:{'b'*64}\n"
        )
        return target

    def test_missing_lock_refuses_inspection_and_approval(self):
        self.assertEqual(lock.inspect(), 2)
        with self.assertRaises(lock.LockError):
            lock.approve("b" * 64, yes=True)

    def test_prepare_requires_explicit_network_permission(self):
        with patch.object(lock.subprocess, "run") as launch:
            with self.assertRaisesRegex(lock.LockError, "--allow-network"):
                lock.prepare(allow_network=False)
        launch.assert_not_called()

    def test_candidate_is_not_approved_automatically(self):
        target = self._candidate()
        count, digest = lock.validate_lock(target, self.state["tools"]["semgrep"], self.state["tools"]["semgrep"]["platforms"]["darwin-arm64"])
        self.assertEqual(count, 2)
        self.assertEqual(len(digest), 64)
        self.assertEqual(json.loads(self.manifest.read_text())["tools"]["semgrep"]["platforms"]["darwin-arm64"]["verification_state"], "unverified")

    def test_mismatched_python_platform_and_wheel_hash_fail(self):
        entry = self.state["tools"]["semgrep"]["platforms"]["darwin-arm64"]
        selected = self.state["tools"]["semgrep"]
        target = self._candidate(python="0.0")
        with self.assertRaisesRegex(lock.LockError, "incompatible"):
            lock.validate_lock(target, selected, entry)
        target = self._candidate(semgrep_hash="e" * 64)
        with self.assertRaisesRegex(lock.LockError, "platform wheel"):
            lock.validate_lock(target, selected, entry)
        target = self._candidate()
        entry["wheel_sha256"] = "z" * 64
        with self.assertRaisesRegex(lock.LockError, "platform wheel"):
            lock.validate_lock(target, selected, entry)

    def test_unpinned_or_duplicate_dependencies_fail(self):
        selected = self.state["tools"]["semgrep"]
        entry = selected["platforms"]["darwin-arm64"]
        target = self._candidate()
        with target.open("a") as f:
            f.write("requests>=2.0\n")
        with self.assertRaisesRegex(lock.LockError, "Every package"):
            lock.validate_lock(target, selected, entry)
        target = self._candidate()
        with target.open("a") as f:
            f.write(f"Requests==2.34.0 --hash=sha256:{'c'*64}\n")
        with self.assertRaisesRegex(lock.LockError, "Duplicate"):
            lock.validate_lock(target, selected, entry)

    def test_owner_must_submit_exact_sha_and_yes_for_approval(self):
        target = self._candidate()
        digest = _sha(target.read_bytes())
        with self.assertRaisesRegex(lock.LockError, "--yes"):
            lock.approve(digest, yes=False)
        with self.assertRaisesRegex(lock.LockError, "digest"):
            lock.approve("1"*64, yes=True)
        lock.approve(digest, yes=True)
        entry = json.loads(self.manifest.read_text())["tools"]["semgrep"]["platforms"]["darwin-arm64"]
        self.assertEqual(entry["verification_state"], "verified")
        self.assertEqual(entry["artifact_sha256"], digest)
        self.assertEqual(entry["requirements_ci"], str(target.relative_to(self.root)))
        self.assertEqual(lock.inspect(), 0)

    def test_candidate_wheel_metadata_is_extracted_without_executing(self):
        wheel = _wheel(self.config_dir, "semgrep", "1.182.0")
        self.assertEqual(lock._wheel_metadata(wheel), ("semgrep", "1.182.0"))

    def test_prepare_resolves_synthetic_wheels_with_mocked_pip_and_pypi(self):
        selected = self.state["tools"]["semgrep"]
        semgrep_filename = "semgrep-1.182.0-py3-none-any.whl"
        tmp = self.config_dir / "wheel-test"
        tmp.mkdir()
        w = _wheel(tmp, "semgrep", "1.182.0")
        self.state["tools"]["semgrep"]["platforms"]["darwin-arm64"]["wheel_sha256"] = _sha(w.read_bytes())
        self.manifest.write_text(json.dumps(self.state))
        def pip_call(cmd, **kwargs):
            if "venv" in cmd:
                executable = Path(cmd[-1]) / "bin" / "python"
                executable.parent.mkdir(parents=True)
                executable.write_text("synthetic interpreter")
                executable.chmod(0o700)
            if "download" in cmd:
                dest = Path(cmd[cmd.index("--dest") + 1])
                _wheel(dest, "semgrep", "1.182.0")
                _wheel(dest, "requests", "2.34.0")
            return type("Result", (), {"returncode": 0})()
        official = {"semgrep": self.state["tools"]["semgrep"]["platforms"]["darwin-arm64"]["wheel_sha256"],
                    "requests": _sha(_wheel(tmp, "requests", "2.34.0").read_bytes())}
        with patch.object(lock.subprocess, "run", side_effect=pip_call) as run, \
             patch.object(lock, "_pypi_sha", side_effect=lambda name, version, filename: official[name.lower()]):
            candidate = lock.prepare(allow_network=True)
        self.assertTrue(candidate.exists())
        self.assertEqual(run.call_count, 3)
        self.assertIn("venv", run.call_args_list[0].args[0])
        self.assertEqual(run.call_args_list[1].args[0][0], run.call_args_list[2].args[0][0])
        self.assertEqual(json.loads(self.manifest.read_text())["tools"]["semgrep"]["platforms"]["darwin-arm64"]["verification_state"], "unverified")


if __name__ == "__main__":
    unittest.main()
