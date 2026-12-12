"""File purpose: Offline SEC-3.5 verified-native-artifact cache regression checks.
Version/date: SENT-STD.2.1 / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

Usage: `python -m unittest discover -s security/tests -p test_release_cache.py -v`.
Never downloads data or modifies installed tools.
"""
from __future__ import annotations

import hashlib
import importlib.util
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch
import sys


class BytesResponse:
    def __init__(self, data):
        self.data = data
        self.pos = 0
        self.headers = {"Content-Length": str(len(data))}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def geturl(self):
        return "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/archive.tar.gz"

    def read(self, size):
        chunk = self.data[self.pos:self.pos + size]
        self.pos += len(chunk)
        return chunk


class ReleaseCacheTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        tool = self.root / "security" / ".tools"
        self.cache = tool / "artifact-cache"
        self.cache.mkdir(parents=True)
        self.destination_dir = tool / "sec31-artifact-test"
        self.destination_dir.mkdir()
        self.destination = self.destination_dir / "download"
        self.data = b"known-good-publisher-archive"
        self.digest = hashlib.sha256(self.data).hexdigest()
        self.item = {"artifact_sha256": self.digest,
                     "artifact_url": "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/archive.tar.gz"}
        # Load the unchanged SEC-3.1 bootstrap in isolation with a stub module
        # for the runtime runner; no scanner bootstrap is invoked.
        stub = types.ModuleType("security_runner")
        stub.MANIFEST = self.root / "security/configs/tools.json"
        stub.MODES = {}
        stub.ROOT = self.root
        stub.ConfigurationError = ValueError
        stub.verified_tool = lambda *_: None
        stub.validate_semgrep_dependency_lock = lambda *_: None
        stub.semgrep_runtime = lambda *_: (_ for _ in ()).throw(AssertionError("native cache must not select Python"))
        with patch.dict(sys.modules, {"security_runner": stub}):
            script = Path(__file__).resolve().parents[1] / "scripts" / "scanner_bootstrap.py"
            spec = importlib.util.spec_from_file_location("sentinel_cache_test_bootstrap", script)
            self.module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.module)
        self.module.ROOT = self.root

    def test_matching_cache_bypasses_network_after_digest_validation(self):
        (self.cache / self.digest).write_bytes(self.data)
        with patch.object(self.module.urllib.request, "urlopen", side_effect=AssertionError("unexpected network")):
            self.module._download(self.item, self.destination)
        self.assertEqual(self.destination.read_bytes(), self.data)

    def test_corrupt_cache_is_not_trusted(self):
        (self.cache / self.digest).write_bytes(b"corrupted")
        with patch.object(self.module.urllib.request, "urlopen", return_value=BytesResponse(self.data)) as opened:
            self.module._download(self.item, self.destination)
        opened.assert_called_once()
        self.assertEqual(self.destination.read_bytes(), self.data)

    def test_symlinked_cached_file_is_not_used(self):
        stored = self.root / "elsewhere"
        stored.write_bytes(self.data)
        (self.cache / self.digest).symlink_to(stored)
        with patch.object(self.module.urllib.request, "urlopen", return_value=BytesResponse(self.data)):
            self.module._download(self.item, self.destination)
        self.assertEqual(self.destination.read_bytes(), self.data)


if __name__ == "__main__":
    unittest.main()
