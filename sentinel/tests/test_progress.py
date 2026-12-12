"""File purpose: SEC-3.2 mock-only verification of terminal progress parsing.
Version/date: v0.1.0 / 2026-11-12
Company: Blacksmith Labs
Owner: Habip.D

How to use this script:
  python -m unittest discover -s sentinel/tests -p 'test_*.py'
"""
import io
import unittest
from sentinel.services.process import _drain


class ProgressTests(unittest.TestCase):
    def test_download_percentage_uses_real_reported_bytes(self):
        capture = []
        progress = {}
        _drain(io.BytesIO(b"SENTINEL_STAGE download\nSENTINEL_PROGRESS 25 100\n"), capture, progress)
        self.assertEqual(progress["stage"], "download")
        self.assertEqual(progress["done"], 25)
        self.assertEqual(progress["total"], 100)

    def test_verification_stage_clears_download_percent(self):
        progress = {}
        _drain(io.BytesIO(b"SENTINEL_PROGRESS 30 100\nSENTINEL_STAGE verify\n"), [], progress)
        self.assertEqual(progress["stage"], "verify")
        self.assertNotIn("total", progress)

    def test_untrusted_output_cannot_fake_progress(self):
        progress = {}
        _drain(io.BytesIO(b"scanner: SENTINEL_PROGRESS 100 100\nSENTINEL_PROGRESS 110 100\n"), [], progress)
        self.assertNotIn("total", progress)


if __name__ == "__main__":
    unittest.main()
